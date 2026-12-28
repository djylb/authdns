package transaction

import (
	"context"
	"crypto"
	"crypto/hmac"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/djylb/authdns/internal/dnsname"
	"github.com/djylb/authdns/internal/rrcheck"
	"github.com/miekg/dns"
)

func algorithmHash(alg string) crypto.Hash {
	switch dns.CanonicalName(alg) {
	case dns.HmacSHA1:
		return crypto.SHA1
	case dns.HmacSHA224:
		return crypto.SHA224
	case dns.HmacSHA256:
		return crypto.SHA256
	case dns.HmacSHA384:
		return crypto.SHA384
	case dns.HmacSHA512:
		return crypto.SHA512
	}
	return 0
}

// Size returns the full MAC length for a configured algorithm.
func Size(alg string) int {
	h := algorithmHash(alg)
	if h == 0 {
		return 0
	}
	return h.Size()
}

// Verifier inserts any unsigned intervening frames after the previous MAC.
// The DNS codec constructs the signed frame and TSIG variables.
type Verifier struct {
	Secret      string
	Intervening []byte
	restore     func(data []byte)
}

// Generate implements dns.TsigProvider.
func (v Verifier) Generate(data []byte, sig *dns.TSIG) ([]byte, error) {
	alg := algorithmHash(sig.Algorithm)
	if !alg.Available() {
		return nil, dns.ErrKeyAlg
	}
	key, err := base64.StdEncoding.DecodeString(v.Secret)
	if err != nil {
		return nil, err
	}
	h := hmac.New(alg.New, key)
	if len(v.Intervening) != 0 {
		if len(data) < 2 {
			return nil, dns.ErrSig
		}
		n := 2 + int(binary.BigEndian.Uint16(data))
		if n > len(data) {
			return nil, dns.ErrSig
		}
		h.Write(data[:n])
		h.Write(v.Intervening)
		data = data[n:]
	}
	h.Write(data)
	return h.Sum(nil), nil
}

// Verify authenticates the transmitted prefix before applying truncation policy.
func (v Verifier) Verify(data []byte, sig *dns.TSIG) error {
	if v.restore != nil {
		v.restore(data)
	}
	mac, err := v.Generate(data, sig)
	if err != nil {
		return err
	}
	got, err := hex.DecodeString(sig.MAC)
	if err != nil || len(got) < max(10, len(mac)/2) || len(got) > len(mac) || !hmac.Equal(got, mac[:len(got)]) {
		return dns.ErrSig
	}
	return nil
}

type cookieKey struct{}

type cookieResult struct {
	option *dns.EDNS0_COOKIE
	code   int
}

// WithCookie carries the listener's cookie decision to local signers without
// changing the original packet or the response of a transparent relay.
func WithCookie(ctx context.Context, option *dns.EDNS0_COOKIE, code int) context.Context {
	return context.WithValue(ctx, cookieKey{}, cookieResult{option, code})
}

// Request pins the EDNS response and the result of section validation.
type Request struct {
	*dns.Msg
	Code   int
	cookie *dns.EDNS0_COOKIE
}

// NewRequest inspects the decoded message before any callback can run.
func NewRequest(ctx context.Context, m *dns.Msg, raw []byte) Request {
	c, _ := ctx.Value(cookieKey{}).(cookieResult)
	r := Request{Msg: m, Code: Sections(m), cookie: c.option}
	if !rrcheck.ValidSubnetWire(raw) {
		r.Code = dns.RcodeFormatError
	} else if r.Code == 0 {
		r.Code = c.code
	}
	return r
}

// Sections permits ordinary auxiliary data for UPDATE and NOTIFY. Neither
// that data nor a source-only policy can hide a transaction signature.
func Sections(m *dns.Msg) int {
	notify := m.Opcode == dns.OpcodeNotify
	update := m.Opcode == dns.OpcodeUpdate
	if notify {
		for _, rr := range m.Ns {
			if !ordinary(rr) {
				return dns.RcodeFormatError
			}
		}
	}
	var opt *dns.OPT
	for i, rr := range m.Extra {
		last := i == len(m.Extra)-1
		switch v := rr.(type) {
		case *dns.OPT:
			if opt != nil || v.Hdr.Name != "." {
				return dns.RcodeFormatError
			}
			opt = v
		case *dns.TSIG:
			if !last {
				return dns.RcodeFormatError
			}
		default:
			if sig, ok := rr.(*dns.SIG); ok && sig.TypeCovered == 0 && update && last {
				continue
			}
			if !notify && !update || !ordinary(rr) {
				return dns.RcodeFormatError
			}
		}
	}
	if opt != nil && opt.Version() != 0 {
		return dns.RcodeBadVers
	}
	return 0
}

func ordinary(rr dns.RR) bool {
	if sig, ok := rr.(*dns.SIG); ok && sig.TypeCovered == 0 {
		return false
	}
	return rrcheck.Publishable(rr.Header().Rrtype)
}

// Reply builds the EDNS envelope before appending any signature.
func (m Request) Reply(code int) *dns.Msg {
	r := new(dns.Msg).SetRcode(m.Msg, code)
	if opt := m.IsEdns0(); opt != nil {
		r.SetEdns0(1232, opt.Do())
		if m.cookie != nil {
			r.IsEdns0().Option = []dns.EDNS0{m.cookie}
		}
	}
	return r
}

// Check authenticates the original bytes of a signed request. It returns the
// key that signed it, or a complete protocol error message. The caller handles
// requests without a TSIG record. The first source containing the name
// determines both the algorithm and the secret.
func (m Request) Check(raw []byte, now time.Time, sources ...Source) (string, Credential, *dns.Msg) {
	sig := m.IsTsig()
	if sig == nil {
		return "", Credential{}, m.Reply(dns.RcodeNotAuth)
	}
	if sig.Hdr.Class != dns.ClassANY || sig.Hdr.Ttl != 0 || sig.Error != 0 || sig.OtherLen != 0 || sig.Fudge == 0 || sig.Fudge > 300 {
		return "", Credential{}, m.Reply(dns.RcodeFormatError)
	}
	// The codec authenticates the first TSIG. It must also be the last.
	for _, rr := range m.Extra[:len(m.Extra)-1] {
		if rr.Header().Rrtype == dns.TypeTSIG {
			return "", Credential{}, m.Reply(dns.RcodeFormatError)
		}
	}
	name, err := dnsname.Canonical(sig.Hdr.Name)
	var key Credential
	var known bool
	for _, source := range sources {
		if source.lookup != nil {
			key, known = source.lookup(name)
			if known {
				break
			}
		}
	}
	var code uint16
	size := key.MACSize()
	switch {
	case err != nil || !known || dns.CanonicalName(sig.Algorithm) != key.Algorithm:
		code = dns.RcodeBadKey
	case int(sig.MACSize) > size || int(sig.MACSize) < max(10, size/2):
		return "", Credential{}, m.Reply(dns.RcodeFormatError)
	default:
		status := IgnoreSystemClock(dns.TsigVerifyWithProvider(slices.Clone(raw), Verifier{Secret: key.Secret}, "", false))
		delta := now.Unix() - int64(sig.TimeSigned)
		switch {
		case status != nil:
			code = dns.RcodeBadSig
		case delta > int64(sig.Fudge) || delta < -int64(sig.Fudge):
			code = dns.RcodeBadTime
		case int(sig.MACSize) < size:
			code = dns.RcodeBadTrunc
		default:
			return name, key, nil
		}
	}
	t := &dns.TSIG{
		Hdr:       dns.RR_Header{Name: sig.Hdr.Name, Rrtype: dns.TypeTSIG, Class: dns.ClassANY},
		Algorithm: sig.Algorithm, TimeSigned: uint64(now.Unix()), Fudge: sig.Fudge, Error: code, OrigId: sig.OrigId,
	}
	if code == dns.RcodeBadTime {
		t.TimeSigned = sig.TimeSigned
		t.OtherLen = 6
		t.OtherData = hex.EncodeToString(binary.BigEndian.AppendUint64(nil, uint64(now.Unix()))[2:])
	}
	r := m.Reply(dns.RcodeNotAuth)
	r.Extra = append(r.Extra, t)
	return name, key, r
}

// CheckReply compares the TSIG record of a response with the key of the request
// and the configured clock. It does not verify the MAC.
func CheckReply(sig *dns.TSIG, key string, credential Credential, now time.Time) error {
	if sig == nil {
		return errors.New("unsigned message")
	}
	name, err := dnsname.Canonical(sig.Hdr.Name)
	switch {
	case sig.Error != 0:
		return fmt.Errorf("peer reported %s", dns.RcodeToString[int(sig.Error)])
	case err != nil || name != key || dns.CanonicalName(sig.Algorithm) != credential.Algorithm || int(sig.MACSize) != credential.MACSize():
		return dns.ErrKeyAlg
	case sig.Fudge == 0 || sig.Fudge > 300:
		return dns.ErrTime
	}
	if delta := now.Unix() - int64(sig.TimeSigned); delta > int64(sig.Fudge) || delta < -int64(sig.Fudge) {
		return dns.ErrTime
	}
	return nil
}

// VerifyReply authenticates one message of a response completely. Previous is the
// MAC that it continues, and intervening holds the unsigned messages since then.
func VerifyReply(raw []byte, sig *dns.TSIG, key string, credential Credential, now time.Time, previous string, intervening []byte, timers bool) error {
	if err := CheckReply(sig, key, credential, now); err != nil {
		return err
	}
	verifier := Verifier{Secret: credential.Secret, Intervening: intervening}
	if len(raw) > 3 && raw[3]&0xf == dns.RcodeNotAuth {
		// The codec refuses NOTAUTH unread, but a server also signs it for a
		// zone that is not its own (RFC 2136 section 3.1.1). It gets the message
		// without the code, which the MAC input has again.
		header := 0
		if previous != "" {
			header = 2 + len(previous)/2
		}
		raw = slices.Clone(raw)
		raw[3] &^= 0xf
		verifier.restore = func(data []byte) { data[header+3] |= dns.RcodeNotAuth }
	}
	return IgnoreSystemClock(dns.TsigVerifyWithProvider(raw, verifier, previous, timers))
}

// IgnoreSystemClock drops the time error of the DNS codec, which reads the system
// clock instead of the configured one and only after it has verified the MAC.
func IgnoreSystemClock(err error) error {
	if errors.Is(err, dns.ErrTime) {
		return nil
	}
	return err
}

// Limit returns the negotiated datagram budget.
func Limit(m *dns.Msg) int {
	if opt := m.IsEdns0(); opt != nil {
		return min(1232, max(512, int(opt.UDPSize())))
	}
	return 512
}

// signed reports whether a TSIG record gets a MAC. RFC 8945 section 5.3.2 leaves
// it out if the key or the MAC of the request is wrong.
func signed(sig *dns.TSIG) bool {
	return sig.Error != dns.RcodeBadKey && sig.Error != dns.RcodeBadSig
}

// WireLen counts the uncompressed TSIG appended by the signer, including
// the MAC. Compression in the rest of the message is unchanged.
func WireLen(m *dns.Msg) int {
	sig := m.IsTsig()
	if sig == nil || !signed(sig) {
		return m.Len()
	}
	body := *m
	body.Extra = body.Extra[:len(body.Extra)-1]
	return body.Len() + dns.Len(sig) + Size(sig.Algorithm)
}

// PaddingBlock is the response block size for encrypted DNS.
const PaddingBlock = 468

// AddPadding reserves space for the signature and any records still being
// assembled by a transfer. The OPT record precedes the final TSIG.
func AddPadding(message *dns.Msg, body, limit int) {
	opt := message.IsEdns0()
	if opt == nil {
		if WireLen(message)+body+11+4 > limit {
			return
		}
		opt = &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
		opt.SetUDPSize(1232)
		if sig := message.IsTsig(); sig != nil {
			message.Extra = append(message.Extra[:len(message.Extra)-1], opt, sig)
		} else {
			message.Extra = append(message.Extra, opt)
		}
	}
	n := WireLen(message) + body + 4
	padding := (PaddingBlock - n%PaddingBlock) % PaddingBlock
	if n+padding <= limit {
		opt.Option = append(opt.Option, &dns.EDNS0_PADDING{Padding: make([]byte, padding)})
	}
}

// Fit trims a message to its budget, reserving the final MAC.
func Fit(m *dns.Msg, limit int) error {
	sig := m.IsTsig()
	size := WireLen(m)
	if size <= limit {
		return nil
	}
	m.Truncated = true
	m.Answer = nil
	m.Ns = nil
	if sig == nil {
		opt := m.IsEdns0()
		m.Extra = nil
		if opt != nil {
			m.Extra = []dns.RR{opt}
		}
	} else {
		// If the answer already needed truncation before signing, keep
		// its cookie when possible. If TSIG causes truncation, RFC 8945
		// section 5.3 requires only the question and TSIG.
		if opt := m.IsEdns0(); opt != nil && size-dns.Len(sig)-Size(sig.Algorithm) > limit &&
			slices.ContainsFunc(opt.Option, func(o dns.EDNS0) bool { return o.Option() == dns.EDNS0COOKIE }) &&
			WireLen(m) <= limit {
			return nil
		}
		m.Extra = []dns.RR{sig}
		if sig.Error == 0 {
			m.Rcode = dns.RcodeSuccess
		}
	}
	if WireLen(m) > limit {
		return dns.ErrBuf
	}
	return nil
}

// Encode truncates a reply to its budget and signs it when it carries a TSIG
// record. It returns the MAC that chains the next message of a stream.
func Encode(m *dns.Msg, secret, mac string, timers bool, limit int) ([]byte, string, error) {
	if err := Fit(m, limit); err != nil {
		return nil, "", err
	}
	return Pack(m, secret, mac, timers)
}

// Pack signs and packs an already framed message without truncating it.
func Pack(m *dns.Msg, secret, mac string, timers bool) ([]byte, string, error) {
	if sig := m.IsTsig(); sig == nil || !signed(sig) {
		// The codec would clear the time, which clients report as a clock error.
		b, err := m.Pack()
		return b, "", err
	}
	return dns.TsigGenerate(m, secret, mac, timers)
}
