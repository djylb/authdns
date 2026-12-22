package transaction

import (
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

// EDNS validates the additional section apart from a final transaction
// signature. It may hold one OPT record.
func EDNS(m *dns.Msg) int {
	extra := m.Extra
	if n := len(extra); n > 0 {
		if kind := extra[n-1].Header().Rrtype; kind == dns.TypeTSIG || kind == dns.TypeSIG {
			extra = extra[:n-1]
		}
	}
	if len(extra) == 0 {
		return 0
	}
	opt, ok := extra[0].(*dns.OPT)
	if len(extra) > 1 || !ok || opt.Hdr.Name != "." {
		return dns.RcodeFormatError
	}
	if opt.Version() != 0 {
		return dns.RcodeBadVers
	}
	return 0
}

// Reply builds the EDNS envelope before appending any signature.
func Reply(m *dns.Msg, code int) *dns.Msg {
	r := new(dns.Msg).SetRcode(m, code)
	if opt := m.IsEdns0(); opt != nil {
		r.SetEdns0(1232, opt.Do())
	}
	return r
}

// Check authenticates the original bytes of a signed request. It returns the
// key that signed it, or a complete protocol error message. The caller handles
// requests without a TSIG record.
func Check(m *dns.Msg, raw []byte, keys Keyring, now time.Time) (string, Credential, *dns.Msg) {
	sig := m.IsTsig()
	if sig == nil {
		return "", Credential{}, Reply(m, dns.RcodeNotAuth)
	}
	if EDNS(m) == dns.RcodeFormatError || sig.Hdr.Class != dns.ClassANY || sig.Hdr.Ttl != 0 || sig.Error != 0 || sig.OtherLen != 0 || sig.Fudge == 0 || sig.Fudge > 300 {
		return "", Credential{}, Reply(m, dns.RcodeFormatError)
	}
	name, err := dnsname.Canonical(sig.Hdr.Name)
	key, known := keys[name]
	var code uint16
	size := key.MACSize()
	switch {
	case err != nil || !known || dns.CanonicalName(sig.Algorithm) != key.Algorithm:
		code = dns.RcodeBadKey
	case int(sig.MACSize) > size || int(sig.MACSize) < max(10, size/2):
		return "", Credential{}, Reply(m, dns.RcodeFormatError)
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
		case !rrcheck.ValidSubnetWire(raw):
			return name, key, Reply(m, dns.RcodeFormatError).SetTsig(sig.Hdr.Name, key.Algorithm, sig.Fudge, now.Unix())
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
	r := Reply(m, dns.RcodeNotAuth)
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
	return IgnoreSystemClock(dns.TsigVerifyWithProvider(raw, Verifier{Secret: credential.Secret, Intervening: intervening}, previous, timers))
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

// signed reports whether the record gets a MAC. RFC 8945 section 5.3.2 leaves it
// out if the key or the MAC of the request is wrong.
func signed(sig *dns.TSIG) bool {
	return sig != nil && sig.Error != dns.RcodeBadKey && sig.Error != dns.RcodeBadSig
}

// Fit trims a message to its budget, reserving the final MAC.
func Fit(m *dns.Msg, limit int) error {
	sig := m.IsTsig()
	extra := 0
	if signed(sig) {
		extra = Size(sig.Algorithm)
	}
	if m.Len()+extra <= limit {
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
		// RFC 8945 section 5.3 retains only the question and TSIG.
		m.Extra = []dns.RR{sig}
		if sig.Error == 0 {
			m.Rcode = dns.RcodeSuccess
		}
	}
	if m.Len()+extra > limit {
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
	if !signed(m.IsTsig()) {
		// The codec would clear the time, which clients report as a clock error.
		b, err := m.Pack()
		return b, "", err
	}
	return dns.TsigGenerate(m, secret, mac, timers)
}
