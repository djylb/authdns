package tsig

import (
	"crypto"
	"crypto/hmac"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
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

// Provider verifies original-wire requests on a bound DNS server, including
// truncated MACs. Check applies the service's full-length policy afterwards.
type Provider map[string]string

// Generate signs a response with the selected key.
func (p Provider) Generate(data []byte, sig *dns.TSIG) ([]byte, error) {
	secret := p[dns.CanonicalName(sig.Hdr.Name)]
	if secret == "" {
		return nil, dns.ErrSecret
	}
	return (Verifier{Secret: secret}).Generate(data, sig)
}

// Verify checks the request MAC.
func (p Provider) Verify(data []byte, sig *dns.TSIG) error {
	secret := p[dns.CanonicalName(sig.Hdr.Name)]
	if secret == "" {
		return dns.ErrSecret
	}
	return (Verifier{Secret: secret}).Verify(data, sig)
}

// EDNS validates the OPT preceding the transaction signature.
func EDNS(m *dns.Msg) int {
	if len(m.Extra) == 1 {
		return 0
	}
	if len(m.Extra) != 2 {
		return dns.RcodeFormatError
	}
	opt, ok := m.Extra[0].(*dns.OPT)
	if !ok || opt.Hdr.Name != "." {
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

// Check authenticates a request or returns a complete protocol error message.
// On a bound DNS server status comes from the server's original-wire verifier.
func Check(m *dns.Msg, raw []byte, status error, secrets map[string]string, algorithm string, now time.Time) (string, *dns.Msg) {
	sig := m.IsTsig()
	if sig == nil {
		return "", Reply(m, dns.RcodeNotAuth)
	}
	if EDNS(m) == dns.RcodeFormatError || sig.Hdr.Class != dns.ClassANY || sig.Hdr.Ttl != 0 || sig.Error != 0 || sig.OtherLen != 0 || sig.Fudge == 0 || sig.Fudge > 300 {
		return "", Reply(m, dns.RcodeFormatError)
	}
	name, err := dnsname.Canonical(sig.Hdr.Name)
	secret := secrets[name]
	var code uint16
	size := Size(algorithm)
	switch {
	case err != nil || secret == "" || dns.CanonicalName(sig.Algorithm) != algorithm:
		code = dns.RcodeBadKey
	case int(sig.MACSize) > size || int(sig.MACSize) < max(10, size/2):
		return "", Reply(m, dns.RcodeFormatError)
	default:
		if raw != nil {
			status = dns.TsigVerifyWithProvider(slices.Clone(raw), Verifier{Secret: secret}, "", false)
			if errors.Is(status, dns.ErrTime) {
				status = nil
			}
		}
		delta := now.Unix() - int64(sig.TimeSigned)
		switch {
		case status != nil && !errors.Is(status, dns.ErrTime):
			code = dns.RcodeBadSig
		case status != nil || delta > int64(sig.Fudge) || delta < -int64(sig.Fudge):
			code = dns.RcodeBadTime
		case int(sig.MACSize) < size:
			code = dns.RcodeBadTrunc
		case raw != nil && !rrcheck.ValidSubnetWire(raw):
			return name, Reply(m, dns.RcodeFormatError).SetTsig(sig.Hdr.Name, algorithm, sig.Fudge, now.Unix())
		default:
			return name, nil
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
	return name, r
}

// Limit returns the negotiated datagram budget.
func Limit(m *dns.Msg) int {
	if opt := m.IsEdns0(); opt != nil {
		return min(1232, max(512, int(opt.UDPSize())))
	}
	return 512
}

// Fit trims a datagram to its negotiated budget, reserving the final MAC.
func Fit(m *dns.Msg, limit int) error {
	sig := m.IsTsig()
	if sig == nil {
		return nil
	}
	extra := Size(sig.Algorithm)
	if sig.Error == dns.RcodeBadKey || sig.Error == dns.RcodeBadSig {
		extra = 0
	}
	if m.Len()+extra > limit {
		m.Truncated = true
		m.Answer = nil
		m.Ns = nil
		// RFC 8945 section 5.3 retains only the question and TSIG.
		m.Extra = []dns.RR{sig}
		if sig.Error == 0 {
			m.Rcode = dns.RcodeSuccess
		}
		if m.Len()+extra > limit {
			return dns.ErrBuf
		}
	}
	return nil
}

// Encode accounts for the final MAC before truncating a UDP reply.
func Encode(m *dns.Msg, secret, mac string, timers bool, limit int) ([]byte, string, error) {
	if m.IsTsig() == nil {
		b, err := m.Pack()
		return b, "", err
	}
	if err := Fit(m, limit); err != nil {
		return nil, "", err
	}
	return dns.TsigGenerate(m, secret, mac, timers)
}
