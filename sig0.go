package authdns

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"math"
	"math/big"
	"time"

	"github.com/miekg/dns"
)

func validSIG0(key dns.KEY) bool {
	if key.Hdr.Rrtype != dns.TypeKEY || key.Hdr.Class != dns.ClassINET || key.Protocol != 3 {
		return false
	}
	switch key.Algorithm {
	case dns.RSASHA256, dns.RSASHA512, dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.ED25519:
		return true
	default:
		return false
	}
}

// verifySIG0 returns the canonical name of the key that signed the packet, or
// an empty string.
func (p *updatePolicy) verifySIG0(m *dns.Msg, raw []byte, now time.Time) string {
	if len(m.Extra) == 0 || len(m.Extra) > 2 {
		return ""
	}
	sig, ok := m.Extra[len(m.Extra)-1].(*dns.SIG)
	if !ok || sig.Hdr.Name != "." || sig.Hdr.Class != dns.ClassANY || sig.Hdr.Ttl != 0 || sig.Labels != 0 || sig.TypeCovered != 0 || sig.OrigTtl != 0 || sig.Expiration-sig.Inception > 600 {
		return ""
	}
	name, err := Name(sig.SignerName)
	key := p.public[name]
	if err != nil || key == nil || key.KeyTag() != sig.KeyTag || key.Algorithm != sig.Algorithm || !sig0Verifies(sig, key, nil, raw, now) {
		return ""
	}
	return name
}

// SIG0Key pairs the host's KEY with a concurrent signing handle.
type SIG0Key struct {
	Key     dns.KEY
	Private crypto.Signer
}

func (k SIG0Key) valid() bool {
	if k.Private == nil || !validSIG0(k.Key) {
		return false
	}
	if _, err := Name(k.Key.Hdr.Name); err != nil {
		return false
	}
	at := time.Unix(1<<30, 0)
	raw, err := k.sign(nil, new(dns.Msg).SetQuestion(".", dns.TypeSOA), dns.MaxMsgSize, at)
	probe := new(dns.Msg)
	if err != nil || probe.Unpack(raw) != nil || len(probe.Extra) != 1 {
		return false
	}
	sig, ok := probe.Extra[0].(*dns.SIG)
	return ok && sig0Verifies(sig, &k.Key, nil, raw, at)
}

// sigPrefix encodes the SIG RDATA before the signature.
func sigPrefix(sig *dns.SIG) ([]byte, error) {
	unsigned := *sig
	unsigned.Hdr.Name, unsigned.Signature = ".", ""
	raw := make([]byte, dns.Len(&unsigned))
	end, err := dns.PackRR(&unsigned, raw, 0, nil, false)
	if err != nil {
		return nil, err
	}
	return raw[11:end:end], nil
}

func sig0Hash(algorithm uint8, data []byte) (crypto.Hash, []byte) {
	var hash crypto.Hash
	switch algorithm {
	case dns.RSASHA256, dns.ECDSAP256SHA256:
		hash = crypto.SHA256
	case dns.RSASHA512:
		hash = crypto.SHA512
	case dns.ECDSAP384SHA384:
		hash = crypto.SHA384
	default:
		return 0, data
	}
	h := hash.New()
	h.Write(data)
	return hash, h.Sum(nil)
}

// lastRecord returns the offset of the final record of a message that the codec
// has accepted.
func lastRecord(raw []byte) (int, bool) {
	offset, records := 12, 0
	for i := 6; i < 12; i += 2 {
		records += int(binary.BigEndian.Uint16(raw[i:]))
	}
	next := func(fixed int) bool {
		_, end, err := dns.UnpackDomainName(raw, offset)
		offset = end + fixed
		return err == nil && offset <= len(raw)
	}
	for range binary.BigEndian.Uint16(raw[4:]) {
		if !next(4) {
			return 0, false
		}
	}
	for range records - 1 {
		if !next(10) {
			return 0, false
		}
		offset += int(binary.BigEndian.Uint16(raw[offset-2:]))
	}
	return offset, records > 0 && offset < len(raw)
}

// sig0Verifies checks the final SIG record of a message at now. The DNS codec can
// only use the system clock. Request is the message that a response answers.
func sig0Verifies(sig *dns.SIG, key *dns.KEY, request, raw []byte, now time.Time) bool {
	stamp := uint32(now.Unix())
	if int32(stamp-sig.Inception) < 0 || int32(sig.Expiration-stamp) < 0 {
		return false
	}
	end, ok := lastRecord(raw)
	data, err := sigPrefix(sig)
	if !ok || err != nil {
		return false
	}
	data = append(data, request...)
	data = append(data, raw[:10]...)
	data = binary.BigEndian.AppendUint16(data, binary.BigEndian.Uint16(raw[10:])-1)
	data = append(data, raw[12:end]...)
	hash, data := sig0Hash(sig.Algorithm, data)
	signature, signatureErr := base64.StdEncoding.DecodeString(sig.Signature)
	public, keyErr := base64.StdEncoding.DecodeString(key.PublicKey)
	if signatureErr != nil || keyErr != nil {
		return false
	}
	switch sig.Algorithm {
	case dns.RSASHA256, dns.RSASHA512:
		rsaKey := rsaPublic(public)
		return rsaKey != nil && rsa.VerifyPKCS1v15(rsaKey, hash, data, signature) == nil
	case dns.ECDSAP256SHA256, dns.ECDSAP384SHA384:
		curve := elliptic.P256()
		if sig.Algorithm == dns.ECDSAP384SHA384 {
			curve = elliptic.P384()
		}
		point, pointErr := ecdsa.ParseUncompressedPublicKey(curve, append([]byte{4}, public...))
		size := hash.Size()
		return pointErr == nil && len(signature) == 2*size &&
			ecdsa.Verify(point, data, new(big.Int).SetBytes(signature[:size]), new(big.Int).SetBytes(signature[size:]))
	case dns.ED25519:
		return len(public) == ed25519.PublicKeySize && ed25519.Verify(public, data, signature)
	}
	return false
}

// rsaPublic decodes RFC 3110 key data, or returns nil.
func rsaPublic(data []byte) *rsa.PublicKey {
	if len(data) < 3 {
		return nil
	}
	size, data := int(data[0]), data[1:]
	if size == 0 {
		size, data = int(binary.BigEndian.Uint16(data)), data[2:]
	}
	if size == 0 || size > 4 || len(data) <= size {
		return nil
	}
	exponent := new(big.Int).SetBytes(data[:size]).Int64()
	if exponent > math.MaxInt32 {
		return nil
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(data[size:]), E: int(exponent)}
}

// RFC 2931 section 3.1 covers the SIG RDATA prefix, the complete signed
// request and the response with the pre-signature additional count.
func (k SIG0Key) sign(request []byte, m *dns.Msg, limit int, now time.Time) ([]byte, error) {
	sig := &dns.SIG{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeSIG, Class: dns.ClassANY}, SignerName: k.Key.Hdr.Name, Algorithm: k.Key.Algorithm, KeyTag: k.Key.KeyTag(), Inception: uint32(now.Unix() - 30), Expiration: uint32(now.Unix() + 30)}
	data, err := sigPrefix(sig)
	if err != nil {
		return nil, err
	}
	prefix := len(data)
	body, err := m.Pack()
	if err != nil {
		return nil, err
	}
	data = append(data, request...)
	data = append(data, body...)
	hash, data := sig0Hash(sig.Algorithm, data)
	signature, err := k.Private.Sign(rand.Reader, data, hash)
	if err != nil {
		return nil, err
	}
	if sig.Algorithm == dns.ECDSAP256SHA256 || sig.Algorithm == dns.ECDSAP384SHA384 {
		var pair struct{ R, S *big.Int }
		n := hash.Size()
		if rest, e := asn1.Unmarshal(signature, &pair); e != nil || len(rest) != 0 || pair.R == nil || pair.S == nil || pair.R.BitLen() > 8*n || pair.S.BitLen() > 8*n {
			return nil, ErrConfig
		}
		signature = make([]byte, n*2)
		pair.R.FillBytes(signature[:n])
		pair.S.FillBytes(signature[n:])
	}
	sig.Signature = base64.StdEncoding.EncodeToString(signature)
	if len(body)+11+prefix+len(signature) > limit {
		if m.Truncated {
			return nil, ErrPacket
		}
		// RFC 2931 section 3 retains the question and transaction signature.
		m.Truncated, m.Rcode = true, dns.RcodeSuccess
		m.Answer, m.Ns, m.Extra = nil, nil, nil
		return k.sign(request, m, limit, now)
	}
	result := body
	result = append(result, make([]byte, dns.Len(sig))...)
	end, err := dns.PackRR(sig, result, len(body), nil, false)
	if err != nil {
		return nil, err
	}
	binary.BigEndian.PutUint16(result[10:], uint16(len(m.Extra)+1))
	return result[:end], nil
}
