package dnssec

import (
	"crypto"
	"crypto/rand"
	"encoding/base64"
	"strings"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/djylb/authdns/internal/canonical"
	"github.com/djylb/authdns/internal/rrcheck"
	"github.com/miekg/dns"
)

// SupportedAlgorithm reports whether an algorithm can sign and verify RRsets.
func SupportedAlgorithm(algorithm uint8) bool {
	switch algorithm {
	case dns.RSASHA256, dns.RSASHA512, dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.ED25519, dns.ED448:
		return true
	default:
		return false
	}
}

func generateKey(public *dns.DNSKEY) (crypto.PrivateKey, error) {
	switch public.Algorithm {
	case dns.RSASHA256, dns.RSASHA512:
		return public.Generate(2048)
	case dns.ECDSAP384SHA384:
		return public.Generate(384)
	case dns.ED448:
		pub, priv, err := ed448.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		public.PublicKey = base64.StdEncoding.EncodeToString(pub)
		return priv, nil
	default:
		return public.Generate(256)
	}
}

func signRR(sig *dns.RRSIG, key crypto.Signer, set []dns.RR) error {
	if sig.Algorithm != dns.ED448 {
		return sig.Sign(key, set)
	}
	h := set[0].Header()
	sig.OrigTtl = h.Ttl
	sig.TypeCovered = h.Rrtype
	sig.Labels = uint8(dns.CountLabel(h.Name))
	if strings.HasPrefix(h.Name, "*.") {
		sig.Labels--
	}
	msg, err := edMessage(sig, set)
	if err != nil {
		return err
	}
	signature, err := key.Sign(rand.Reader, msg, crypto.Hash(0))
	if err != nil {
		return err
	}
	if len(signature) != ed448.SignatureSize {
		return ErrKey
	}
	sig.Signature = base64.StdEncoding.EncodeToString(signature)
	return nil
}

// Verify authenticates an RRset against a DNSKEY. Check the signature time
// window and establish trust in the key separately.
func Verify(sig *dns.RRSIG, key *dns.DNSKEY, set []dns.RR) error {
	if sig == nil || key == nil || !SupportedAlgorithm(key.Algorithm) || sig.Algorithm != key.Algorithm {
		return ErrKey
	}
	for _, rr := range set {
		if !rrcheck.TypeMatches(rr) {
			return ErrRRset
		}
	}
	if sig.Algorithm != dns.ED448 {
		return sig.Verify(key, set)
	}
	if !dns.IsRRset(set) || key.KeyTag() != sig.KeyTag || key.Protocol != 3 || key.Flags&256 == 0 || key.Hdr.Class != sig.Hdr.Class || !strings.EqualFold(key.Hdr.Name, sig.SignerName) {
		return ErrKey
	}
	h := set[0].Header()
	if h.Class != sig.Hdr.Class || h.Rrtype != sig.TypeCovered || !strings.EqualFold(h.Name, sig.Hdr.Name) || !dns.IsSubDomain(sig.SignerName, h.Name) || dns.CountLabel(h.Name) < int(sig.Labels) {
		return ErrRRset
	}
	pub, err := base64.StdEncoding.DecodeString(key.PublicKey)
	if err != nil || len(pub) != ed448.PublicKeySize {
		return ErrKey
	}
	signature, err := base64.StdEncoding.DecodeString(sig.Signature)
	if err != nil || len(signature) != ed448.SignatureSize {
		return ErrRRset
	}
	msg, err := edMessage(sig, set)
	if err != nil {
		return err
	}
	if !ed448.Verify(pub, msg, signature, "") {
		return ErrRRset
	}
	return nil
}

func edMessage(sig *dns.RRSIG, set []dns.RR) ([]byte, error) {
	prefix := *sig
	prefix.Signature = ""
	prefix.SignerName = dns.CanonicalName(prefix.SignerName)
	encoded, err := canonical.Pack(&prefix)
	if err != nil {
		return nil, err
	}
	records := make([]canonical.Record, len(set))
	for i, rr := range set {
		r := dns.Copy(rr)
		h := r.Header()
		h.Ttl = sig.OrigTtl
		labels := dns.SplitDomainName(h.Name)
		if n := len(labels) - int(sig.Labels); n > 0 {
			h.Name = dns.Fqdn("*." + strings.Join(labels[n:], "."))
		}
		records[i], err = canonical.Pack(r)
		if err != nil {
			return nil, err
		}
	}
	data := encoded.Data
	for _, r := range canonical.Unique(records) {
		data = append(data, r.Wire...)
	}
	return data, nil
}
