package pkcs11

import (
	"crypto"
	"testing"

	"github.com/djylb/authdns/dnssec"
	"github.com/miekg/dns"
)

func TestOpaqueHandle(t *testing.T) {
	k, err := dnssec.Generate("example.", dns.ECDSAP384SHA384, 0)
	if err != nil {
		t.Fatal(err)
	}
	store := &Store{find: func(label string) (crypto.Signer, error) {
		if label != "primary" {
			return nil, dnssec.ErrKey
		}
		return k.Private, nil
	}}
	checkToken(t, store, k.DNSKEY)
}

func checkToken(t *testing.T, s *Store, pub dns.DNSKEY) {
	t.Helper()
	key, err := dnssec.OpenKey(t.Context(), s, "primary", dnssec.Key{DNSKEY: pub})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := key.Private.(handle); !ok {
		t.Fatal("exposed underlying token")
	}
	if _, err = dnssec.New(dnssec.Config{Keys: []dnssec.Key{key}}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.OpenSigner(t.Context(), "missing"); err == nil {
		t.Fatal("missing reference")
	}
}
