//go:build cgo && !windows

package pkcs11

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"os"
	"testing"

	"github.com/eclipse-keypont/crypto11/v2"
	"github.com/miekg/dns"
)

func TestSoftHSM(t *testing.T) {
	path := os.Getenv("AUTHDNS_TEST_SOFTHSM")
	if path == "" {
		t.Skip("requires disposable SoftHSM token authdns-test")
	}
	cfg := crypto11.Config{Path: path, TokenLabel: "authdns-test", Pin: os.Getenv("AUTHDNS_TEST_PIN")}
	token, err := crypto11.Configure(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	key, err := token.GenerateECDSAKeyPairWithLabel([]byte{1}, []byte("primary"), elliptic.P256())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if e := key.Delete(); e != nil {
			t.Error(e)
		}
		if e := token.Close(); e != nil {
			t.Error(e)
		}
	})
	pub, err := key.Public().(*ecdsa.PublicKey).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	store, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if e := store.Close(); e != nil {
			t.Error(e)
		}
	})
	checkToken(t, store, dns.DNSKEY{Hdr: dns.RR_Header{Name: "example.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 60}, Algorithm: dns.ECDSAP256SHA256, Protocol: 3, Flags: 257, PublicKey: base64.StdEncoding.EncodeToString(pub[1:])})
}
