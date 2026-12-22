package dnssec

import (
	"crypto"
	"errors"
	"testing"

	"github.com/miekg/dns"
)

func TestOpenKey(t *testing.T) {
	key, err := GenerateRole("example.", dns.ECDSAP256SHA256, 300, KeySigning)
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryKeys(map[string]crypto.Signer{"next": key.Private})
	key.Private = nil
	opened, err := OpenKey(t.Context(), store, "next", key)
	if err != nil || opened.Private == nil || opened.Role != KeySigning {
		t.Fatal(err)
	}
	if _, err = OpenKey(t.Context(), store, "missing", key); !errors.Is(err, ErrKey) {
		t.Fatal(err)
	}
	signals, err := ChildSignals([]Key{key}, 0)
	if err != nil || len(signals) != 2 || signals[0].(*dns.CDS).KeyTag != key.DNSKEY.KeyTag() {
		t.Fatal("signals", err)
	}
}

func TestDeleteSignals(t *testing.T) {
	records, err := DeleteSignals("EXAMPLE.", 300)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 {
		t.Fatal(records)
	}
	for i, text := range []string{"example. 300 IN CDS 0 0 0 00", "example. 300 IN CDNSKEY 0 3 0 AA=="} {
		want, parseErr := dns.NewRR(text)
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		if records[i].String() != want.String() {
			t.Fatalf("got %s, want %s", records[i], want)
		}
	}
}
