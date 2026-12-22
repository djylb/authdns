package smart

import (
	"errors"
	"net/netip"
	"testing"
)

func TestPrefixGeo(t *testing.T) {
	g, err := NewPrefixGeo("v1", map[netip.Prefix]uint64{
		netip.MustParsePrefix("192.0.0.0/16"):       1,
		netip.MustParsePrefix("192.0.2.0/24"):       2,
		netip.MustParsePrefix("2001:db8::/33"):      4,
		netip.MustParsePrefix("2001:db8:8000::/33"): 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]uint64{"192.0.0.0/16": 0, "192.0.2.0/24": 2, "192.0.3.0/24": 1, "198.51.100.0/24": 0, "2001:db8::/32": 4} {
		if mask, ok := g.Lookup(netip.MustParsePrefix(p)); mask != want || ok != (want != 0) {
			t.Fatal(p, mask, ok)
		}
	}
}

func TestMemoryHealth(t *testing.T) {
	image := RuntimeImage{Generation: 1, Targets: map[uint64]Availability{1: {State: Down}}}
	h := new(MemoryHealth)
	if err := h.Publish(image); err != nil {
		t.Fatal(err)
	}
	before, err := h.Snapshot(t.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}
	delete(image.Targets, 1)
	image.Generation++
	if err = h.Publish(image); err != nil {
		t.Fatal(err)
	}
	if state, ok := before.Health(1); !ok || state.State != Down {
		t.Fatal("mutated reader")
	}
	if _, err = h.Snapshot(t.Context(), 1); err == nil {
		t.Fatal("stale generation")
	}
	if err = h.Publish(image); err == nil {
		t.Fatal("duplicate generation")
	}
}

func TestVersionMismatch(t *testing.T) {
	if err := new(MemoryHealth).Publish(RuntimeImage{Generation: 1, AlgorithmVersion: AlgorithmVersion + 1}); !errors.Is(err, ErrAlgorithmVersion) {
		t.Error(err)
	}
}
