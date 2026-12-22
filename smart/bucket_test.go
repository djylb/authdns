package smart

import (
	"net/netip"
	"testing"
)

func TestBucketsAndECSScope(t *testing.T) {
	remote := netip.MustParseAddr("8.8.8.8")
	for _, tc := range []struct {
		prefix, want  string
		scope, source uint8
		global, short bool
	}{
		{"192.0.2.1/32", "192.0.2.0/24", 24, 32, false, false},
		{"192.0.2.0/24", "192.0.2.0/24", 24, 24, false, false},
		{"192.0.0.0/16", "192.0.0.0/16", 24, 16, false, true},
		{"0.0.0.0/0", "", 24, 0, true, false},
		{"2001:db8:abcd:1200::/64", "2001:db8:abcd:1200::/56", 56, 64, false, false},
		{"2001:db8::/32", "2001:db8::/32", 56, 32, false, true},
		{"::/0", "", 56, 0, true, false},
	} {
		t.Run(tc.prefix, func(t *testing.T) {
			p := netip.MustParsePrefix(tc.prefix)
			b, err := MakeBucket(remote, &p)
			if err != nil {
				t.Fatal(err)
			}
			if b.ScopeBits != tc.scope || b.SourceBits != tc.source || b.Global != tc.global || b.ShortPrefix != tc.short || !b.ECS {
				t.Fatalf("bad metadata: %+v", b)
			}
			if tc.want != "" && b.Prefix.String() != tc.want {
				t.Fatalf("%s want %s", b.Prefix, tc.want)
			}
		})
	}
	p16 := netip.MustParsePrefix("192.0.0.0/16")
	p24 := netip.MustParsePrefix("192.0.2.0/24")
	a, _ := MakeBucket(remote, &p16)
	b, _ := MakeBucket(remote, &p24)
	if a.Key == b.Key || a.ScopeBits != b.ScopeBits {
		t.Fatal("short ECS cache overlap contract changed")
	}
	p4 := netip.MustParsePrefix("0.0.0.0/0")
	p6 := netip.MustParsePrefix("::/0")
	a, _ = MakeBucket(remote, &p4)
	b, _ = MakeBucket(remote, &p6)
	if a.Key != b.Key {
		t.Fatal("/0 must have one global bucket")
	}
	a, _ = MakeBucket(netip.MustParseAddr("8.8.8.8"), nil)
	b, _ = MakeBucket(netip.MustParseAddr("8.8.8.9"), nil)
	if a.Key != b.Key || a.ECS || a.ScopeBits != 0 {
		t.Fatal("resolver prefix handling")
	}
	a, _ = MakeBucket(netip.MustParseAddr("2001:4860:4860::8888"), nil)
	if a.Prefix.Bits() != 56 {
		t.Fatal("IPv6 resolver cap")
	}
}

func TestRejectMalformedSemanticPrefixes(t *testing.T) {
	for _, p := range []netip.Prefix{{}, netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("::ffff:192.0.2.0/120")} {
		if _, err := MakeBucket(netip.MustParseAddr("8.8.8.8"), &p); err == nil {
			t.Fatalf("accepted %v", p)
		}
	}
	for _, r := range []netip.Addr{{}, netip.MustParseAddr("fe80::1%eth0"), netip.MustParseAddr("::ffff:8.8.8.8")} {
		if _, err := MakeBucket(r, nil); err == nil {
			t.Fatalf("accepted resolver %v", r)
		}
	}
}
