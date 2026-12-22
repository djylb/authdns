package authdns

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

func TestFastMaximumNameNoAllocation(t *testing.T) {
	long := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." +
		strings.Repeat("c", 63) + "." + strings.Repeat("d", 48) + ".example.test."
	for _, name := range []string{"www.example.test.", "WWW.Example.Test.", long, strings.ToUpper(long)} {
		for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
			fast, general, packet := fastNameFixture(t, name, qtype)
			if len(name) == len(long) && len(packet)-12-4 != 255 {
				t.Fatal("fixture is not a 255-octet DNS wire name")
			}
			buffer := make([]byte, 0, 512)
			ctx := t.Context()
			client := Client{Transport: TCP}
			expected, err := general.AppendReply(ctx, nil, packet, client)
			if err != nil {
				t.Fatal(err)
			}
			actual, err := fast.AppendReply(ctx, buffer[:0], packet, client)
			if err != nil || !bytes.Equal(expected, actual) {
				t.Fatalf("maximum-name differential: %v", err)
			}
			allocs := testing.AllocsPerRun(1000, func() {
				output, callErr := fast.AppendReply(ctx, buffer[:0], packet, client)
				if callErr != nil {
					t.Fatal(callErr)
				}
				buffer = output[:0]
			})
			if allocs != 0 {
				t.Fatalf("wire-name-octets=%d: allocations/query=%g", len(packet)-16, allocs)
			}
			if fast.Stats().Fast != 1002 {
				t.Fatal("allocation check did not exercise fast path")
			}
			t.Logf("type=%s wire-name-octets=%d contains-uppercase=%t allocations/query=0", dns.TypeToString[qtype], len(packet)-16, name != strings.ToLower(name))
		}
	}
}

func fastNameFixture(tb testing.TB, name string, qtype uint16) (*Server, *Server, []byte) {
	tb.Helper()
	text := strings.Join([]string{
		"example.test. 300 IN SOA ns.example.test. hostmaster.example.test. 1 3600 600 86400 30",
		"example.test. 300 IN NS ns.example.test.",
		"ns.example.test. 300 IN A 192.0.2.53",
		name + " 60 IN A 192.0.2.2", name + " 60 IN AAAA 2001:db8::2", "",
	}, "\n")
	zone, err := Compile(ZoneConfig{Origin: "example.test.", Records: recordsFor(tb, text)})
	if err != nil {
		tb.Fatal(err)
	}
	clock := timeshim.NewFake(time.Date(2026, time.December, 22, 0, 0, 0, 0, time.UTC))
	fast := New(Config{Clock: clock, DisableLimits: true})
	general := New(Config{Clock: clock, DisableLimits: true, DisableFast: true})
	for _, server := range []*Server{fast, general} {
		if publishErr := server.Publish(zone); publishErr != nil {
			tb.Fatal(publishErr)
		}
	}
	packet, err := question(name, qtype, false).Pack()
	if err != nil {
		tb.Fatal(err)
	}
	return fast, general, packet
}

func TestFastZoneSelectionMatchesGeneral(t *testing.T) {
	for _, root := range []bool{false, true} {
		view := &catalog{zones: map[string]*Zone{"example.test.": {}, "sub.example.test.": {}}}
		if root {
			view.zones["."] = &Zone{}
		}
		for _, name := range []string{".", "outside.test.", "test.", "example.test.", "a.example.test.", "a.sub.example.test."} {
			for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
				if fastZone(view, []byte(name)) != view.find(name, qtype) {
					t.Fatalf("zone selection differs for %s/%d with root zone=%t", name, qtype, root)
				}
			}
		}
	}
}
