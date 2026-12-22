package authdns

import (
	"context"
	"net/netip"
	"testing"

	"github.com/djylb/authdns/smart"
	"github.com/miekg/dns"
)

type smartRuntime struct {
	health smart.Availability
	load   smart.LoadState
}

func (r smartRuntime) Generation() uint64                          { return 1 }
func (r smartRuntime) Health(id uint64) (smart.Availability, bool) { return r.health, id == 701 }
func (r smartRuntime) Load(id uint64) (smart.LoadState, bool)      { return r.load, id == 7 }

func TestSmartAdapterCapturesView(t *testing.T) {
	_, zone, clock := fixtureServer(t, false)
	now := clock.Now().UnixMilli()
	config := smart.DefaultConfig(now + 3_600_000)
	config.Candidates = []smart.Candidate{{
		NodeID: 7, Weight: 100, ValidUntil: now + 3_600_000,
		Eligible: true,
		V4:       smart.Endpoint{Addresses: []smart.Address{{Addr: netip.MustParseAddr("192.0.2.7"), TargetID: 701, ValidUntil: now + 3_600_000}}},
	}}
	selector, err := smart.Compile(config)
	if err != nil {
		t.Fatal(err)
	}
	view := SmartView{Selector: selector, Runtime: smartRuntime{health: smart.Availability{State: smart.Up, FreshUntil: now + 40000, LastGoodUntil: now + 310000}, load: smart.LoadState{Until: now + 40000}}}
	var captures, acquired int
	resolver := SmartResolver(func(query Query) (SmartView, error) {
		acquired++
		return query.Data.(SmartView), nil
	})
	compiled, err := Compile(ZoneConfig{Origin: zone.Origin(), Records: zone.Records(), Dynamic: []DynamicRRSet{{Name: "www", Type: dns.TypeA, Resolver: resolver}}})
	if err != nil {
		t.Fatal(err)
	}
	server := New(Config{Clock: clock, Capture: func(_ context.Context, _ Query) (any, error) { captures++; return view, nil }})
	if err = server.Publish(compiled); err != nil {
		t.Fatal(err)
	}
	reply := server.Answer(t.Context(), question("alias.example.test.", dns.TypeA, true), Client{Address: netip.MustParseAddr("198.51.100.8")})
	if len(reply.Answer) != 2 || reply.Answer[1].(*dns.A).A.String() != "192.0.2.7" || captures != 1 || acquired != 1 {
		t.Fatalf("captures=%d acquired=%d response=%s", captures, acquired, reply)
	}
}
