package smart

import (
	"net/netip"
	"testing"
	"time"
)

func TestRouteModes(t *testing.T) {
	c := config(4)
	c.Candidates[0].V4.Addresses[0].Health.State = Down
	selector := mustCompile(t, c)
	p := netip.MustParsePrefix("192.0.2.0/24")
	q := query()
	q.Prefix = p
	r := &Routing{Locations: Locations{p: {}}, Sites: map[uint64]Site{1: {}, 2: {Point: Point{Longitude: 10}}, 3: {Point: Point{Longitude: 15}, Bias: 50}}}
	q.Routing = r
	a := selectAnswer(selector, q)
	if a.Choices()[0].NodeID != 3 || a.Choices()[1].NodeID != 2 {
		t.Fatal(a)
	}
	r.Latency = Measurements{p: {4: {Delay: time.Millisecond, Until: q.Now + 2000}, 2: {Delay: 0, Until: q.Now}}}
	a = selectAnswer(selector, q)
	if a.Choices()[0].NodeID != 4 || a.Choices()[1].NodeID != 3 || a.TTLSeconds != 2 {
		t.Fatal(a)
	}
	q.Prefix = netip.Prefix{}
	var seed uint64
	r.MultiValue = true
	r.Random = func() uint64 { seed++; return seed }
	seen := map[uint64]bool{}
	for range 100 {
		a = selectAnswer(selector, q)
		if a.Count != 2 || a.Choices()[0].NodeID == a.Choices()[1].NodeID || a.Choices()[1].NodeID == 1 {
			t.Fatal(a)
		}
		seen[a.Choices()[0].NodeID] = true
	}
	if len(seen) != 3 || seen[1] {
		t.Fatal(seen)
	}
}
