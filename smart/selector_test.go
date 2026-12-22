package smart

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"testing"
	"unsafe"
)

func address(s string) Address {
	return Address{Addr: netip.MustParseAddr(s), ValidUntil: 1_000_000, Health: Availability{State: Up, FreshUntil: 900_000, LastGoodUntil: 950_000}}
}

func config(n int) Config {
	c := Config{Seed: 987654321, Generation: 9, ValidUntil: 1_000_000, TTLSeconds: 60, Answers: 2, MinActive: 1, AllowLastGood: true}
	for i := 1; i <= n; i++ {
		c.Candidates = append(c.Candidates, Candidate{NodeID: uint64(i), ValidUntil: 1_000_000, LoadUntil: 900_000, Weight: 1, Eligible: true, V4: Endpoint{Addresses: []Address{address(fmt.Sprintf("203.0.113.%d", i))}}, V6: Endpoint{Addresses: []Address{address(fmt.Sprintf("2001:db8::%x", i))}}})
	}
	return c
}

func mustCompile(tb testing.TB, c Config) *Selector {
	tb.Helper()
	s, err := Compile(c)
	if err != nil {
		tb.Fatal(err)
	}
	return s
}
func query() Query                             { return Query{Now: 10_000, Family: IPv4, Bucket: 24} }
func selectAnswer(s *Selector, q Query) Answer { var out Answer; s.Select(q, &out); return out }

func TestHardGates(t *testing.T) {
	cases := []struct {
		name string
		edit func(*Candidate)
	}{
		{"ineligible", func(c *Candidate) { c.Eligible = false }},
		{"zero_weight", func(c *Candidate) { c.Weight = 0 }},
		{"known_down", func(c *Candidate) { c.V4.Addresses[0].Health.State = Down }},
		{"candidate_deadline", func(c *Candidate) { c.ValidUntil = query().Now }},
		{"address_deadline", func(c *Candidate) { c.V4.Addresses[0].ValidUntil = query().Now }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := config(2)
			c.MinActive = 2
			tc.edit(&c.Candidates[0])
			c.Candidates[1].Full = true
			a := selectAnswer(mustCompile(t, c), query())
			if a.Count != 1 || a.Choices()[0].NodeID != 2 || !a.UnderMin || !a.IgnoredFull {
				t.Fatalf("hard gate resurrected: %+v", a)
			}
		})
	}
}

func TestRegionSaturationAndSkip(t *testing.T) {
	c := config(3)
	c.Rules = []Rule{{Nodes: []uint64{1}}, {Nodes: []uint64{2}}}
	c.Candidates[0].Full = true
	q := query()
	q.MatchedRules = 3
	a := selectAnswer(mustCompile(t, c), q)
	if a.Count != 1 || a.Choices()[0].NodeID != 2 || a.MatchedRule != 1 || a.IgnoredFull {
		t.Fatalf("saturated region should skip: %+v", a)
	}
	for i := range c.Candidates {
		c.Candidates[i].Full = true
	}
	a = selectAnswer(mustCompile(t, c), q)
	if a.Count != 1 || a.Choices()[0].NodeID != 1 || !a.IgnoredFull || a.MatchedRule != 0 {
		t.Fatalf("global all-full should ignore: %+v", a)
	}
}

func TestStaleSaturationIsUnknown(t *testing.T) {
	c := config(2)
	c.Candidates[0].Full = true
	c.Candidates[0].LoadUntil = query().Now
	a := selectAnswer(mustCompile(t, c), query())
	if a.Count != 2 || !a.LoadUnknown || a.IgnoredFull {
		t.Fatalf("old full observation persisted: %+v", a)
	}
	c.Candidates[0].LoadUntil = 0
	if _, err := Compile(c); err == nil {
		t.Fatal("full without a freshness deadline accepted")
	}
}

func TestPriorityMinimumAndRegionExpansion(t *testing.T) {
	c := config(3)
	c.Candidates[1].Priority = 1
	c.Candidates[2].Priority = 2
	a := selectAnswer(mustCompile(t, c), query())
	if a.Count != 1 || a.Choices()[0].NodeID != 1 {
		t.Fatalf("backup filled desired count: %+v", a)
	}
	c.MinActive = 2
	a = selectAnswer(mustCompile(t, c), query())
	if a.Count != 2 || a.Choices()[0].NodeID != 1 || a.Choices()[1].NodeID != 2 {
		t.Fatalf("backup minimum: %+v", a)
	}
	c.Rules = []Rule{{Nodes: []uint64{1}}}
	q := query()
	q.MatchedRules = 1
	a = selectAnswer(mustCompile(t, c), q)
	if a.Count != 1 || !a.UnderMin || a.RegionExpanded {
		t.Fatalf("implicit cross-region: %+v", a)
	}
	c.AllowRegionFallbackToMin = true
	a = selectAnswer(mustCompile(t, c), q)
	if a.Count != 2 || a.UnderMin || !a.RegionExpanded {
		t.Fatalf("explicit expansion: %+v", a)
	}
	c.Candidates[0].V4.Addresses[0].Health.State = Down
	a = selectAnswer(mustCompile(t, c), q)
	if a.Count != 2 || a.MatchedRule != -1 || a.Choices()[0].NodeID != 2 {
		t.Fatalf("empty row must use global: %+v", a)
	}
}

func TestLastGoodIsBoundedAndNeverMixed(t *testing.T) {
	c := config(2)
	c.MinActive = 2
	c.Candidates[0].V4.Addresses[0].Health = Availability{State: Unknown, LastGoodUntil: 20_000}
	a := selectAnswer(mustCompile(t, c), query())
	if a.Count != 1 || a.Choices()[0].NodeID != 2 || a.Basis != BasisHealthy {
		t.Fatalf("mixed stale with healthy: %+v", a)
	}
	c.Candidates[1].V4.Addresses[0].Health = Availability{State: Down, LastGoodUntil: 999_999}
	s := mustCompile(t, c)
	a = selectAnswer(s, query())
	if a.Count != 1 || a.Choices()[0].NodeID != 1 || a.Basis != BasisLastGood || a.TTLSeconds != 10 {
		t.Fatalf("bad fallback: %+v", a)
	}
	q := query()
	q.Now = 20_000
	a = selectAnswer(s, q)
	if a.Count != 0 || a.Status != NoEligible || a.Basis != BasisNone {
		t.Fatalf("expired fallback revived: %+v", a)
	}
	c.AllowLastGood = false
	a = selectAnswer(mustCompile(t, c), query())
	if a.Count != 0 {
		t.Fatal("disabled fallback used")
	}
}

func TestDeadlinesAndTTL(t *testing.T) {
	c := config(2)
	c.Candidates[0].ValidUntil = 15_999
	c.Candidates[1].V4.Addresses[0].ValidUntil = 18_999
	for i := range c.Candidates {
		c.Candidates[i].V4.Addresses[0].Health.FreshUntil = 10_001
	}
	a := selectAnswer(mustCompile(t, c), query())
	if a.Count != 2 || a.TTLSeconds != 5 {
		t.Fatalf("candidate TTL cap: %+v", a)
	}
	c.Candidates[0].ValidUntil = 1_000_000
	c.Candidates[1].V4.Addresses[0].ValidUntil = 1_000_000
	a = selectAnswer(mustCompile(t, c), query())
	if a.TTLSeconds != 60 {
		t.Fatalf("freshness incorrectly capped TTL: %+v", a)
	}
	c.ValidUntil = 10_500
	s := mustCompile(t, c)
	a = selectAnswer(s, query())
	if a.TTLSeconds != 0 || a.Count != 2 {
		t.Fatalf("subsecond lease: %+v", a)
	}
	q := query()
	q.Now = 10_500
	a = selectAnswer(s, q)
	if a.Status != ViewExpired || a.Count != 0 {
		t.Fatal("expired view served")
	}
}

func TestPerAddressHealthAndDedup(t *testing.T) {
	c := config(3)
	c.MinActive = 2
	bad := address("203.0.113.99")
	bad.Health.State = Down
	c.Candidates[0].V4.Addresses = append(c.Candidates[0].V4.Addresses, bad)
	c.Candidates[1].V4.Addresses[0].Addr = c.Candidates[0].V4.Addresses[0].Addr
	s := mustCompile(t, c)
	for bucket := range uint64(1000) {
		q := query()
		q.Bucket = bucket
		a := selectAnswer(s, q)
		if a.Count != 2 || a.Choices()[0].Address == a.Choices()[1].Address {
			t.Fatalf("duplicate or missing refill: %+v", a)
		}
		for _, v := range a.Choices() {
			if v.Address == bad.Addr {
				t.Fatal("bad sibling IP selected")
			}
		}
	}
}

func TestFamilySharedRankingAndMissingFamily(t *testing.T) {
	c := config(6)
	c.Answers = 6
	c.MinActive = 6
	s := mustCompile(t, c)
	for bucket := range uint64(50) {
		q := query()
		q.Bucket = bucket
		a := selectAnswer(s, q)
		q.Family = IPv6
		b := selectAnswer(s, q)
		for i := range a.Count {
			if a.Choices()[i].NodeID != b.Choices()[i].NodeID {
				t.Fatal("family entered node ranking seed")
			}
		}
	}
	c.Candidates[2].V6.Addresses = nil
	c.Candidates[4].V6.Addresses[0].Health.State = Down
	s = mustCompile(t, c)
	q := query()
	a := selectAnswer(s, q)
	q.Family = IPv6
	b := selectAnswer(s, q)
	j := 0
	for i := range a.Count {
		id := a.Choices()[i].NodeID
		if id == 3 || id == 5 {
			continue
		}
		if b.Choices()[j].NodeID != id {
			t.Fatal("common relative node order changed")
		}
		j++
	}
	if b.Count != 4 {
		t.Fatal("family endpoint filtering failed")
	}
}

func TestCompileOwnsAndCanonicalizesInputs(t *testing.T) {
	c := config(4)
	c.Rules = []Rule{{Nodes: []uint64{3, 1, 2}}}
	q := query()
	q.MatchedRules = 1
	s := mustCompile(t, c)
	want := selectAnswer(s, q)
	for i, j := 0, len(c.Candidates)-1; i < j; i, j = i+1, j-1 {
		c.Candidates[i], c.Candidates[j] = c.Candidates[j], c.Candidates[i]
	}
	if got := selectAnswer(mustCompile(t, c), q); got != want {
		t.Fatalf("input ordering changed result\n%+v\n%+v", got, want)
	}
	c.Rules[0].Nodes[0] = 4
	c.Candidates[0].V4.Addresses[0].Addr = netip.MustParseAddr("192.0.2.8")
	c.Candidates[0].Eligible = false
	if got := selectAnswer(s, q); got != want {
		t.Fatal("input mutation changed compiled snapshot")
	}
}

func TestWeightsOnNodeNotAddresses(t *testing.T) {
	c := config(2)
	c.Answers = 1
	c.Candidates[0].Weight = 3
	c.Candidates[1].V4.Addresses = append(c.Candidates[1].V4.Addresses, address("198.51.100.1"), address("198.51.100.2"), address("198.51.100.3"))
	s := mustCompile(t, c)
	ones := 0
	for b := range uint64(100_000) {
		q := query()
		q.Bucket = b
		a := selectAnswer(s, q)
		if a.Choices()[0].NodeID == 1 {
			ones++
		}
	}
	if ones < 74_000 || ones > 76_000 {
		t.Fatalf("3:1 deterministic distribution: node 1 = %d/100000", ones)
	}
	t.Logf("fixed 100000 buckets, weight 3:1: node1=%d, node2=%d", ones, 100000-ones)
	c.Answers = 2
	s = mustCompile(t, c)
	for b := range uint64(100) {
		q := query()
		q.Bucket = b
		if selectAnswer(s, q).Count != 2 {
			t.Fatal("two answers should include both nodes")
		}
	}
}

func TestCompileRejectsInvalidInput(t *testing.T) {
	cases := []func(*Config){
		func(c *Config) { c.MinActive = 3 }, func(c *Config) { c.Answers = 9; c.Limits.MaxAnswers = 8 }, func(c *Config) { c.ValidUntil = 0 },
		func(c *Config) { c.Candidates[0].NodeID = 0 }, func(c *Config) { c.Candidates[1].NodeID = 1 }, func(c *Config) { c.Candidates[0].ValidUntil = 0 },
		func(c *Config) { c.Candidates[0].Weight = defaultWeight + 1 }, func(c *Config) { c.Rules = []Rule{{Nodes: []uint64{99}}} },
		func(c *Config) { c.Candidates[0].V4.Addresses[0].Addr = netip.MustParseAddr("127.0.0.1") },
		func(c *Config) { c.Candidates[0].V4.Addresses[0].Addr = netip.MustParseAddr("10.0.0.1") },
		func(c *Config) { c.Candidates[0].V4.Addresses[0].Addr = netip.MustParseAddr("2001:db8::1") },
		func(c *Config) { c.Candidates[0].V4.Addresses[0].ValidUntil = 0 },
		func(c *Config) {
			c.Candidates[0].V4.Addresses = append(c.Candidates[0].V4.Addresses, c.Candidates[0].V4.Addresses[0])
		},
	}
	for i, edit := range cases {
		c := config(2)
		edit(&c)
		if _, err := Compile(c); err == nil {
			t.Fatalf("case %d accepted", i)
		}
	}
	c := config(65)
	c.Limits.MaxCandidates = 64
	if _, err := Compile(c); err == nil {
		t.Fatal("node limit ignored")
	}
}

func TestZeroAllocationAndConcurrentRead(t *testing.T) {
	s := mustCompile(t, config(64))
	q := query()
	var out Answer
	if got := testing.AllocsPerRun(1000, func() { s.Select(q, &out) }); got != 0 {
		t.Fatalf("query allocs = %v", got)
	}
	want := out
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				var a Answer
				s.Select(q, &a)
				if !reflect.DeepEqual(a, want) {
					t.Error("concurrent result differs")
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestExplainAndInvalidQuery(t *testing.T) {
	c := config(2)
	c.Candidates[0].Eligible = false
	s := mustCompile(t, c)
	var e Explanation
	s.Explain(query(), &e)
	if e.Count != 2 || e.Reasons[0]&Ineligible == 0 || e.Answer.Count != 1 {
		t.Fatalf("bad explanation: %+v", e)
	}
	for _, q := range []Query{{Now: -1, Family: IPv4}, {Now: 1, Family: 0}} {
		if selectAnswer(s, q).Status != InvalidQuery {
			t.Fatal("bad query accepted")
		}
	}
	if _, ok := s.NodeID(-1); ok {
		t.Fatal("bad index")
	}
	if _, ok := s.NodeID(2); ok {
		t.Fatal("bad index")
	}
	if s.NodeCount() != 2 {
		t.Fatal("node count")
	}
}

func TestLiveCompiledMemory(t *testing.T) {
	for _, n := range []int{1, 8, 32, 64} {
		s := mustCompile(t, config(n))
		bytes := unsafe.Sizeof(*s) + uintptr(cap(s.nodes))*unsafe.Sizeof(candidate{}) + uintptr(cap(s.rules))*8 + uintptr(cap(s.weightTree))*8
		t.Logf("nodes=%d live_struct_and_backing_arrays_bytes=%d (allocator overhead excluded)", n, bytes)
	}
}

func TestFenwickPermutationMatchesLinearReference(t *testing.T) {
	for n := 1; n <= inlineCandidates; n++ {
		c := config(n)
		for i := range c.Candidates {
			c.Candidates[i].Weight = uint32((i*7919 + n*23) % 100)
		}
		s := mustCompile(t, c)
		for bucket := range uint64(20) {
			var got [inlineCandidates]int
			count := s.rank(bucket, got[:])
			r := stream{state: s.seed ^ bucket ^ 0x16e45d67a8b9c021}
			chosen := make(map[int]bool, n)
			for k := range count {
				total := uint64(0)
				for i := range n {
					if !chosen[i] {
						total += uint64(s.nodes[i].weight)
					}
				}
				ticket := r.below(total)
				selected := -1
				for i := range n {
					if chosen[i] {
						continue
					}
					w := uint64(s.nodes[i].weight)
					if ticket < w {
						selected = i
						break
					}
					ticket -= w
				}
				if selected < 0 || selected >= n {
					t.Fatalf("invalid reference index %d", selected)
					return
				}
				if got[k] != selected {
					t.Fatalf("tree mismatch n=%d bucket=%d position=%d", n, bucket, k)
				}
				chosen[selected] = true
			}
		}
	}
}

func TestAlgorithmVersion(t *testing.T) {
	// Servers advertising the same version must agree on the order for a
	// fixed seed and bucket. A new version needs its own golden order here.
	golden := map[int][]int{
		1: {4, 6, 0, 1, 5, 7, 2, 3},
	}
	want, ok := golden[AlgorithmVersion]
	if !ok {
		t.Fatalf("no golden order for algorithm version %d", AlgorithmVersion)
	}
	s := mustCompile(t, config(8))
	var got [inlineCandidates]int
	n := s.rank(24, got[:])
	if !slices.Equal(got[:n], want) {
		t.Fatalf("algorithm %d ranked nodes %v, want %v", AlgorithmVersion, got[:n], want)
	}
}

func TestLargePolicy(t *testing.T) {
	c := config(100)
	c.Answers = 90
	c.MinActive = 70
	c.Rules = make([]Rule, 90)
	c.Rules[89] = Rule{Nodes: []uint64{c.Candidates[99].NodeID}}
	c.Candidates[0].V4.Addresses = append(c.Candidates[0].V4.Addresses, address("192.0.2.1"), address("192.0.2.2"), address("192.0.2.3"), address("192.0.2.4"))
	s := mustCompile(t, c)
	var e Explanation
	s.Explain(query(), &e)
	q := query()
	q.RuleWords = []uint64{1 << 25}
	var filtered Answer
	s.Select(q, &filtered)
	if filtered.MatchedRule != 89 || !filtered.RouteMask.Contains(99) {
		t.Error(filtered.MatchedRule)
	}
	if e.Count != 100 || e.Answer.Count != 90 {
		t.Fatal(e.Count, e.Answer.Count)
	}
}
