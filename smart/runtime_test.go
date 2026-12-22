package smart

import (
	"fmt"
	"maps"
	"sync"
	"testing"
)

// Immutable maps model a caller-supplied snapshot. Production should
// adapt its existing snapshots instead of creating this second map storage.
type testRuntime struct {
	generation uint64
	loads      map[uint64]LoadState
	health     map[uint64]Availability
}

func (r *testRuntime) Generation() uint64                    { return r.generation }
func (r *testRuntime) Load(id uint64) (LoadState, bool)      { v, ok := r.loads[id]; return v, ok }
func (r *testRuntime) Health(id uint64) (Availability, bool) { v, ok := r.health[id]; return v, ok }

func runtimeConfig(n int) (Config, *testRuntime) {
	c := config(n)
	c.RequireRuntime = true
	r := &testRuntime{generation: 123, loads: make(map[uint64]LoadState), health: make(map[uint64]Availability)}
	id := uint64(1)
	for i := range c.Candidates {
		n := &c.Candidates[i]
		r.loads[n.NodeID] = LoadState{Full: n.Full, Until: n.LoadUntil}
		for _, e := range []*Endpoint{&n.V4, &n.V6} {
			for j := range e.Addresses {
				e.Addresses[j].TargetID = id
				r.health[id] = e.Addresses[j].Health
				id++
			}
		}
	}
	return c, r
}

func cloneRuntime(r *testRuntime) *testRuntime {
	n := &testRuntime{generation: r.generation + 1, loads: make(map[uint64]LoadState), health: make(map[uint64]Availability)}
	maps.Copy(n.loads, r.loads)
	maps.Copy(n.health, r.health)
	return n
}

func runtimeAnswer(s *Selector, q Query, r RuntimeReader) Answer {
	var out Answer
	s.SelectWithRuntime(q, r, &out)
	return out
}

func TestRuntimeRequiredMissingAndInvalid(t *testing.T) {
	c, r := runtimeConfig(1)
	s := mustCompile(t, c)
	if a := selectAnswer(s, query()); a.Status != RuntimeUnavailable || a.Count != 0 {
		t.Fatalf("static fallback: %+v", a)
	}
	if a := runtimeAnswer(s, query(), nil); a.Status != RuntimeUnavailable {
		t.Fatal("nil runtime accepted")
	}
	var e Explanation
	s.Explain(query(), &e)
	if e.Answer.Status != RuntimeUnavailable || e.Count != 0 {
		t.Fatal("Explain reported stale embedded state")
	}
	s.ExplainWithRuntime(query(), nil, &e)
	if e.Answer.Status != RuntimeUnavailable || e.Count != 0 {
		t.Fatal("nil Explain runtime accepted")
	}
	key := c.Candidates[0].V4.Addresses[0].TargetID
	delete(r.health, key)
	if a := runtimeAnswer(s, query(), r); a.Count != 0 || a.Basis != BasisNone {
		t.Fatalf("missing runtime used embedded grace: %+v", a)
	}
	for _, bad := range []Availability{{State: 99}, {State: Up, FreshUntil: -1}, {State: Up, FreshUntil: 999999, LastGoodUntil: -1}} {
		r.health[key] = bad
		if a := runtimeAnswer(s, query(), r); a.Count != 0 {
			t.Fatal("invalid runtime used")
		}
	}
	c.Candidates[0].V4.Addresses[0].TargetID = 0
	if _, err := Compile(c); err == nil {
		t.Fatal("missing target identity accepted")
	}
	c.RequireRuntime = false
	s = mustCompile(t, c)
	r.health[0] = Availability{State: Up, FreshUntil: 999999, LastGoodUntil: 999999}
	if a := runtimeAnswer(s, query(), r); a.Count != 0 {
		t.Fatal("zero target ID read health key zero")
	}
}

func TestRuntimeOverrideRespectsHardGatesAndTargetGeneration(t *testing.T) {
	c, r := runtimeConfig(2)
	c.Candidates[0].V4.Addresses[0].Health.State = Down
	s := mustCompile(t, c)
	a := runtimeAnswer(s, query(), r)
	if a.Count != 2 || a.RuntimeGeneration != 123 || a.Generation != c.Generation {
		t.Fatalf("runtime did not replace embedded state: %+v", a)
	}
	c.Candidates[0].Eligible = false
	s = mustCompile(t, c)
	a = runtimeAnswer(s, query(), r)
	if a.Count != 1 || a.Choices()[0].NodeID != 2 {
		t.Fatal("runtime bypassed hard gate")
	}
	c.Candidates[0].Eligible = true
	c.Candidates[0].ValidUntil = query().Now
	s = mustCompile(t, c)
	if runtimeAnswer(s, query(), r).Count != 1 {
		t.Fatal("runtime extended authority")
	}
	c.Candidates[0].ValidUntil = 1_000_000
	c.Candidates[0].V4.Addresses[0].TargetID = 99999
	s = mustCompile(t, c)
	if runtimeAnswer(s, query(), r).Count != 1 {
		t.Fatal("old target generation revived new address")
	}
	c.Candidates[0].V4.Addresses[0].TargetID = c.Candidates[1].V4.Addresses[0].TargetID
	if _, err := Compile(c); err == nil {
		t.Fatal("duplicate target identity accepted")
	}
}

func TestRuntimeRenewalWithoutRecompileAndOldViewIsStable(t *testing.T) {
	c, old := runtimeConfig(2)
	for id := range old.health {
		old.health[id] = Availability{State: Up, FreshUntil: 11_000, LastGoodUntil: 20_000}
	}
	s := mustCompile(t, c)
	before := runtimeAnswer(s, query(), old)
	renewed := cloneRuntime(old)
	for id := range renewed.health {
		renewed.health[id] = Availability{State: Up, FreshUntil: 50_000, LastGoodUntil: 330_000}
	}
	q := query()
	q.Now = 30_000
	if a := runtimeAnswer(s, q, old); a.Count != 0 {
		t.Fatal("old snapshot was silently refreshed")
	}
	if a := runtimeAnswer(s, q, renewed); a.Count != 2 || a.RuntimeGeneration != 124 {
		t.Fatalf("renewal needs recompile: %+v", a)
	}
	if a := runtimeAnswer(s, query(), old); a != before {
		t.Fatal("new runtime mutated old view")
	}
	// The same compiled selector pointer serves either complete runtime view.
	var explanation Explanation
	s.ExplainWithRuntime(q, renewed, &explanation)
	if explanation.Answer != runtimeAnswer(s, q, renewed) {
		t.Fatal("preview and query engines diverged")
	}
}

func TestRuntimeLoadAndLastGoodDeadlines(t *testing.T) {
	c, r := runtimeConfig(2)
	s := mustCompile(t, c)
	r.loads[1] = LoadState{Full: true, Until: 20_000}
	if a := runtimeAnswer(s, query(), r); a.Count != 1 || a.Choices()[0].NodeID != 2 {
		t.Fatal("runtime full ignored")
	}
	r.loads[1] = LoadState{Full: true, Until: 10_000}
	if a := runtimeAnswer(s, query(), r); a.Count != 2 || !a.LoadUnknown || a.IgnoredFull {
		t.Fatalf("stale load: %+v", a)
	}
	r.loads[1] = LoadState{Full: true, Until: -1}
	if a := runtimeAnswer(s, query(), r); a.Count != 2 || !a.LoadUnknown {
		t.Fatal("invalid load not unknown")
	}
	for id := range r.health {
		r.health[id] = Availability{State: Unknown, LastGoodUntil: 20_000}
	}
	a := runtimeAnswer(s, query(), r)
	if a.Count != 2 || a.Basis != BasisLastGood || a.TTLSeconds != 10 {
		t.Fatalf("embedded fallback deadline used: %+v", a)
	}
	q := query()
	q.Now = 20_000
	if runtimeAnswer(s, q, r).Count != 0 {
		t.Fatal("runtime last-good expired")
	}
}

func TestRuntimeFamilyIndependenceAndZeroAllocConcurrent(t *testing.T) {
	c, r := runtimeConfig(8)
	delete(r.health, c.Candidates[0].V6.Addresses[0].TargetID)
	c.Answers = 8
	c.MinActive = 8
	s := mustCompile(t, c)
	a := runtimeAnswer(s, query(), r)
	q := query()
	q.Family = IPv6
	b := runtimeAnswer(s, q, r)
	if a.Count != 8 || b.Count != 7 {
		t.Fatal("one family contaminated other")
	}
	var out Answer
	q = query()
	if allocs := testing.AllocsPerRun(1000, func() { s.SelectWithRuntime(q, r, &out) }); allocs != 0 {
		t.Fatalf("runtime query allocs=%v", allocs)
	}
	want := out
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				if got := runtimeAnswer(s, q, r); got != want {
					t.Error("immutable runtime read raced")
					return
				}
			}
		})
	}
	wg.Wait()
}

func BenchmarkSelectWithRuntime(b *testing.B) {
	for _, n := range []int{8, 64} {
		b.Run(fmt.Sprintf("nodes_%d", n), func(b *testing.B) {
			c, r := runtimeConfig(n)
			s := mustCompile(b, c)
			q := query()
			var out Answer
			b.ReportAllocs()
			for b.Loop() {
				s.SelectWithRuntime(q, r, &out)
				q.Bucket++
			}
			if out.Status != AnswerOK {
				b.Fatal(out.Status)
			}
		})
	}
}

func FuzzRuntimeMissingNeverResurrects(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7}, uint64(1))
	f.Fuzz(func(t *testing.T, data []byte, bucket uint64) {
		if len(data) == 0 {
			return
		}
		if len(data) > inlineCandidates {
			data = data[:inlineCandidates]
		}
		c, r := runtimeConfig(len(data))
		c.Answers = inlineAnswers
		for i, x := range data {
			id := c.Candidates[i].V4.Addresses[0].TargetID
			switch x % 4 {
			case 0:
				delete(r.health, id)
			case 1:
				r.health[id] = Availability{State: Down, LastGoodUntil: 999999}
			case 2:
				r.health[id] = Availability{State: Unknown, LastGoodUntil: 20_000}
			}
			if x&16 != 0 {
				c.Candidates[i].Eligible = false
			}
		}
		s := mustCompile(t, c)
		q := query()
		q.Bucket = bucket
		a := runtimeAnswer(s, q, r)
		for _, v := range a.Choices() {
			n := c.Candidates[v.NodeID-1]
			h, ok := r.health[n.V4.Addresses[0].TargetID]
			if !ok || h.State == Down || !n.Eligible {
				t.Fatal("runtime missing/down or hard gate bypassed")
			}
		}
		if a != runtimeAnswer(s, q, r) {
			t.Fatal("runtime result nondeterministic")
		}
	})
}
