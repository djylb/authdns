package smart

import (
	"bytes"
	"encoding/gob"
	"testing"
)

func collector(tb testing.TB) *Collector {
	tb.Helper()
	c, err := NewCollector([]Reporter{{ID: 1, Generation: 1, Source: Self}, {ID: 2, Generation: 1, Source: Peer}, {ID: 3, Generation: 1, Source: External}}, 30_000, 2_000)
	if err != nil {
		tb.Fatal(err)
	}
	return c
}
func observation(id, seq uint64, at int64, state State) Observation {
	return Observation{ReporterID: id, Generation: 1, Sequence: seq, At: at, Until: at + 30_000, State: state}
}
func observe(tb testing.TB, c *Collector, r Observation) {
	tb.Helper()
	ok, err := c.Observe(r.At, r)
	if !ok || err != nil {
		tb.Fatalf("observe: %tb %v", ok, err)
	}
}
func merge(tb testing.TB, c *Collector, now int64) Evidence {
	tb.Helper()
	e, err := c.Merge(now, DefaultMergePolicy())
	if err != nil {
		tb.Fatal(err)
	}
	return e
}
func advance(tb testing.TB, prev HealthState, e Evidence, now int64) HealthState {
	tb.Helper()
	h, err := NextHealth(prev, e, now, DefaultHealthPolicy())
	if err != nil {
		tb.Fatal(err)
	}
	return h
}

func TestCollectorDedupAndGeneration(t *testing.T) {
	c := collector(t)
	r := observation(2, 2, 6000, Down)
	observe(t, c, r)
	if ok, err := c.Observe(6000, r); ok || err != nil {
		t.Fatalf("duplicate is not no-op: %t %v", ok, err)
	}
	cases := []Observation{observation(99, 1, 6000, Down), observation(2, 1, 1000, Up), observation(2, 2, 6000, Up), observation(2, 3, 1000, Up), observation(2, 3, 100_000, Up)}
	wrongGen := observation(2, 3, 7000, Up)
	wrongGen.Generation = 2
	cases = append(cases, wrongGen)
	long := observation(2, 3, 7000, Up)
	long.Until++
	cases = append(cases, long)
	for i, r := range cases {
		if ok, err := c.Observe(7000, r); ok || err == nil {
			t.Fatalf("case %d accepted", i)
		}
	}
	if e := merge(t, c, 6000); e.State != Unknown || e.RemoteDown != 1 {
		t.Fatalf("single external failure voted down: %+v", e)
	}
}

func TestMergeSourcesConflictsAndExpiry(t *testing.T) {
	c := collector(t)
	observe(t, c, observation(1, 1, 1000, Up))
	if e := merge(t, c, 1000); e.State != Up || !e.SelfOnly {
		t.Fatalf("self-only should be labelled: %+v", e)
	}
	observe(t, c, observation(2, 1, 1000, Down))
	if e := merge(t, c, 1000); e.State != Unknown {
		t.Fatal("self overrode remote uncertainty")
	}
	observe(t, c, observation(3, 1, 1000, Down))
	if e := merge(t, c, 1000); e.State != Down || e.SelfOnly {
		t.Fatalf("two independent fail votes: %+v", e)
	}
	observe(t, c, observation(2, 2, 6000, Up))
	if e := merge(t, c, 6000); e.State != Up {
		t.Fatalf("one good path with subquorum failures: %+v", e)
	}
	observe(t, c, observation(1, 2, 6000, Down))
	if e := merge(t, c, 6000); e.State != Down {
		t.Fatal("fresh self failure not respected")
	}
	if e := merge(t, c, 36_000); e.State != Unknown {
		t.Fatal("expired votes retained")
	}
	c2, err := NewCollector([]Reporter{{ID: 1, Generation: 1, Source: Peer}, {ID: 2, Generation: 1, Source: Peer}, {ID: 3, Generation: 1, Source: External}}, 30_000, 0)
	if err != nil {
		t.Fatal(err)
	}
	observe(t, c2, observation(1, 1, 1000, Down))
	observe(t, c2, observation(2, 1, 1000, Down))
	observe(t, c2, observation(3, 1, 1000, Up))
	if e := merge(t, c2, 1000); e.State != Unknown || !e.Conflict {
		t.Fatalf("conflicting quorum: %+v", e)
	}
}

func TestHysteresisNoDuplicateTickAndRecoveryHold(t *testing.T) {
	c := collector(t)
	h := HealthState{State: Up, FreshUntil: 50_000, LastGoodUntil: 300_000}
	for round := uint64(1); round <= 3; round++ {
		at := int64(1000 + (round-1)*5000)
		observe(t, c, observation(2, round, at, Down))
		observe(t, c, observation(3, round, at, Down))
		e := merge(t, c, at)
		h = advance(t, h, e, at)
		for tick := int64(1); tick <= 100; tick++ {
			h = advance(t, h, e, at+tick)
		}
		if round < 3 && h.State == Down {
			t.Fatal("duplicate ticks caused early down")
		}
	}
	if h.State != Down || h.HoldUntil != 41_000 || !h.RemoteFailure {
		t.Fatalf("failure transition: %+v", h)
	}
	for round := uint64(4); round <= 9; round++ {
		at := int64(1000 + (round-1)*5000)
		observe(t, c, observation(2, round, at, Up))
		observe(t, c, observation(3, round, at, Up))
		h = advance(t, h, merge(t, c, at), at)
		if at < 41_000 && h.State != Down {
			t.Fatal("recovered before hold")
		}
	}
	if h.State != Up || h.LastGoodUntil != 341_000 {
		t.Fatalf("recovery failed: %+v", h)
	}
	if h2 := advance(t, h, Evidence{}, 71_000); h2.State != Unknown || h2.LastGoodUntil != 341_000 {
		t.Fatalf("stale deadline slid: %+v", h2)
	}
}

func TestWholeFreshQuorumRequiredForAnotherFailure(t *testing.T) {
	c := collector(t)
	observe(t, c, observation(2, 1, 1000, Down))
	observe(t, c, observation(3, 1, 1000, Down))
	h := advance(t, HealthState{}, merge(t, c, 1000), 1000)
	for i := uint64(2); i <= 4; i++ {
		at := int64(i * 5000)
		observe(t, c, observation(2, i, at, Down))
		e := merge(t, c, at)
		if e.At != 1000 {
			t.Fatalf("one reporter renewed old quorum: %+v", e)
		}
		h = advance(t, h, e, at)
	}
	if h.Failures != 1 || h.State == Down {
		t.Fatalf("stale quorum counted repeatedly: %+v", h)
	}
}

func TestFailureExpiresButSelfCannotUndoIt(t *testing.T) {
	down := HealthState{State: Down, FreshUntil: 21_000, LastGoodUntil: 999_999, RemoteFailure: true}
	h := advance(t, down, Evidence{}, 20_999)
	if h.State != Down {
		t.Fatal("missing evidence ended a current failure")
	}
	renewed := advance(t, h, Evidence{State: Down, At: 20_999, Until: 50_000}, 20_999)
	if renewed.State != Down || renewed.FreshUntil != 50_000 {
		t.Fatalf("failure not renewed: %+v", renewed)
	}
	h = advance(t, h, Evidence{}, 21_000)
	if h.State != Unknown || h.LastGoodUntil != 0 {
		t.Fatalf("expired failure: %+v", h)
	}
	for i := int64(5); i <= 8; i++ {
		at := i * 5000
		h = advance(t, h, Evidence{State: Up, At: at, Until: at + 30000, SelfOnly: true}, at)
	}
	if h.State != Unknown {
		t.Fatal("self-only recovered externally confirmed failure")
	}
	for i := int64(9); i <= 10; i++ {
		at := i * 5000
		h = advance(t, h, Evidence{State: Up, At: at, Until: at + 30000}, at)
	}
	if h.State != Up || h.RemoteFailure {
		t.Fatalf("remote recovery: %+v", h)
	}
	if _, err := NextHealth(h, Evidence{}, 1, DefaultHealthPolicy()); err == nil {
		t.Fatal("backwards clock accepted")
	}
}

func TestInitialHealthAndValidation(t *testing.T) {
	h := HealthState{}
	h = advance(t, h, Evidence{State: Up, At: 1000, Until: 31000, SelfOnly: true}, 1000)
	if h.State != Unknown {
		t.Fatal("startup should require two distinct successes")
	}
	h = advance(t, h, Evidence{State: Up, At: 6000, Until: 36000, SelfOnly: true}, 6000)
	if h.State != Up || h.LastGoodUntil != 306000 {
		t.Fatalf("startup did not recover: %+v", h)
	}
	if _, err := NewCollector([]Reporter{{ID: 1, Generation: 1, Source: Self}, {ID: 1, Generation: 1, Source: Peer}}, 30000, 0); err == nil {
		t.Fatal("duplicate observer accepted")
	}
	if _, err := NewCollector([]Reporter{{ID: 1, Generation: 1, Source: Self}, {ID: 2, Generation: 1, Source: Self}}, 30000, 0); err == nil {
		t.Fatal("two self observers accepted")
	}
	if _, err := collector(t).Merge(1000, MergePolicy{}); err == nil {
		t.Fatal("invalid merge policy")
	}
	p := DefaultHealthPolicy()
	p.Failures = 0
	if _, err := NextHealth(h, Evidence{}, 6000, p); err == nil {
		t.Fatal("invalid hysteresis policy")
	}
}

func TestIsolatedFailuresDoNotAccumulateWithoutTicks(t *testing.T) {
	h := HealthState{}
	for _, at := range []int64{1000, 100_000, 200_000} {
		h = advance(t, h, Evidence{State: Down, At: at, Until: at + 30_000}, at)
		if h.Failures != 1 || h.State == Down {
			t.Fatalf("isolated failures counted consecutive: %+v", h)
		}
	}
}

func TestRestorePreservesWatermarksAndDeadlines(t *testing.T) {
	c := collector(t)
	r := observation(2, 8, 1000, Down)
	observe(t, c, r)
	saved := c.Checkpoint()
	reporters := []Reporter{{ID: 1, Generation: 1, Source: Self}, {ID: 2, Generation: 1, Source: Peer}, {ID: 3, Generation: 1, Source: External}}
	restored, err := RestoreCollector(reporters, 30_000, 2000, 50_000, saved)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := restored.Observe(50_000, r); ok || err != nil {
		t.Fatal("restored packet counted again")
	}
	if e := merge(t, restored, 50_000); e.State != Unknown {
		t.Fatal("restart extended freshness")
	}
	if ok, err := restored.Observe(50_000, observation(2, 7, 500, Up)); ok || err == nil {
		t.Fatal("restart lost watermark")
	}
}

func TestSharedHealth(t *testing.T) {
	a := Aggregation{Reporters: []Reporter{{ID: 1, Generation: 1, Source: Self}, {ID: 2, Generation: 1, Source: Peer}}, MaxAge: 30000, MaxFuture: 2000, Merge: DefaultMergePolicy(), Health: DefaultHealthPolicy()}
	frame, err := (HealthFrame{}).Advance(7, 6000, a, observation(1, 1, 6000, Up), observation(2, 2, 6000, Up))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = frame.Advance(7, 7000, a, observation(2, 1, 6000, Down)); err == nil {
		t.Fatal("replay")
	}
	next, err := frame.Advance(7, 12000, a, observation(2, 3, 12000, Down))
	if err != nil {
		t.Fatal(err)
	}
	var reader MemoryHealth
	if err = reader.Publish(next.Image(nil)); err != nil {
		t.Fatal(err)
	}
	if err = reader.Publish(frame.Image(nil)); err == nil {
		t.Fatal("regression")
	}
	if frame.Reports[7].Observations[1].Sequence != 2 {
		t.Fatal("mutated frame")
	}
}

func TestCollectorScale(t *testing.T) {
	reporters := make([]Reporter, 100)
	for i := range reporters {
		reporters[i] = Reporter{ID: uint64(i + 1), Generation: 1, Source: Peer}
	}
	c, err := NewCollector(reporters, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range reporters {
		if _, err = c.Observe(2, Observation{ReporterID: r.ID, Generation: 1, At: 1, Until: 10, Sequence: 1, State: Up}); err != nil {
			t.Fatal(err)
		}
	}
	if e, err := c.Merge(2, MergePolicy{FailureQuorum: 70, RecoveryQuorum: 70}); err != nil || e.State != Up {
		t.Fatal(e, err)
	}
	if _, err = RestoreCollector(reporters, 100, 0, 2, c.Checkpoint()); err != nil {
		t.Fatal(err)
	}
}

func TestInterleavedQuorumAfterRestart(t *testing.T) {
	a := Aggregation{
		Reporters: []Reporter{{ID: 2, Generation: 1, Source: Peer}, {ID: 3, Generation: 1, Source: External}},
		MaxAge:    30_000, Merge: DefaultMergePolicy(), Health: DefaultHealthPolicy(),
	}
	a.Merge.RecoveryQuorum = 2
	for _, test := range []struct {
		name  string
		state State
	}{
		{name: "failures", state: Down},
		{name: "recoveries", state: Up},
	} {
		t.Run(test.name, func(t *testing.T) {
			var frame HealthFrame
			for i, at := range []int64{1000, 6000, 11000, 16000, 21000, 26000} {
				r := observation(uint64(2+i%2), uint64(1+i/2), at, test.state)
				next, err := frame.Advance(7, at, a, r)
				if err != nil {
					t.Fatal(err)
				}
				h := next.Targets[7]
				count, threshold := h.Failures, a.Health.Failures
				if test.state == Up {
					count, threshold = h.Successes, a.Health.Successes
				}
				want := min(uint16((i+1)/2), threshold)
				if count != want || (h.State == test.state) != (want == threshold) {
					t.Fatalf("at %d: want %d samples, got %+v", at, want, h)
				}
				var saved bytes.Buffer
				if err = gob.NewEncoder(&saved).Encode(next); err != nil {
					t.Fatal(err)
				}
				frame = HealthFrame{}
				if err = gob.NewDecoder(&saved).Decode(&frame); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestLateExternalConfirmationRequiresRemoteRecovery(t *testing.T) {
	c := collector(t)
	var h HealthState
	for i, at := range []int64{1000, 6000, 11000} {
		observe(t, c, observation(1, uint64(i+1), at, Down))
		h = advance(t, h, merge(t, c, at), at)
	}
	if h.State != Down || h.RemoteFailure {
		t.Fatalf("self failure: %+v", h)
	}
	for id := uint64(2); id <= 3; id++ {
		at := 11000 + int64(id)*1000
		observe(t, c, observation(id, 1, at, Down))
		e := merge(t, c, at)
		h = advance(t, h, e, at)
		if e.SelfOnly != (id == 2) || h.RemoteFailure != (id == 3) || h.LastSampleAt != 11000 {
			t.Fatalf("observer %d: %+v %+v", id, e, h)
		}
	}
	for i, at := range []int64{45000, 50000} {
		observe(t, c, observation(1, uint64(i+4), at, Up))
		h = advance(t, h, merge(t, c, at), at)
	}
	if h.State != Unknown || !h.RemoteFailure || h.Successes != 0 {
		t.Fatalf("self recovery: %+v", h)
	}
	for i, at := range []int64{55000, 60000} {
		observe(t, c, observation(2, uint64(i+2), at, Up))
		h = advance(t, h, merge(t, c, at), at)
	}
	if h.State != Up || h.RemoteFailure {
		t.Fatalf("remote recovery: %+v", h)
	}
}

func TestUnusedQuorumBehindNewerConsumedReport(t *testing.T) {
	reporters := []Reporter{
		{ID: 1, Generation: 1, Source: Peer}, {ID: 2, Generation: 1, Source: Peer},
		{ID: 3, Generation: 1, Source: Peer}, {ID: 4, Generation: 1, Source: Peer},
	}
	c, err := NewCollector(reporters, 30_000, 0)
	if err != nil {
		t.Fatal(err)
	}
	observe(t, c, observation(1, 1, 1000, Down))
	observe(t, c, observation(2, 1, 16000, Down))
	first := advance(t, HealthState{}, merge(t, c, 16000), 16000)
	for i, at := range []int64{6000, 11000} {
		r := observation(uint64(3+i), 1, at, Down)
		if _, err = c.Observe(16000, r); err != nil {
			t.Fatal(err)
		}
	}
	second := advance(t, first, merge(t, c, 16000), 16000)
	if second.Failures != 2 || second.LastSampleAt != 6000 || second.LastEvidenceUntil != 36000 ||
		len(first.Consumed) != 2 || len(second.Consumed) != 4 {
		t.Fatalf("first %+v, second %+v", first, second)
	}
}

func TestStateWithoutConsumedDoesNotRecount(t *testing.T) {
	a := Aggregation{
		Reporters: []Reporter{{ID: 2, Generation: 1, Source: Peer}, {ID: 3, Generation: 1, Source: External}},
		MaxAge:    30_000, Merge: DefaultMergePolicy(), Health: DefaultHealthPolicy(),
	}
	var frame HealthFrame
	for i, want := range []uint16{0, 1, 1, 1, 2} {
		at := int64(1000 + 5000*i)
		next, err := frame.Advance(7, at, a, observation(uint64(2+i%2), uint64(1+i/2), at, Down))
		if err != nil {
			t.Fatal(err)
		}
		h := next.Targets[7]
		if h.Failures != want {
			t.Fatalf("at %d: want %d samples, got %+v", at, want, h)
		}
		if i == 1 {
			// As a state that was stored before Consumed existed.
			h.Consumed = nil
			next.Targets[7] = h
		}
		frame = next
	}
}
