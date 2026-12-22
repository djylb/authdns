package smart

import "testing"

func unhealthyConfig(states ...State) Config {
	c := config(len(states))
	c.Answers = inlineAnswers
	c.AllowUnhealthy = true
	for i, state := range states {
		c.Candidates[i].V4.Addresses[0].Health = Availability{State: state}
	}
	return c
}

func TestUnhealthyFallbackReturnsQualifiedAddresses(t *testing.T) {
	c := unhealthyConfig(Down, Down, Down, Down, Down, Down)
	c.Candidates[1].Eligible = false
	c.Candidates[2].Weight = 0
	c.Candidates[3].ValidUntil = query().Now
	c.Candidates[4].V4.Addresses[0].ValidUntil = query().Now
	var e Explanation
	mustCompile(t, c).Explain(query(), &e)
	a := e.Answer
	if a.Status != AnswerOK || a.Basis != BasisUnhealthy || a.Count != 2 || a.TTLSeconds != 60 {
		t.Fatalf("all down: %+v", a)
	}
	for _, choice := range a.Choices() {
		if choice.NodeID != 1 && choice.NodeID != 6 {
			t.Fatalf("unqualified node returned: %+v", choice)
		}
	}
	if e.Reasons[0] != KnownDown || e.Reasons[1]&Ineligible == 0 || e.Reasons[2]&ZeroWeight == 0 || e.Reasons[3]&AuthorityExpired == 0 {
		t.Fatalf("reasons: %v", e.Reasons)
	}
	c.AllowUnhealthy = false
	if a = selectAnswer(mustCompile(t, c), query()); a.Status != NoEligible || a.Basis != BasisNone {
		t.Fatalf("fallback without permission: %+v", a)
	}
}

func TestFallbackPrefersStrongerEvidence(t *testing.T) {
	c := unhealthyConfig(Down, Unknown, Unknown, Up)
	c.Candidates[2].V4.Addresses[0].Health.LastGoodUntil = 20_000
	c.Candidates[3].V4.Addresses[0].Health.FreshUntil = 15_000
	s := mustCompile(t, c)
	for _, step := range []struct {
		now   int64
		basis Basis
		count int
	}{
		{now: 10_000, basis: BasisHealthy, count: 1},
		{now: 15_000, basis: BasisLastGood, count: 1},
		{now: 20_000, basis: BasisUnverified, count: 3},
	} {
		q := query()
		q.Now = step.now
		if a := selectAnswer(s, q); a.Basis != step.basis || a.Count != step.count {
			t.Fatalf("at %d: basis %s count %d, want %s %d", step.now, a.Basis, a.Count, step.basis, step.count)
		}
	}
}

func TestFallbackIsPerFamily(t *testing.T) {
	s := mustCompile(t, unhealthyConfig(Down, Down))
	q := query()
	if a := selectAnswer(s, q); a.Basis != BasisUnhealthy || a.Count != 2 {
		t.Fatalf("IPv4: %+v", a)
	}
	q.Family = IPv6
	if a := selectAnswer(s, q); a.Basis != BasisHealthy || a.Count != 2 {
		t.Fatalf("IPv6: %+v", a)
	}
}

func TestFallbackKeepsLoadAndRoutes(t *testing.T) {
	c := unhealthyConfig(Down, Down, Down)
	c.Candidates[0].Full = true
	c.Rules = []Rule{{Nodes: []uint64{1, 3}}}
	q := query()
	q.MatchedRules = 1
	a := selectAnswer(mustCompile(t, c), q)
	if a.Count != 1 || a.Choices()[0].NodeID != 3 || a.MatchedRule != 0 || a.IgnoredFull {
		t.Fatalf("load or route ignored: %+v", a)
	}
}

func TestFallbackWithoutRuntimeEvidence(t *testing.T) {
	c, r := runtimeConfig(3)
	c.AllowUnhealthy = true
	clear(r.health)
	clear(r.loads)
	if a := runtimeAnswer(mustCompile(t, c), query(), r); a.Basis != BasisUnverified || a.Count != 2 || !a.LoadUnknown {
		t.Fatalf("missing evidence: %+v", a)
	}
}
