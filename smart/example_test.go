package smart_test

import (
	"fmt"
	"net/netip"

	policy "github.com/djylb/authdns/smart"
)

func ExampleSelector_Select() {
	// Fixed times make this example reproducible. The application adapter supplies
	// authorized published addresses and real persisted deadlines in production.
	const now int64 = 10_000
	s, err := policy.Compile(policy.Config{
		Generation: 1, Seed: 42, ValidUntil: 3_600_000, TTLSeconds: 60,
		Answers: 2, MinActive: 1, AllowLastGood: true,
		Candidates: []policy.Candidate{{
			NodeID: 7, Weight: 100, ValidUntil: 3_600_000, LoadUntil: 40_000,
			Eligible: true,
			V4: policy.Endpoint{Addresses: []policy.Address{{
				Addr: netip.MustParseAddr("203.0.113.7"), ValidUntil: 3_600_000,
				Health: policy.Availability{State: policy.Up, FreshUntil: 40_000, LastGoodUntil: 310_000},
			}}},
		}},
	})
	if err != nil {
		panic(err)
	}
	bucket, err := policy.MakeBucket(netip.MustParseAddr("8.8.8.8"), nil)
	if err != nil {
		panic(err)
	}
	var answer policy.Answer
	s.Select(policy.Query{Now: now, Family: policy.IPv4, Bucket: bucket.Key}, &answer)
	fmt.Println(answer.Count, answer.Choices()[0].NodeID, answer.Choices()[0].Address, answer.TTLSeconds)
	// Output: 1 7 203.0.113.7 60
}

type exampleRuntime struct {
	generation uint64
	health     policy.Availability
	load       policy.LoadState
}

func (r *exampleRuntime) Generation() uint64                           { return r.generation }
func (r *exampleRuntime) Health(id uint64) (policy.Availability, bool) { return r.health, id == 701 }
func (r *exampleRuntime) Load(id uint64) (policy.LoadState, bool)      { return r.load, id == 7 }

func ExampleSelector_SelectWithRuntime() {
	s, err := policy.Compile(policy.Config{
		Generation: 1, Seed: 42, ValidUntil: 3_600_000, TTLSeconds: 60,
		Answers: 2, MinActive: 1, AllowLastGood: true, RequireRuntime: true,
		Candidates: []policy.Candidate{{
			NodeID: 7, Weight: 100, ValidUntil: 3_600_000,
			Eligible: true,
			V4:       policy.Endpoint{Addresses: []policy.Address{{Addr: netip.MustParseAddr("203.0.113.7"), TargetID: 701, ValidUntil: 3_600_000}}},
		}},
	})
	if err != nil {
		panic(err)
	}
	// These tiny immutable values stand in for the caller's shared runtime index.
	first := &exampleRuntime{generation: 1, health: policy.Availability{State: policy.Up, FreshUntil: 40_000, LastGoodUntil: 310_000}, load: policy.LoadState{Until: 40_000}}
	var answer policy.Answer
	s.SelectWithRuntime(policy.Query{Now: 10_000, Family: policy.IPv4, Bucket: 24}, first, &answer)
	// Publish a new runtime view. The original Selector is NOT recompiled.
	renewed := &exampleRuntime{generation: 2, health: policy.Availability{State: policy.Up, FreshUntil: 100_000, LastGoodUntil: 350_000}, load: policy.LoadState{Until: 100_000}}
	s.SelectWithRuntime(policy.Query{Now: 50_000, Family: policy.IPv4, Bucket: 24}, renewed, &answer)
	fmt.Println(answer.Generation, answer.RuntimeGeneration, answer.Count, answer.Choices()[0].Address, answer.TTLSeconds)
	// Output: 1 2 1 203.0.113.7 60
}
