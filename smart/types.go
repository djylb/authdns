package smart

import "net/netip"

const (
	inlineCandidates = 64
	inlineAddresses  = 4
	inlineAnswers    = 8
	defaultWeight    = 1_000_000
	// AlgorithmVersion identifies the deterministic weighted permutation.
	AlgorithmVersion = 1
)

// Limits bounds policy compilation. Zero selects 4096 candidates, 4096 rules,
// 256 addresses per endpoint, 4096 answers and a weight of one million.
type Limits struct {
	MaxCandidates int
	MaxRules      int
	MaxAddresses  int
	MaxAnswers    int
	MaxWeight     uint32
}

// Mask holds a set of canonical candidate indices.
type Mask struct {
	first uint64
	extra *[]uint64
}

func (m *Mask) add(i, n int) {
	if i < 64 {
		m.first |= uint64(1) << i
		return
	}
	if m.extra == nil {
		words := make([]uint64, (n-1)/64)
		m.extra = &words
	}
	(*m.extra)[i/64-1] |= uint64(1) << (i % 64)
}

// Contains reports whether the candidate at index i is in the set.
func (m *Mask) Contains(i int) bool {
	if i < 0 {
		return false
	}
	if i < 64 {
		return m.first&(uint64(1)<<i) != 0
	}
	return m.extra != nil && i/64 <= len(*m.extra) && (*m.extra)[i/64-1]&(uint64(1)<<(i%64)) != 0
}

// Family identifies the address family requested by an A or AAAA query.
type Family uint8

// Supported address families.
const (
	IPv4 Family = 4
	IPv6 Family = 6
)

// State is the effective health classification of one address generation.
type State uint8

// Health states distinguish missing evidence from confirmed failure.
const (
	Unknown State = iota
	Up
	Down
)

// Basis is the strongest health evidence behind a selection. All addresses of
// one answer share the same basis; weaker ones are used only when no
// qualifying address of the requested family has a stronger one.
type Basis uint8

// Selection bases, from the strongest to the weakest. BasisUnverified and
// BasisUnhealthy require Config.AllowUnhealthy.
const (
	// BasisNone means that no address was selected.
	BasisNone Basis = iota
	// BasisHealthy means that current evidence reports the addresses as up.
	BasisHealthy
	// BasisLastGood means that the evidence expired within its last-good deadline.
	BasisLastGood
	// BasisUnverified means that there is no current evidence for the addresses,
	// be it that none was received or that it has expired.
	BasisUnverified
	// BasisUnhealthy means that current evidence reports every qualifying address
	// as down.
	BasisUnhealthy
)

// String returns a short stable name for previews and logs.
func (b Basis) String() string {
	switch b {
	case BasisHealthy:
		return "healthy"
	case BasisLastGood:
		return "last-good"
	case BasisUnverified:
		return "unverified"
	case BasisUnhealthy:
		return "unhealthy"
	default:
		return "none"
	}
}

// Reason is a bitset describing why a candidate was not returned. It is zero
// for exactly the candidates in the answer.
type Reason uint32

// Exclusion reasons distinguish policy, health and runtime observations.
const (
	Ineligible Reason = 1 << iota
	ZeroWeight
	NoAddress
	// KnownDown means that current evidence reports a published address of the
	// node as down and that none of its addresses is usable.
	KnownDown
	// UnknownExpired means that there is no current evidence for the node.
	UnknownExpired
	// Saturated means that the node is full and others had capacity.
	Saturated
	// AuthorityExpired means that the publication deadline of the policy, of the
	// node or of all its addresses of the family has passed.
	AuthorityExpired
	// WeakerEvidence means that other nodes have a stronger Basis.
	WeakerEvidence
	// OutsideRoute means that the matched rule does not contain the node.
	OutsideRoute
	// NotNeeded means that the node qualifies, but the answer was complete
	// without it or already contained its addresses.
	NotNeeded
)

// Availability is the last finding for one address generation. FreshUntil is
// the exclusive deadline of the evidence for State, whether good or bad. After
// it there is no evidence: neither Up nor Down holds any longer.
//
// LastGoodUntil is a fixed deadline derived from an actual success, not a
// sliding deadline renewed by queries, restarts, or control disconnects. It
// extends an expired Up only; a Down finding ends it for good.
type Availability struct {
	State         State
	FreshUntil    int64
	LastGoodUntil int64
}

// At returns the state that the evidence supports at now, which is Unknown from
// FreshUntil on.
func (a Availability) At(now int64) State {
	if now >= a.FreshUntil {
		return Unknown
	}
	return a.State
}

// Address binds one public address generation to its hard deadline and health.
type Address struct {
	Addr       netip.Addr
	TargetID   uint64 // stable identity of this health target generation
	ValidUntil int64  // exclusive publication deadline for this address
	Health     Availability
}

// Endpoint lists the addresses of one family offered by one node.
type Endpoint struct{ Addresses []Address }

// Candidate describes one weighted node and its publication eligibility.
type Candidate struct {
	NodeID     uint64
	ValidUntil int64 // exclusive publication deadline for this candidate
	Weight     uint32
	Priority   uint16 // smaller numbers are preferred; equal values are active/active
	Eligible   bool   // set by the caller; health and load cannot override it
	Full       bool
	LoadUntil  int64 // freshness of Full; expired load is unknown, not full
	V4, V6     Endpoint
}

// Rule i is matched when Query.MatchedRules has bit i set. The adapter computes
// this bitset using a versioned set of source or geographic rules. An empty
// usable row is skipped. Unmatched traffic uses all nodes.
type Rule struct{ Nodes []uint64 }

// Config contains the immutable plan copied by Compile. Deadlines are exclusive
// Unix milliseconds; zero deadlines never grant publication authority.
type Config struct {
	Limits                   Limits
	Candidates               []Candidate
	Rules                    []Rule
	Generation               uint64
	Seed                     uint64
	ValidUntil               int64
	Answers                  int
	MinActive                int
	TTLSeconds               uint32
	AllowRegionFallbackToMin bool
	AllowLastGood            bool
	// AllowUnhealthy returns addresses without usable health evidence, or known
	// to be down, when the family has no better one. Eligibility, weight and
	// publication deadlines still apply. Answer.Basis reports the reason.
	AllowUnhealthy bool
	RequireRuntime bool
}

// Query fixes time, family, source bucket, and geographic rule matches for one
// selection. All fields must come from one request and captured runtime view.
type Query struct {
	Routing      *Routing
	Prefix       netip.Prefix
	Now          int64
	Family       Family
	Bucket       uint64
	MatchedRules uint64
	// RuleWords extends MatchedRules, starting with rule 64.
	RuleWords []uint64
}

// Choice is one selected node and unique address.
type Choice struct {
	NodeID  uint64
	Address netip.Addr
}

// AnswerStatus reports whether address selection could be completed.
type AnswerStatus uint8

// Selection outcomes describe service availability, never DNS name existence.
const (
	AnswerOK AnswerStatus = iota
	NoEligible
	ViewExpired
	InvalidQuery
	RuntimeUnavailable
)

// Answer owns its results and diagnostics. Masks use canonical NodeID order.
type Answer struct {
	inline                                             [inlineAnswers]Choice
	large                                              *[]Choice
	Count                                              int
	Generation                                         uint64
	RuntimeGeneration                                  uint64
	TTLSeconds                                         uint32
	Status                                             AnswerStatus
	Basis                                              Basis
	MatchedRule                                        int // -1 is the default/global route
	IgnoredFull, RegionExpanded, UnderMin, LoadUnknown bool
	HealthyMask, LastGoodMask, EligibleMask, RouteMask Mask
}

// Choices returns the selected results, valid until the answer is reused.
func (a *Answer) Choices() []Choice {
	if a.large != nil {
		return (*a.large)[:a.Count]
	}
	return a.inline[:a.Count]
}

// Explanation is intended for a preview/API request, not per-query logging.
// The slices have one element per candidate. Bases holds the evidence that the
// selection used to rank the candidate, or BasisNone if it was not ranked.
// Count is zero if the query could not be evaluated.
type Explanation struct {
	Answer  Answer
	NodeIDs []uint64
	Reasons []Reason
	Bases   []Basis
	Count   int
}
