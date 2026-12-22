package smart

import (
	"cmp"
	"fmt"
	"math/bits"
	"net/netip"
	"slices"
	"sort"
)

type endpoint struct {
	addresses []Address
	n         int
}

type candidate struct {
	id         uint64
	validUntil int64
	weight     uint32
	priority   uint16
	reason     Reason
	full       bool
	loadUntil  int64
	v4, v6     endpoint
}

// Selector owns all data. Compile copies and canonicalizes every input slice.
// No exported method mutates it; multiple goroutines may call Select safely.
type Selector struct {
	n, nrules        int
	answers, min     int
	seed, generation uint64
	validUntil       int64
	ttl              uint32
	expand, lastGood bool
	unhealthy        bool
	requireRuntime   bool
	mixedPriority    bool
	nodes            []candidate
	rules            []Mask
	weightTree       []uint64
	totalWeight      uint64
	positiveWeights  int
}

// Compile validates and copies a policy into an immutable concurrent selector.
func Compile(c Config) (*Selector, error) {
	limits := c.Limits
	if limits.MaxCandidates == 0 {
		limits.MaxCandidates = 4096
	}
	if limits.MaxRules == 0 {
		limits.MaxRules = 4096
	}
	if limits.MaxAddresses == 0 {
		limits.MaxAddresses = 256
	}
	if limits.MaxAnswers == 0 {
		limits.MaxAnswers = 4096
	}
	if limits.MaxWeight == 0 {
		limits.MaxWeight = defaultWeight
	}
	if len(c.Candidates) > limits.MaxCandidates || len(c.Rules) > limits.MaxRules || limits.MaxAddresses < 1 || c.Answers > limits.MaxAnswers {
		return nil, ErrPolicyLimits
	}
	if c.Answers < 1 || c.MinActive < 1 || c.MinActive > c.Answers || c.ValidUntil <= 0 {
		return nil, ErrPolicy
	}
	s := &Selector{n: len(c.Candidates), nrules: len(c.Rules), answers: c.Answers,
		min: c.MinActive, seed: c.Seed, generation: c.Generation, validUntil: c.ValidUntil,
		expand: c.AllowRegionFallbackToMin, lastGood: c.AllowLastGood, ttl: c.TTLSeconds}
	s.unhealthy = c.AllowUnhealthy
	s.requireRuntime = c.RequireRuntime
	s.nodes = make([]candidate, s.n)
	s.rules = make([]Mask, s.nrules)
	s.weightTree = make([]uint64, s.n+1)
	if s.ttl == 0 {
		s.ttl = DefaultTTLSeconds
	}
	if s.ttl > 2147483647 {
		return nil, ErrTTL
	}
	for i, in := range c.Candidates {
		if in.NodeID == 0 || in.Weight > limits.MaxWeight || in.ValidUntil <= 0 || in.LoadUntil < 0 || (in.Full && in.LoadUntil == 0) {
			return nil, ErrCandidate
		}
		n := &s.nodes[i]
		n.id, n.weight, n.priority, n.full = in.NodeID, in.Weight, in.Priority, in.Full
		n.validUntil = in.ValidUntil
		if n.priority != c.Candidates[0].Priority {
			s.mixedPriority = true
		}
		n.loadUntil = in.LoadUntil
		if !in.Eligible {
			n.reason |= Ineligible
		}
		if in.Weight == 0 {
			n.reason |= ZeroWeight
		}
		var err error
		if len(in.V4.Addresses) > limits.MaxAddresses || len(in.V6.Addresses) > limits.MaxAddresses {
			return nil, ErrAddressLimit
		}
		n.v4, err = compileEndpoint(in.V4, IPv4)
		if err != nil {
			return nil, fmt.Errorf("node %d IPv4: %w", in.NodeID, err)
		}
		n.v6, err = compileEndpoint(in.V6, IPv6)
		if err != nil {
			return nil, fmt.Errorf("node %d IPv6: %w", in.NodeID, err)
		}
	}
	var targets map[uint64]struct{}
	for i := range s.n {
		for _, e := range []*endpoint{&s.nodes[i].v4, &s.nodes[i].v6} {
			for j := range e.n {
				id := e.addresses[j].TargetID
				if id == 0 {
					if s.requireRuntime {
						return nil, ErrMissingTargetID
					}
					continue
				}
				if targets == nil {
					targets = make(map[uint64]struct{})
				}
				if _, exists := targets[id]; exists {
					return nil, ErrDuplicateTargetID
				}
				targets[id] = struct{}{}
			}
		}
	}
	sort.Slice(s.nodes[:s.n], func(i, j int) bool { return s.nodes[i].id < s.nodes[j].id })
	for i := 1; i < s.n; i++ {
		if s.nodes[i-1].id == s.nodes[i].id {
			return nil, ErrDuplicateNodeID
		}
	}
	for i := range s.n {
		w := uint64(s.nodes[i].weight)
		s.totalWeight += w
		if w != 0 {
			s.positiveWeights++
		}
		for j := i + 1; j <= s.n; j += j & -j {
			s.weightTree[j] += w
		}
	}
	for i, row := range c.Rules {
		for _, id := range row.Nodes {
			j, found := slices.BinarySearchFunc(s.nodes, id, func(n candidate, id uint64) int { return cmp.Compare(n.id, id) })
			if found {
				s.rules[i].add(j, s.n)
			}
			if !found {
				return nil, fmt.Errorf("%w: rule %d, node %d", ErrUnknownNode, i, id)
			}
		}
	}
	return s, nil
}

func compileEndpoint(in Endpoint, family Family) (endpoint, error) {
	e := endpoint{addresses: make([]Address, len(in.Addresses))}
	for _, item := range in.Addresses {
		a := item.Addr
		if item.ValidUntil <= 0 || item.Health.State > Down || item.Health.FreshUntil < 0 || item.Health.LastGoodUntil < 0 {
			return endpoint{}, ErrAddressDeadline
		}
		if !a.IsValid() || a.Is4In6() || a.Zone() != "" || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.Is4() != (family == IPv4) {
			return endpoint{}, ErrAddressFamily
		}
		e.addresses[e.n] = item
		e.n++
	}
	slices.SortFunc(e.addresses, func(a, b Address) int { return a.Addr.Compare(b.Addr) })
	for i := 1; i < e.n; i++ {
		if e.addresses[i].Addr == e.addresses[i-1].Addr {
			return endpoint{}, ErrDuplicateAddress
		}
	}
	return e, nil
}

// NodeCount returns the number of canonical candidates in the selector.
func (s *Selector) NodeCount() int { return s.n }

// NodeID maps an answer-mask bit index to its stable node identity.
func (s *Selector) NodeID(index int) (uint64, bool) {
	if index < 0 || index >= s.n {
		return 0, false
	}
	return s.nodes[index].id, true
}

func getEndpoint(n *candidate, f Family) *endpoint {
	if f == IPv4 {
		return &n.v4
	}
	return &n.v6
}

func (s *Selector) masks(q Query, r RuntimeReader, out *Answer) bool {
	var tiers [BasisUnhealthy + 1]Mask
	for i := range s.n {
		n := &s.nodes[i]
		if n.reason != 0 || q.Now >= n.validUntil {
			continue
		}
		for _, addr := range getEndpoint(n, q.Family).addresses {
			basis := s.basis(addr, q.Now, r)
			if basis == BasisNone {
				continue
			}
			tiers[basis].add(i, s.n)
			if out.Basis == BasisNone || basis < out.Basis {
				out.Basis = basis
			}
		}
	}
	if out.Basis == BasisNone {
		return false
	}
	out.HealthyMask, out.LastGoodMask = tiers[BasisHealthy], tiers[BasisLastGood]
	mask := tiers[out.Basis]
	available := false
	for i := range s.n {
		if !mask.Contains(i) {
			continue
		}
		load := runtimeLoad(&s.nodes[i], r)
		if q.Now >= load.Until {
			out.LoadUnknown = true
		} else if load.Full {
			continue
		}
		out.EligibleMask.add(i, s.n)
		available = true
	}
	if !available {
		out.IgnoredFull = true
		out.EligibleMask = mask
	}
	out.RouteMask = out.EligibleMask
	for i, row := range s.rules {
		word := q.MatchedRules
		if i >= 64 {
			if i/64 > len(q.RuleWords) {
				break
			}
			word = q.RuleWords[i/64-1]
		}
		if word&(uint64(1)<<(i%64)) == 0 {
			continue
		}
		var selected Mask
		for j := range s.n {
			if row.Contains(j) && out.EligibleMask.Contains(j) {
				selected.add(j, s.n)
				out.MatchedRule = i
			}
		}
		if out.MatchedRule >= 0 {
			out.RouteMask = selected
			break
		}
	}
	return true
}

// basis ranks the evidence for one address. BasisNone means unusable under
// this policy, including an expired address ownership deadline.
func (s *Selector) basis(a Address, now int64, r RuntimeReader) Basis {
	if now >= a.ValidUntil {
		return BasisNone
	}
	health := runtimeHealth(&a, r)
	state := health.At(now)
	switch {
	case state == Up:
		return BasisHealthy
	case health.State != Down && s.lastGood && now < health.LastGoodUntil:
		return BasisLastGood
	case !s.unhealthy:
		return BasisNone
	case state == Down:
		return BasisUnhealthy
	default:
		return BasisUnverified
	}
}

// Select uses stack buffers for up to 64 nodes, four addresses and eight answers.
// Membership masks refer to NodeID(index), which is canonical ascending ID.
func (s *Selector) Select(q Query, out *Answer) {
	s.selectWithRuntime(q, nil, out)
}

func (s *Selector) selectWithRuntime(q Query, r RuntimeReader, out *Answer) {
	*out = Answer{Generation: s.generation, MatchedRule: -1}
	if s.requireRuntime && r == nil {
		out.Status = RuntimeUnavailable
		return
	}
	if r != nil {
		out.RuntimeGeneration = r.Generation()
	}
	if (q.Family != IPv4 && q.Family != IPv6) || q.Now < 0 {
		out.Status = InvalidQuery
		return
	}
	if q.Now >= s.validUntil {
		out.Status = ViewExpired
		return
	}
	out.TTLSeconds = min(s.ttl, remainingTTL(s.validUntil, q.Now))
	if !s.masks(q, r, out) {
		out.Status = NoEligible
		out.UnderMin = true
		return
	}
	var inline [inlineCandidates]int
	rank := inline[:]
	if s.n > len(rank) {
		rank = make([]int, s.n)
	}
	nrank := s.rank(q.Routing.sample(q.Bucket), rank)
	rank = rank[:nrank]
	s.order(q, out.EligibleMask, rank, out)
	if s.mixedPriority && !slices.IsSortedFunc(rank, s.byPriority) {
		slices.SortStableFunc(rank, s.byPriority)
	}
	if min(s.answers, s.n) > inlineAnswers {
		buf := make([]Choice, min(s.answers, s.n))
		out.large = &buf
	}
	s.fill(rank, q, s.answers, false, out, r)
	if out.Count < s.min && s.expand && out.MatchedRule >= 0 {
		s.fill(rank, q, s.min, true, out, r)
	}
	out.UnderMin = out.Count < s.min
	if out.Count == 0 {
		out.Status = NoEligible
	}
}

// rank draws a size-biased permutation of all positive-weight nodes, before
// family, health or region filtering. Thus A and AAAA share the same underlying
// order even when one family is absent or down. A 520-byte stack copy of the
// compiled Fenwick tree covers the common case. Larger trees use a slice.
func (s *Selector) rank(bucket uint64, out []int) int {
	r := stream{state: s.seed ^ bucket ^ 0x16e45d67a8b9c021}
	var stack [inlineCandidates + 1]uint64
	tree := stack[:]
	if len(s.weightTree) > len(tree) {
		tree = make([]uint64, len(s.weightTree))
	}
	copy(tree, s.weightTree)
	sum := s.totalWeight
	for count := range s.positiveWeights {
		ticket := r.below(sum)
		index := 0
		for step := 1 << (bits.Len(uint(s.n)) - 1); step > 0; step >>= 1 {
			next := index + step
			if next <= s.n && tree[next] <= ticket {
				ticket -= tree[next]
				index = next
			}
		}
		out[count] = index
		w := uint64(s.nodes[index].weight)
		sum -= w
		for j := index + 1; j <= s.n; j += j & -j {
			tree[j] -= w
		}
	}
	return s.positiveWeights
}

func (s *Selector) byPriority(a, b int) int {
	return cmp.Compare(s.nodes[a].priority, s.nodes[b].priority)
}

func (s *Selector) fill(rank []int, q Query, desired int, expand bool, out *Answer, runtime RuntimeReader) {
	priority := -1
	var used map[netip.Addr]bool
	if out.large != nil {
		used = make(map[netip.Addr]bool, len(*out.large))
		for _, v := range out.Choices() {
			used[v.Address] = true
		}
	}
	for _, i := range rank {
		if !out.EligibleMask.Contains(i) || out.RouteMask.Contains(i) == expand {
			continue
		}
		if expand {
			out.RegionExpanded = true
		}
		n := &s.nodes[i]
		if priority < 0 {
			priority = int(n.priority)
		}
		if int(n.priority) != priority {
			desired = min(desired, s.min)
		}
		if out.Count >= desired {
			break
		}
		e := getEndpoint(n, q.Family)
		var stack [inlineAddresses]int
		available := stack[:0]
		for j, item := range e.addresses {
			if s.basis(item, q.Now, runtime) == out.Basis {
				available = append(available, j)
			}
		}
		if len(available) == 0 {
			continue
		}
		r := stream{state: s.seed ^ q.Bucket ^ n.id ^ 0x8c3c010cb4754c9d}
		start := int(r.below(uint64(len(available))))
		for a := range available {
			item := e.addresses[available[(start+a)%len(available)]]
			duplicate := false
			if used != nil {
				duplicate = used[item.Addr]
				used[item.Addr] = true
			} else {
				for _, v := range out.Choices() {
					if v.Address == item.Addr {
						duplicate = true
						break
					}
				}
			}
			if duplicate {
				continue
			}
			out.Count++
			out.Choices()[out.Count-1] = Choice{NodeID: n.id, Address: item.Addr}
			until := min(n.validUntil, item.ValidUntil)
			if out.Basis == BasisLastGood {
				until = min(until, runtimeHealth(&item, runtime).LastGoodUntil)
			}
			out.TTLSeconds = min(out.TTLSeconds, remainingTTL(until, q.Now))
			break
		}
	}
}

// Explain uses the selection engine to describe each candidate exclusion.
func (s *Selector) Explain(q Query, out *Explanation) {
	s.explainWithRuntime(q, nil, out)
}

func (s *Selector) explainWithRuntime(q Query, r RuntimeReader, out *Explanation) {
	*out = Explanation{}
	s.selectWithRuntime(q, r, &out.Answer)
	if out.Answer.Status == RuntimeUnavailable || out.Answer.Status == InvalidQuery {
		return
	}
	out.Count = s.n
	out.NodeIDs, out.Reasons, out.Bases = make([]uint64, s.n), make([]Reason, s.n), make([]Basis, s.n)
	returned := make(map[uint64]struct{}, out.Answer.Count)
	for _, choice := range out.Answer.Choices() {
		returned[choice.NodeID] = struct{}{}
	}
	for i := range s.n {
		n := &s.nodes[i]
		out.NodeIDs[i] = n.id
		reason, basis := s.finding(n, q, r)
		if reason == 0 {
			out.Bases[i] = basis
			if _, ok := returned[n.id]; ok {
				continue
			}
		}
		if load := runtimeLoad(n, r); load.Full && q.Now < load.Until && !out.Answer.IgnoredFull {
			reason |= Saturated
		}
		if out.Bases[i] > out.Answer.Basis {
			reason |= WeakerEvidence
		}
		switch {
		case reason != 0:
		case !out.Answer.RouteMask.Contains(i) && !out.Answer.RegionExpanded:
			reason = OutsideRoute
		default:
			reason = NotNeeded
		}
		out.Reasons[i] = reason
	}
}

// finding returns the reasons that keep a node from being ranked and, if there
// are none, the strongest basis of its addresses.
func (s *Selector) finding(n *candidate, q Query, r RuntimeReader) (Reason, Basis) {
	reason, best := n.reason, BasisNone
	e := getEndpoint(n, q.Family)
	published, down := false, false
	for _, a := range e.addresses {
		if q.Now >= a.ValidUntil {
			continue
		}
		published = true
		if basis := s.basis(a, q.Now, r); basis != BasisNone && (best == BasisNone || basis < best) {
			best = basis
		}
		down = down || runtimeHealth(&a, r).At(q.Now) == Down
	}
	switch {
	case e.n == 0:
		reason |= NoAddress
	case !published:
		reason |= AuthorityExpired
	case best == BasisNone && down:
		reason |= KnownDown
	case best == BasisNone:
		reason |= UnknownExpired
	}
	if q.Now >= n.validUntil || q.Now >= s.validUntil {
		reason |= AuthorityExpired
	}
	return reason, best
}

func remainingTTL(deadline, now int64) uint32 {
	if deadline <= now {
		return 0
	}
	seconds := (deadline - now) / 1000
	if seconds <= 0 {
		return 0
	}
	if seconds > 2147483647 {
		return 2147483647
	}
	return uint32(seconds)
}

// Version-one fixed integer stream. This is scheduling randomness only, never
// a token, nonce, authentication or other cryptographic protection.
type stream struct{ state uint64 }

func (s *stream) next() uint64 {
	s.state += 0x9e3779b97f4a7c15
	z := s.state
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

func (s *stream) below(n uint64) uint64 {
	threshold := -n % n
	for {
		x := s.next()
		if x >= threshold {
			return x % n
		}
	}
}
