package smart

// LoadState is the saturation observation from the caller's existing runtime
// authority. Until is Unix milliseconds, exclusive.
type LoadState struct {
	Full  bool
	Until int64
}

// RuntimeReader is one immutable, already-acquired runtime snapshot. Methods
// must be pure bounded in-memory lookups: no I/O, locks, allocation, time reads,
// or atomic loads of a newer snapshot inside a getter. Repeated reads of the
// same key through one reader must return identical values. Reuse the caller's
// runtime index; this package does not create another health database.
//
// Generation is local diagnostic state, independent of Config.Generation;
// equal numbers on different NS nodes do not prove equal contents. Binding
// relies on the adapter never reusing TargetID across different target
// generations. Use a new TargetID when the address or check identity changes.
// Capture one reader before each query.
type RuntimeReader interface {
	Generation() uint64
	Load(nodeID uint64) (LoadState, bool)
	Health(targetID uint64) (Availability, bool)
}

func runtimeHealth(a *Address, r RuntimeReader) Availability {
	if r == nil {
		return a.Health
	}
	if a.TargetID == 0 {
		return Availability{}
	}
	h, ok := r.Health(a.TargetID)
	if !ok || h.State > Down || h.FreshUntil < 0 || h.LastGoodUntil < 0 {
		return Availability{}
	}
	return h
}

func runtimeLoad(n *candidate, r RuntimeReader) LoadState {
	if r == nil {
		return LoadState{Full: n.full, Until: n.loadUntil}
	}
	l, ok := r.Load(n.id)
	if !ok || l.Until < 0 {
		return LoadState{}
	}
	return l
}

// SelectWithRuntime uses the same selection engine as Select. Missing runtime
// entries are unknown and NEVER fall back to embedded compile-time evidence.
func (s *Selector) SelectWithRuntime(q Query, r RuntimeReader, out *Answer) {
	if r == nil {
		*out = Answer{Generation: s.generation, MatchedRule: -1, Status: RuntimeUnavailable}
		return
	}
	s.selectWithRuntime(q, r, out)
}

// ExplainWithRuntime binds preview and live answer to the same engine/view.
func (s *Selector) ExplainWithRuntime(q Query, r RuntimeReader, out *Explanation) {
	if r == nil {
		*out = Explanation{Answer: Answer{Generation: s.generation, MatchedRule: -1, Status: RuntimeUnavailable}}
		return
	}
	s.explainWithRuntime(q, r, out)
}
