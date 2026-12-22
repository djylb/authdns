package dnssec

import (
	"slices"
	"time"
)

// deadlines is the only translation from cache lifetimes to absolute times.
// A zero start gives no deadline. DS evidence can start independently of
// publication, for example when the parent follows a request later.
type deadlines struct {
	keys, data, ds time.Time
	// through is the inverse of ds. At parent, confirmations that
	// started at or before through have lasted a full DS TTL.
	through time.Time
}

func cacheDeadlines(applied, parent time.Time, keyTTL, maxTTL, dsTTL uint32) deadlines {
	var d deadlines
	if !applied.IsZero() {
		d.keys = applied.Add(seconds(keyTTL))
		d.data = applied.Add(seconds(max(keyTTL, maxTTL)))
	}
	if !parent.IsZero() {
		d.ds = parent.Add(seconds(dsTTL))
		d.through = parent.Add(-seconds(dsTTL))
	}
	return d
}

func (s State) deadlines() deadlines {
	return cacheDeadlines(s.AppliedAt, s.ConfirmedAt, s.keyTTL(), s.MaxTTL, s.DSTTL)
}

// carryTTL covers the last answers of this publication and any earlier
// ones that have not yet expired. It applies even if the next step has no keys.
func (s State) carryTTL() uint32 {
	bound := max(s.CurrentTTL, s.keyTTL())
	if !elapsed(s.ObservedAt, s.deadlines().data) {
		bound = max(bound, s.MaxTTL)
	}
	return bound
}

func dsDeadline(start time.Time, ttl uint32) time.Time {
	return cacheDeadlines(time.Time{}, start, 0, 0, ttl).ds
}

func (s State) adoptionDeadline() time.Time { return dsDeadline(s.AdoptedAt, s.DSTTL) }

func elapsed(now, until time.Time) bool {
	return !until.IsZero() && !now.Before(until)
}

// wait decides what the current publication needs without consuming
// evidence. In a pending phase, WaitNothing authorizes one transition.
func (s State) wait(now time.Time, t Timing) Wait {
	if s.Phase == Stable {
		return s.dropWait(now, t)
	}
	if s.unverified() {
		return Wait{For: WaitParent}
	}
	if s.AppliedAt.IsZero() {
		return Wait{For: WaitServers}
	}
	d := s.deadlines()
	until := s.adoptionDeadline()
	switch s.Phase {
	case Introduced, Switched:
		if s.Phase == Introduced && !s.Full {
			until = latest(until, d.keys)
		} else {
			until = latest(until, d.data)
		}
	default:
		if s.ConfirmedAt.IsZero() {
			return Wait{For: WaitParent}
		}
		if !s.confirmed(s.ConfirmedAt) && slices.ContainsFunc(s.Keys, func(k StateKey) bool { return !k.Target }) {
			until = latest(until, d.ds)
		}
	}
	if now.Before(until) {
		return Wait{For: WaitCaches, Until: until}
	}
	return Wait{}
}

// cached combines the previous answers with those of this step. Once the
// data deadline passes, only the current role can contribute signatures.
func (k StateKey) cached(now time.Time, d deadlines) CacheState {
	want := CachedNone
	if k.Active.signsData() {
		want = CachedAll
	}
	if k.Prior == want || elapsed(now, d.data) {
		return want
	}
	return CachedSome
}

func (s State) mixedSignatures() bool {
	return slices.ContainsFunc(s.Keys, func(k StateKey) bool {
		return k.Prior == CachedSome || (k.Prior == CachedAll) != k.Active.signsData()
	})
}

// prepare takes a snapshot of possible earlier answers for a new publication.
// Interruptions carry unresolved uncertainty forward. There is no per-key
// timer and no observation has to arrive on a deadline.
func (s State) prepare() State {
	d := s.deadlines()
	s.Keys = slices.Clone(s.Keys)
	s.inherit(s.ObservedAt, d)
	return s
}

func (s State) inherit(now time.Time, d deadlines) {
	for i := range s.Keys {
		k := &s.Keys[i]
		k.Prior = k.cached(now, d)
		k.Missing = k.Missing && !elapsed(now, d.keys)
	}
}
