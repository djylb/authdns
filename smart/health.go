package smart

import (
	"maps"
	"math"
	"slices"
)

// Source identifies the trust boundary of an authenticated observer.
type Source uint8

// Observation sources distinguish local readiness from external evidence.
const (
	Self Source = iota + 1
	Peer
	External
)

// Reporter is a configured, authenticated observer. Kind and Generation come
// from configuration/session authority, never from an unauthenticated report.
// Use one ID per independent observation domain; relayed copies retain it.
type Reporter struct {
	ID, Generation uint64
	Source         Source
}

// Observation is one authenticated, ordered report with an exclusive deadline.
type Observation struct {
	ReporterID, Generation, Sequence uint64
	At, Until                        int64
	State                            State
}

type observer struct {
	config Reporter
	latest Observation
	seen   bool
}

// Collector is single-owner mutable update-path state, not a query object.
// Persist accepted sequence watermarks with the health state. Replacing it at
// restart must not reset observer generations or admit old packets as new.
type Collector struct {
	n                 int
	maxAge, maxFuture int64
	observers         []observer
	index             map[uint64]int
}

// CollectorCheckpoint preserves accepted samples, including expired samples'
// sequence watermarks. Store it with HealthState and the observer configuration.
type CollectorCheckpoint struct {
	Observations []Observation
}

// Checkpoint copies sequence watermarks and accepted samples for persistence.
func (c *Collector) Checkpoint() CollectorCheckpoint {
	var out CollectorCheckpoint
	for i := range c.n {
		if c.observers[i].seen {
			out.Observations = append(out.Observations, c.observers[i].latest)
		}
	}
	return out
}

// RestoreCollector restores samples without resetting observer sequence watermarks.
func RestoreCollector(reporters []Reporter, maxAge, maxFuture, now int64, saved CollectorCheckpoint) (*Collector, error) {
	if len(saved.Observations) > len(reporters) {
		return nil, ErrObserverCheckpoint
	}
	c, err := NewCollector(reporters, maxAge, maxFuture)
	if err != nil {
		return nil, err
	}
	for i := range saved.Observations {
		if _, err := c.Observe(now, saved.Observations[i]); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// NewCollector validates the configured observer set and freshness bounds.
func NewCollector(reporters []Reporter, maxAge, maxFuture int64) (*Collector, error) {
	if len(reporters) == 0 || maxAge <= 0 || maxFuture < 0 {
		return nil, ErrObserverLimits
	}
	c := &Collector{n: len(reporters), maxAge: maxAge, maxFuture: maxFuture}
	c.observers = make([]observer, len(reporters))
	c.index = make(map[uint64]int, len(reporters))
	self := 0
	for i, r := range reporters {
		if r.ID == 0 || r.Generation == 0 || r.Source < Self || r.Source > External {
			return nil, ErrReporter
		}
		if r.Source == Self {
			self++
		}
		if self > 1 {
			return nil, ErrMultipleSelfReporters
		}
		if _, ok := c.index[r.ID]; ok {
			return nil, ErrDuplicateObserver
		}
		c.index[r.ID] = i
		c.observers[i].config = r
	}
	return c, nil
}

// Observe rejects unknown observers, obsolete generations, reordered sequence
// numbers, conflicting duplicate samples, backwards observation times, and
// unbounded lifetimes. Repeating an identical sample is an idempotent no-op.
func (c *Collector) Observe(now int64, r Observation) (bool, error) {
	if now < 0 || r.Sequence == 0 || r.At <= 0 || r.Until <= r.At || r.Until-r.At > c.maxAge || r.State == Unknown || r.State > Down {
		return false, ErrObservation
	}
	if r.At > now && r.At-now > c.maxFuture {
		return false, ErrFutureObservation
	}
	if i, ok := c.index[r.ReporterID]; ok {
		o := &c.observers[i]
		if r.Generation != o.config.Generation {
			return false, ErrObserverGeneration
		}
		if o.seen {
			if r.Sequence == o.latest.Sequence && r == o.latest {
				return false, nil
			}
			if r.Sequence <= o.latest.Sequence || r.At <= o.latest.At {
				return false, ErrConflictingObservation
			}
		}
		o.latest, o.seen = r, true
		return true, nil
	}
	return false, ErrUnknownObserver
}

// MergePolicy sets independent-observer quorum requirements.
type MergePolicy struct {
	FailureQuorum, RecoveryQuorum int
	AllowSelfOnly                 bool
}

// DefaultMergePolicy requires two failure observers and one recovery observer.
func DefaultMergePolicy() MergePolicy {
	return MergePolicy{FailureQuorum: 2, RecoveryQuorum: 1, AllowSelfOnly: true}
}

// Evidence is the deterministic merged observation consumed by NextHealth.
// Pass the result of Merge directly so that NextHealth can distinguish the
// supporting reports. Persist HealthState and CollectorCheckpoint instead.
type Evidence struct {
	At         int64
	Until      int64
	RemoteUp   int
	RemoteDown int
	State      State
	SelfOnly   bool
	Conflict   bool

	support []Observation // newest first, one per observer
	quorum  int
}

// Merge distinguishes missing data from failure. One self success is not
// external reachability. A fresh self failure vetoes remote successes, while
// contradictory independent success/failure quorums yield Unknown, not Down.
// Publication eligibility is set by the caller independently of probe results.
func (c *Collector) Merge(now int64, p MergePolicy) (Evidence, error) {
	if now < 0 || p.FailureQuorum < 1 || p.RecoveryQuorum < 1 {
		return Evidence{}, ErrMergePolicy
	}
	var out Evidence
	selfState := Unknown
	var selfReport Observation
	for i := range c.n {
		o := &c.observers[i]
		if !o.seen || o.latest.At > now || o.latest.Until <= now {
			continue
		}
		if o.config.Source == Self {
			selfState, selfReport = o.latest.State, o.latest
			continue
		}
		if o.latest.State == Up {
			out.RemoteUp++
		} else {
			out.RemoteDown++
		}
	}
	switch {
	case selfState == Down:
		out.State, out.SelfOnly = Down, out.RemoteDown < p.FailureQuorum
		out.support, out.quorum = []Observation{selfReport}, 1
	case out.RemoteDown >= p.FailureQuorum && out.RemoteUp >= p.RecoveryQuorum:
		out.Conflict = true
		return out, nil
	case out.RemoteDown >= p.FailureQuorum:
		out.State = Down
	case out.RemoteUp >= p.RecoveryQuorum && out.RemoteDown < p.FailureQuorum:
		out.State = Up
	case out.RemoteDown == 0 && out.RemoteUp == 0 && selfState == Up && p.AllowSelfOnly:
		out.State, out.SelfOnly = Up, true
		out.support, out.quorum = []Observation{selfReport}, 1
	default:
		return out, nil
	}
	if out.quorum == 0 {
		out.quorum = p.RecoveryQuorum
		if out.State == Down {
			out.quorum = p.FailureQuorum
		}
		for i := range c.n {
			o := &c.observers[i]
			if o.config.Source != Self && o.seen && o.latest.At <= now && o.latest.Until > now && o.latest.State == out.State {
				out.support = append(out.support, o.latest)
			}
		}
		slices.SortFunc(out.support, func(a, b Observation) int {
			if newerObservation(a, b) {
				return -1
			}
			if newerObservation(b, a) {
				return 1
			}
			return 0
		})
	}
	out.selectQuorum(nil)
	return out, nil
}

// selectQuorum takes the newest complete set of unused reports. A consumed
// report may still confirm a finding, but cannot advance a streak again.
func (e *Evidence) selectQuorum(consumed map[uint64]ReportVersion) []Observation {
	if e.quorum == 0 {
		return nil // A direct sample has only its timestamp.
	}
	votes := e.support[:e.quorum]
	if len(consumed) != 0 {
		votes = make([]Observation, 0, e.quorum)
		for _, r := range e.support {
			if v := consumed[r.ReporterID]; v.Generation == r.Generation && v.Sequence >= r.Sequence {
				continue
			}
			votes = append(votes, r)
			if len(votes) == e.quorum {
				break
			}
		}
		if len(votes) < e.quorum {
			return nil
		}
	}
	e.At, e.Until = votes[e.quorum-1].At, math.MaxInt64
	for _, r := range votes {
		e.Until = min(e.Until, r.Until)
	}
	return votes
}

func newerObservation(a, b Observation) bool {
	if a.At != b.At {
		return a.At > b.At
	}
	if a.Until != b.Until {
		return a.Until > b.Until
	}
	return a.ReporterID < b.ReporterID
}

// HealthPolicy controls consecutive evidence thresholds and hold intervals.
// Time intervals are milliseconds.
type HealthPolicy struct {
	Failures, Successes                  uint16
	SampleSpacing, HoldDown, LastGoodFor int64
}

// DefaultHealthPolicy uses three failures, two recoveries, five-second sampling,
// a thirty-second hold, and a five-minute last-good deadline.
func DefaultHealthPolicy() HealthPolicy {
	return HealthPolicy{Failures: 3, Successes: 2, SampleSpacing: 5000, HoldDown: 30000, LastGoodFor: DefaultLastGoodMillis}
}

// ReportVersion identifies the last report counted from one observer.
type ReportVersion struct {
	Generation, Sequence uint64
}

// HealthState is an endpoint-and-address-generation state, persisted by the
// caller. Do not transfer it to a different IP or a newly configured listener.
// RemoteFailure prevents a self-only report from recovering a failure that
// was independently confirmed outside the endpoint, even after its evidence
// has expired.
type HealthState struct {
	Availability
	LastSampleAt      int64
	LastEvidenceUntil int64
	LastNow           int64
	HoldUntil         int64
	Failures          uint16
	Successes         uint16
	RemoteFailure     bool
	// Consumed maps observer IDs to counted reports. Persist it with the
	// collector's accepted reports and treat it as immutable. A state that
	// was stored without it does not count the reports of the next evidence.
	Consumed map[uint64]ReportVersion
}

// NextHealth is pure. Sample streaks only advance on NEW supporting evidence
// whose observation timestamp is at least SampleSpacing beyond the previous
// counted sample. Ticks, duplicate packets, stale old quorums and report
// delivery bursts therefore cannot manufacture consecutive failures.
// A sample that supports the state renews FreshUntil. Without one the state
// becomes Unknown at that deadline. An expired failure leaves no last-good
// grace, and Up still requires the full recovery.
func NextHealth(previous HealthState, sample Evidence, now int64, p HealthPolicy) (HealthState, error) {
	if now < 0 || now < previous.LastNow || p.Failures == 0 || p.Successes == 0 || p.SampleSpacing <= 0 || p.HoldDown < 0 || p.LastGoodFor < p.SampleSpacing {
		return previous, ErrHealthPolicy
	}
	if sample.State > Down || sample.At < 0 || sample.Until < 0 {
		return previous, ErrEvidence
	}
	next := previous
	next.Consumed = maps.Clone(previous.Consumed)
	next.LastNow = now
	if next.State != Unknown && next.At(now) == Unknown {
		if next.State == Down {
			next.LastGoodUntil = 0
		}
		next.State = Unknown
	}
	if sample.State == Unknown || sample.At > now || sample.Until <= now {
		next.Failures, next.Successes = 0, 0
		return next, nil
	}
	// A self veto and a later independent confirmation can have the same
	// sample time. Strengthen the recovery requirement even between samples.
	if next.State == Down && sample.State == Down && !sample.SelfOnly {
		next.RemoteFailure = true
	}
	// A state that counted samples without recording their reports, as one
	// stored without Consumed, cannot tell which of them it counted. It takes
	// all present reports as counted and waits for new ones.
	if previous.Consumed == nil && previous.LastSampleAt != 0 && sample.quorum != 0 {
		next.Consumed = make(map[uint64]ReportVersion, len(sample.support))
		for _, r := range sample.support {
			next.Consumed[r.ReporterID] = ReportVersion{Generation: r.Generation, Sequence: r.Sequence}
		}
		return next, nil
	}
	votes := sample.selectQuorum(previous.Consumed)
	if len(votes) != sample.quorum || sample.Until <= now {
		return next, nil
	}
	if sample.At <= next.LastSampleAt || (next.LastSampleAt != 0 && sample.At-next.LastSampleAt < p.SampleSpacing) {
		return next, nil
	}
	if sample.Until <= sample.At || sample.At > math.MaxInt64-p.LastGoodFor || now > math.MaxInt64-p.HoldDown {
		return previous, ErrEvidenceDeadline
	}
	if next.LastEvidenceUntil != 0 && sample.At >= next.LastEvidenceUntil {
		next.Failures, next.Successes = 0, 0
	}
	if len(votes) != 0 && next.Consumed == nil {
		next.Consumed = make(map[uint64]ReportVersion, len(votes))
	}
	for _, r := range votes {
		next.Consumed[r.ReporterID] = ReportVersion{Generation: r.Generation, Sequence: r.Sequence}
	}
	next.LastSampleAt = sample.At
	next.LastEvidenceUntil = sample.Until
	if sample.State == Down {
		next.Successes = 0
		if next.Failures < p.Failures {
			next.Failures++
		}
		if next.Failures >= p.Failures || next.State == Down {
			if next.State != Down {
				next.HoldUntil = now + p.HoldDown
			}
			next.State, next.FreshUntil = Down, sample.Until
			if !sample.SelfOnly {
				next.RemoteFailure = true
			}
		}
		return next, nil
	}
	next.Failures = 0
	if next.RemoteFailure && sample.SelfOnly {
		next.Successes = 0
		return next, nil
	}
	if next.Successes < p.Successes {
		next.Successes++
	}
	if next.Successes >= p.Successes && now >= next.HoldUntil {
		next.State, next.FreshUntil, next.LastGoodUntil = Up, sample.Until, sample.At+p.LastGoodFor
		next.RemoteFailure = false
	}
	return next, nil
}
