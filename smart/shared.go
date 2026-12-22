package smart

import (
	"maps"
	"slices"
)

// HealthFrame is one durable, versioned checkpoint shared by an aggregator and
// read nodes. Commit the complete frame with a compare-and-swap on Generation.
type HealthFrame struct {
	AlgorithmVersion int
	Generation       uint64
	Targets          map[uint64]HealthState
	Reports          map[uint64]CollectorCheckpoint
}

// Aggregation defines the trusted identities for a single target generation.
type Aggregation struct {
	Reporters         []Reporter
	MaxAge, MaxFuture int64
	Merge             MergePolicy
	Health            HealthPolicy
}

// Advance merges authenticated observations for one target into a detached
// frame. Call without reports to advance expiry. A rejected batch changes
// neither the prior state nor the replay watermarks.
func (f HealthFrame) Advance(target uint64, now int64, a Aggregation, reports ...Observation) (HealthFrame, error) {
	if err := checkVersion(f.AlgorithmVersion); err != nil {
		return HealthFrame{}, err
	}
	if target == 0 || f.Generation == ^uint64(0) {
		return HealthFrame{}, ErrObserverGeneration
	}
	c, err := RestoreCollector(a.Reporters, a.MaxAge, a.MaxFuture, now, f.Reports[target])
	if err != nil {
		return HealthFrame{}, err
	}
	for _, r := range reports {
		if _, err = c.Observe(now, r); err != nil {
			return HealthFrame{}, err
		}
	}
	evidence, err := c.Merge(now, a.Merge)
	if err != nil {
		return HealthFrame{}, err
	}
	state, err := NextHealth(f.Targets[target], evidence, now, a.Health)
	if err != nil {
		return HealthFrame{}, err
	}
	next := HealthFrame{AlgorithmVersion: AlgorithmVersion, Generation: f.Generation + 1, Targets: make(map[uint64]HealthState, len(f.Targets)+1), Reports: make(map[uint64]CollectorCheckpoint, len(f.Reports)+1)}
	for id, saved := range f.Targets {
		if id != target {
			saved.Consumed = maps.Clone(saved.Consumed)
			next.Targets[id] = saved
		}
	}
	for id, c := range f.Reports {
		if id != target {
			next.Reports[id] = CollectorCheckpoint{Observations: slices.Clone(c.Observations)}
		}
	}
	next.Targets[target] = state
	next.Reports[target] = c.Checkpoint()
	return next, nil
}

// Image extracts only the query-side data from the durable frame.
func (f HealthFrame) Image(loads map[uint64]LoadState) RuntimeImage {
	version := f.AlgorithmVersion
	if version == 0 {
		version = AlgorithmVersion
	}
	image := RuntimeImage{AlgorithmVersion: version, Generation: f.Generation, Targets: make(map[uint64]Availability, len(f.Targets)), Loads: maps.Clone(loads)}
	for id, state := range f.Targets {
		image.Targets[id] = state.Availability
	}
	return image
}
