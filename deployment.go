package authdns

import (
	"context"
	"errors"
	"time"

	"github.com/djylb/timeshim"
)

// Watch reloads immediately and after each invalidation. For transactional
// servers pass nil to replay the store. Failed updates retain the last image.
// A closed channel ends the watch.
func (s *Server) Watch(ctx context.Context, source CatalogSource, changes <-chan struct{}, onError func(error)) error {
	if (s.db == nil) == (source == nil) || changes == nil {
		return ErrConfig
	}
	for ctx.Err() == nil {
		var err error
		if source != nil {
			err = s.Reload(ctx, source)
		} else {
			err = s.Sync(ctx)
		}
		if err != nil {
			if onError == nil {
				return err
			}
			onError(err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case _, ok := <-changes:
			if !ok {
				return nil
			}
		}
	}
	return ctx.Err()
}

// Anycast binds local readiness to an idempotent deployment-owned announcer.
// Set must honor context deadlines. Probe checks listeners or remote health.
// The deployment must also arrange withdrawal if the process dies.
type Anycast struct {
	Set                       func(context.Context, bool) error
	Probe                     func(context.Context) bool
	Origins                   []string
	MinRevision               uint64
	Interval, Margin, Timeout time.Duration
}

// RunAnycast reconciles route state, starting withdrawn and withdrawing on
// cancellation or failure. Margin must cover polling and callback delays.
// Set, Probe, Origins and positive Interval and Timeout are required, and
// Timeout can be at most half of Margin less Interval.
func (s *Server) RunAnycast(ctx context.Context, a Anycast) (err error) {
	if a.Set == nil || a.Probe == nil || len(a.Origins) == 0 || a.Interval <= 0 || a.Timeout <= 0 || a.Margin < a.Interval || a.Timeout > (a.Margin-a.Interval)/2 {
		return ErrConfig
	}
	set := func(parent context.Context, state bool) error {
		bounded, cancel := context.WithTimeout(parent, a.Timeout)
		defer cancel()
		return a.Set(bounded, state)
	}
	if err = set(ctx, false); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, set(context.WithoutCancel(ctx), false)) }()
	active := false
	for ctx.Err() == nil {
		bounded, cancel := context.WithTimeout(ctx, a.Timeout)
		ready := a.Probe(bounded) && bounded.Err() == nil && s.Ready(a.MinRevision, a.Margin, a.Origins...)
		cancel()
		if active != ready {
			if err = set(ctx, ready); err != nil {
				return err
			}
			active = ready
		}
		timer := timeshim.NewTimerAt(s.clock, s.clock.Now().Add(a.Interval))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return ctx.Err()
}
