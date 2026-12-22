package authdns

import (
	"context"
	"errors"
	"time"

	"github.com/djylb/authdns/dnssec"
	"github.com/djylb/timeshim"
)

// RunSigner follows one transactional zone's signing and rollover deadlines.
// Run it on its sole writer. The policy must build the current signing
// generation on each call. Invoke Resign when an external event changes the
// policy, e.g. a parent DS observation. Cancellation stops the timer.
// A policy or persistence error is returned to the caller for supervision.
func (s *Server) RunSigner(ctx context.Context, origin string) error {
	if s.db == nil {
		return ErrZone
	}
	name, err := Name(origin)
	if err != nil {
		return err
	}
	for {
		if err = ctx.Err(); err != nil {
			return err
		}
		s.db.mu.Lock()
		view, wake := s.view.Load(), s.db.wake
		s.db.mu.Unlock()
		zone := view.zones[name]
		if zone == nil || zone.signed == nil || zone.refresh.IsZero() {
			return ErrZone
		}
		if !zone.lease.IsZero() && !zone.refresh.Before(zone.lease) {
			return ErrUnavailable
		}
		if s.clock.Now().Before(zone.refresh) {
			timer := timeshim.NewTimerAt(s.clock, zone.refresh)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-wake:
				timer.Stop()
				continue
			case <-timer.C:
			}
		}
		err = s.Resign(ctx, view.revision, "dnssec", name)
		if errors.Is(err, ErrRevision) && view != s.view.Load() {
			continue
		}
		if err != nil {
			return err
		}
		if !s.RefreshAt(name).After(zone.refresh) {
			return dnssec.ErrConfig
		}
	}
}

// Run schedules an immediate transfer followed by SOA REFRESH or RETRY.
// retry is used before the first successful transfer or for zero intervals.
// A failed refresh never extends the serving lease. Run returns on context
// cancellation. onError, if supplied, runs synchronously after each failure.
func (r Secondary) Run(ctx context.Context, retry time.Duration, onError func(error)) error {
	if retry <= 0 || r.Server == nil || r.Server.db == nil || r.Fetcher == nil {
		return ErrZone
	}
	if _, err := Name(r.Origin); err != nil {
		return err
	}
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		wait, err := r.Refresh(ctx)
		if err != nil && onError != nil && ctx.Err() == nil {
			onError(err)
		}
		if wait <= 0 {
			wait = retry
		}
		if err = timeshim.Sleep(ctx, r.Server.clock, wait); err != nil {
			return err
		}
	}
}
