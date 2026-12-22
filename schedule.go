package authdns

import (
	"context"
	"errors"
	"fmt"

	"github.com/djylb/authdns/dnssec"
	"github.com/djylb/timeshim"
)

// RunSigner follows one transactional zone's signing and rollover deadlines.
// Run it on its sole writer. The policy must build the current signing
// generation on each call. Invoke Resign when an external event changes the
// policy, e.g. a parent DS observation. Cancellation stops the timer.
// A policy or persistence error is returned to the caller for supervision.
// If the new publication is already due, RunSigner returns dnssec.ErrConfig.
// Update the policy or renew external signatures before restarting it.
// It returns ErrSignalInput at once, before any deadline, if the stored input
// holds apex CDS or CDNSKEY records that the policy's Signer would refuse.
func (s *Server) RunSigner(ctx context.Context, origin string) error {
	if s.db == nil {
		return ErrZone
	}
	name, err := Name(origin)
	if err != nil {
		return err
	}
	if err = s.signalInput(ctx, name); err != nil {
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
		next := s.RefreshAt(name)
		if !next.After(zone.refresh) || !next.After(s.clock.Now()) {
			return fmt.Errorf("%w: signing %s did not advance the refresh deadline beyond completion, check policy and external signatures", dnssec.ErrConfig, name)
		}
	}
}

// signalInput reports a stored input that the next signing would refuse. The
// input changes only through commits, which refuse it themselves.
func (s *Server) signalInput(ctx context.Context, name string) error {
	zone := s.view.Load().zones[name]
	if zone == nil || !zone.signals(zone.input) {
		return nil
	}
	policy, err := s.db.policy(ctx, name)
	if err != nil || policy.Signer == nil {
		return err
	}
	return zone.stored(errGenerated, zone.input)
}
