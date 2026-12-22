package authdns

import (
	"context"
	"errors"
	"time"

	"github.com/djylb/authdns/transfer"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

// Secondary pulls one explicitly configured zone. Use a separate database
// from writable primaries. Run keeps the zone current, and Notify can be passed
// to transfer.Config.OnNotify.
type Secondary struct {
	Server  *Server
	Fetcher *transfer.Fetcher
	Origin  string
	Primary transfer.Target
}

// refreshState is the only record of the transfers of one zone. Its fields are
// guarded by database.mu.
type refreshState struct {
	// cycle is set from the first request until the zone is idle again.
	cycle *refreshCycle
	// wake tells Run about a request.
	wake chan struct{}
	// runs counts the active calls of Run.
	runs int
	// active reports a transfer in progress. A request that arrives meanwhile may
	// be too late for it and causes one more.
	active    bool
	requested bool
}

type refreshCycle struct {
	done chan struct{}
	err  error
	wait time.Duration
	// abandoned means that the caller that did the work was cancelled.
	abandoned bool
}

func (s *refreshState) begin() *refreshCycle {
	if s.cycle == nil {
		s.cycle = &refreshCycle{done: make(chan struct{})}
	}
	return s.cycle
}

func (s *refreshState) end(result refreshCycle) {
	cycle := s.cycle
	cycle.err, cycle.wait, cycle.abandoned = result.err, result.wait, result.abandoned
	s.cycle = nil
	close(cycle.done)
}

// state returns the shared record of a valid configuration.
func (r Secondary) state() (string, *refreshState, error) {
	name, err := Name(r.Origin)
	if err != nil || r.Server == nil || r.Server.db == nil || r.Fetcher == nil {
		return "", nil, ErrConfig
	}
	d := r.Server.db
	d.mu.Lock()
	defer d.mu.Unlock()
	state := d.refreshes[name]
	if state == nil {
		state = &refreshState{wake: make(chan struct{}, 1)}
		d.refreshes[name] = state
	}
	return name, state, nil
}

// Notify treats an authenticated NOTIFY as a hint. The source and origin
// must match the configured primary. The advertised serial is never trusted.
// Notify only marks the zone. Run transfers it, once more if a transfer is
// already in progress. Without Run, Notify returns ErrUnavailable, so that the
// primary keeps trying.
func (r Secondary) Notify(ctx context.Context, n transfer.Notice) error {
	name, state, err := r.state()
	if err != nil {
		return err
	}
	if name != n.Origin || r.Primary.Address.Addr().Unmap() != n.Peer.Unmap() {
		return ErrZone
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	d := r.Server.db
	d.mu.Lock()
	defer d.mu.Unlock()
	if state.runs == 0 {
		return ErrUnavailable
	}
	state.requested = true
	state.begin()
	select {
	case state.wake <- struct{}{}:
	default:
	}
	return nil
}

// WaitRefresh waits until no refresh is requested or in progress. It returns the
// result of the last one.
func (r Secondary) WaitRefresh(ctx context.Context) error {
	_, state, err := r.state()
	if err != nil {
		return err
	}
	d := r.Server.db
	for {
		d.mu.Lock()
		cycle := state.cycle
		d.mu.Unlock()
		if cycle == nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-cycle.done:
		}
		if !cycle.abandoned {
			return cycle.err
		}
		err = cycle.err
	}
}

// Refresh performs AXFR initially, then IXFR. On success it renews the lease
// from SOA EXPIRE and returns the next refresh interval. On failure it keeps
// the previous publication and returns SOA RETRY when available. After the
// lease has expired it performs AXFR and accepts any serial. It never
// replaces a refused name. Concurrent calls share one transfer.
func (r Secondary) Refresh(ctx context.Context) (time.Duration, error) {
	name, state, err := r.state()
	if err != nil {
		return 0, err
	}
	d := r.Server.db
	for {
		d.mu.Lock()
		cycle, active := state.begin(), state.active
		if !active {
			state.active, state.requested = true, false
		}
		d.mu.Unlock()
		if !active {
			wait, refreshErr := r.perform(ctx, name, state)
			return wait, refreshErr
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-cycle.done:
		}
		if !cycle.abandoned {
			return cycle.wait, cycle.err
		}
	}
}

// perform transfers the zone until no newer request is left.
func (r Secondary) perform(ctx context.Context, name string, state *refreshState) (time.Duration, error) {
	d := r.Server.db
	for {
		wait, err := r.refresh(ctx, name)
		d.mu.Lock()
		abandoned := err != nil && ctx.Err() != nil
		if state.requested && !abandoned {
			state.requested = false
			d.mu.Unlock()
			continue
		}
		state.active = false
		state.end(refreshCycle{wait: wait, err: err, abandoned: abandoned})
		if state.requested {
			// Run still has to follow the request.
			state.begin()
		}
		d.mu.Unlock()
		return wait, err
	}
}

func (r Secondary) refresh(ctx context.Context, name string) (time.Duration, error) {
	s := r.Server
	old := s.view.Load()
	initial := old.zones[name]
	if initial != nil && initial.refused {
		return 0, ErrZone
	}
	base, exists := old.journal.Load(name)
	// RFC 1034 section 4.3.5: expired data no longer counts as a copy, not even to
	// compare serials with a primary that was restored from a backup.
	expired := exists && initial.expired(s.clock.Now())
	var retry time.Duration
	var snap *transfer.Snapshot
	var err error
	if exists {
		retry = time.Second * time.Duration(initial.soa.Retry)
	}
	if exists && !expired {
		snap, err = r.Fetcher.FetchIXFR(ctx, base, r.Primary)
	} else {
		snap, err = r.Fetcher.FetchAXFR(ctx, name, r.Primary)
	}
	if err != nil {
		return retry, err
	}
	records := snap.Records()
	soa := records[0].(*dns.SOA)
	if soa.Expire == 0 {
		return retry, ErrZone
	}
	now := s.clock.Now()
	until := now.Add(time.Second * time.Duration(soa.Expire))
	for {
		old = s.view.Load()
		if current, _ := old.journal.Load(name); current != base || old.zones[name] != initial {
			return retry, ErrRevision
		}
		e := Entry{Origin: name, Revision: old.revision + 1, Actor: r.Primary.KeyName, At: now, ValidUntil: until, Replace: expired}
		if snap == base {
			e.Renew = true
		} else {
			e.Wire = snap.Wire()
			e.snapshot = snap
		}
		err = s.apply(ctx, []Entry{e}, true, nil, 0)
		if errors.Is(err, ErrRevision) && s.view.Load() != old && ctx.Err() == nil {
			continue
		}
		if err != nil {
			return retry, err
		}
		break
	}
	return time.Second * time.Duration(soa.Refresh), nil
}

// Run transfers the zone at once, after each Notify, and otherwise after SOA
// REFRESH or RETRY. retry is used before the first successful transfer or for
// zero intervals. A failed refresh never extends the serving lease. Run returns
// on context cancellation, which also ends a transfer. onError, if supplied, runs
// synchronously after each failure.
func (r Secondary) Run(ctx context.Context, retry time.Duration, onError func(error)) error {
	if retry <= 0 {
		return ErrZone
	}
	_, state, err := r.state()
	if err != nil {
		return err
	}
	d := r.Server.db
	d.mu.Lock()
	state.runs++
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		state.runs--
		if state.runs == 0 && state.requested {
			state.requested = false
			if !state.active {
				state.end(refreshCycle{err: ctx.Err()})
			}
		}
	}()
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		wait, refreshErr := r.Refresh(ctx)
		if refreshErr != nil && onError != nil && ctx.Err() == nil {
			onError(refreshErr)
		}
		if wait <= 0 {
			wait = retry
		}
		if err = r.idle(ctx, state, wait); err != nil {
			return err
		}
	}
}

// idle returns when the next transfer is due.
func (r Secondary) idle(ctx context.Context, state *refreshState, wait time.Duration) error {
	timer := timeshim.NewTimer(r.Server.clock, wait)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		case <-state.wake:
		}
		r.Server.db.mu.Lock()
		requested := state.requested
		r.Server.db.mu.Unlock()
		if requested {
			return nil
		}
	}
}
