package flatten

import (
	"context"
	"fmt"
	"math"
	"sync/atomic"
	"time"

	"github.com/djylb/authdns"
	"github.com/djylb/authdns/internal/configerr"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

// Error is a stable configuration or refresh error suitable for errors.Is.
type Error string

// Error returns the diagnostic text.
func (e Error) Error() string { return string(e) }

// Is groups configuration failures under authdns.ErrConfig.
func (e Error) Is(target error) bool { return e == ErrConfig && target == configerr.ErrInvalid }

const (
	// ErrConfig indicates an invalid origin, target, resolver or resource bound.
	ErrConfig Error = "flatten: invalid configuration"
	// ErrBusy indicates that another Refresh is still in progress.
	ErrBusy Error = "flatten: refresh already in progress"
	// ErrResponse indicates an incomplete, truncated or inconsistent DNS response.
	ErrResponse Error = "flatten: unusable target response"
	// ErrLoop indicates a CNAME loop or a chain returning to the local origin.
	ErrLoop Error = "flatten: alias loop"
	// ErrLimit indicates that a configured chain or record bound was exceeded.
	ErrLimit Error = "flatten: resource limit exceeded"
)

// TargetResolver obtains a complete IN-class response for a specific target and
// either dns.TypeA or dns.TypeAAAA. It must honor ctx, return an untruncated
// response, and retain no right to mutate that response after Lookup returns.
// It owns recursive resolution, DNSSEC validation and permitted network access.
type TargetResolver interface {
	Lookup(ctx context.Context, name string, qtype uint16) (*dns.Msg, error)
}

// LookupFunc adapts a function to TargetResolver.
type LookupFunc func(context.Context, string, uint16) (*dns.Msg, error)

// Lookup calls f.
func (f LookupFunc) Lookup(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
	return f(ctx, name, qtype)
}

// Config describes one immutable alias and its refresh policy. Zero bounds use
// MaxTTL=300 seconds, MaxDepth=8 CNAME hops, MaxRecords=256 records across both
// families and Timeout=5 seconds. MaxTTL cannot exceed the DNS signed TTL range.
// Size the depth and record budgets for the trusted resolver in use.
//
// PolicyEpoch identifies the caller's resolver view and trust/network policy.
// A policy change requires a new Cache and a new epoch; cached data is never
// imported or silently reused across instances. Nil Clock uses timeshim.Real.
type Config struct {
	Clock       timeshim.Clock
	Resolver    TargetResolver
	Origin      string
	Target      string
	PolicyEpoch uint64
	Timeout     time.Duration
	MaxDepth    int
	MaxRecords  int
	MaxTTL      uint32
}

// Key identifies the fixed target cache. Persisted storage must also separate
// A from AAAA and preserve the original absolute expiration times. Generation
// numbers are local to an instance and are not a substitute for PolicyEpoch.
type Key struct {
	Origin      string
	Target      string
	PolicyEpoch uint64
}

// Family is a copied family view. Records contain the local origin's addresses
// only while fresh, with TTL capped at the remaining lifetime. Negative means a
// well-formed DNS negative response was observed; it is never returned as local
// NODATA because a declared dynamic type must retain its DNSSEC namespace.
type Family struct {
	ValidUntil time.Time
	Records    []dns.RR
	Negative   bool
}

// Snapshot is a coherent, caller-owned view of one A/AAAA publication. Generation
// zero means that no complete refresh has succeeded. NextRefresh is the earliest
// absolute family deadline, possibly already in the past. Callers may schedule
// an earlier refresh, and must choose a separate bounded retry delay on errors.
type Snapshot struct {
	RefreshedAt time.Time
	ObservedAt  time.Time
	NextRefresh time.Time
	A           Family
	AAAA        Family
	Generation  uint64
}

// DefaultRecords returns an independent copy of all positive records that were
// fresh at this view's ObservedAt. If neither family was usable it returns
// authdns.ErrUnavailable. Delayed publishers must obtain a new Cache.Snapshot.
// A caller updating a previously declared type must handle a now-missing family
// explicitly; it must not silently publish a negative answer in its place.
func (s Snapshot) DefaultRecords() ([]dns.RR, error) {
	if len(s.A.Records)+len(s.AAAA.Records) == 0 {
		return nil, authdns.ErrUnavailable
	}
	records := make([]dns.RR, 0, len(s.A.Records)+len(s.AAAA.Records))
	for _, family := range [2]Family{s.A, s.AAAA} {
		for _, record := range family.Records {
			records = append(records, dns.Copy(record))
		}
	}
	return records, nil
}

// Update reports one refresh publication. Changed compares the normalized
// addresses, original capped TTLs and negative states with the prior generation.
// Recovery of an expired positive family also marks Changed. Renewal of a still
// fresh family alone does not. When Changed is true the embedding publisher must
// update default records, advance its persisted SOA serial and notify secondaries
// as one zone publication.
type Update struct {
	Snapshot Snapshot
	Changed  bool
}

type family struct {
	validUntil time.Time
	records    []dns.RR
	ttl        uint32
	negative   bool
}

type generation struct {
	refreshedAt time.Time
	a           family
	aaaa        family
	number      uint64
}

// Cache is a fixed apex alias with an atomically published A/AAAA generation.
// Construct it with New. It implements authdns.Resolver. Refresh calls serialize
// by rejecting overlap, while Resolve never waits for a refresh or performs I/O.
type Cache struct {
	clock      timeshim.Clock
	resolver   TargetResolver
	key        Key
	current    atomic.Pointer[generation]
	timeout    time.Duration
	maxDepth   int
	maxRecords int
	maxTTL     uint32
	busy       atomic.Bool
}

// New validates a fixed alias. Refresh must succeed before any addresses can be
// served. The local apex cannot directly or indirectly alias itself.
func New(config Config) (*Cache, error) {
	origin, originErr := authdns.Name(config.Origin)
	target, targetErr := authdns.Name(config.Target)
	if originErr != nil || targetErr != nil || origin == "." || target == "." ||
		config.Resolver == nil || wildcard(origin) || wildcard(target) {
		return nil, ErrConfig
	}
	if origin == target {
		return nil, ErrLoop
	}
	if config.MaxTTL == 0 {
		config.MaxTTL = 300
	}
	if config.MaxDepth == 0 {
		config.MaxDepth = 8
	}
	if config.MaxRecords == 0 {
		config.MaxRecords = 256
	}
	if config.Timeout == 0 {
		config.Timeout = 5 * time.Second
	}
	if config.MaxTTL > math.MaxInt32 || config.MaxDepth < 1 ||
		config.MaxRecords < 1 || config.Timeout < 0 {
		return nil, ErrConfig
	}
	cache := &Cache{
		clock: timeshim.Or(config.Clock), resolver: config.Resolver,
		key:     Key{Origin: origin, Target: target, PolicyEpoch: config.PolicyEpoch},
		timeout: config.Timeout, maxDepth: config.MaxDepth,
		maxRecords: config.MaxRecords, maxTTL: config.MaxTTL,
	}
	cache.current.Store(&generation{})
	return cache, nil
}

func wildcard(name string) bool {
	labels := dns.SplitDomainName(name)
	return len(labels) > 0 && labels[0] == "*"
}

// Key returns the immutable target and policy identity.
func (c *Cache) Key() Key { return c.key }

// Refresh resolves the configured target's A and AAAA under one injected-clock
// timeout and publishes both outcomes at once. CNAME TTLs and terminal RRset or
// negative SOA TTLs bound freshness. Time spent looking up data consumes that
// lifetime: expiry is measured conservatively from refresh start.
//
// A valid negative response replaces that family's old addresses. Any temporary
// lookup/protocol failure leaves the complete previous generation and its
// original expiry untouched. The returned Snapshot then describes that unchanged
// generation. An injected resolver must honor context cancellation; this package
// does not spawn an unbounded goroutine to compensate for a broken resolver.
func (c *Cache) Refresh(ctx context.Context) (Update, error) {
	if !c.busy.CompareAndSwap(false, true) {
		return Update{Snapshot: c.Snapshot()}, ErrBusy
	}
	defer c.busy.Store(false)
	ctx, cancel := timeshim.WithTimeout(ctx, c.clock, c.timeout)
	defer cancel()
	started := c.clock.Now()
	budget := c.maxRecords
	a, err := c.lookup(ctx, dns.TypeA, &budget)
	if err != nil {
		return Update{Snapshot: c.Snapshot()}, fmt.Errorf("flatten A: %w", err)
	}
	aaaa, err := c.lookup(ctx, dns.TypeAAAA, &budget)
	if err != nil {
		return Update{Snapshot: c.Snapshot()}, fmt.Errorf("flatten AAAA: %w", err)
	}
	if err = ctx.Err(); err != nil {
		return Update{Snapshot: c.Snapshot()}, err
	}
	old := c.current.Load()
	if old.number == math.MaxUint64 {
		return Update{Snapshot: c.Snapshot()}, ErrLimit
	}
	a.validUntil = started.Add(time.Duration(a.ttl) * time.Second)
	aaaa.validUntil = started.Add(time.Duration(aaaa.ttl) * time.Second)
	next := &generation{refreshedAt: started, a: a, aaaa: aaaa, number: old.number + 1}
	published := c.clock.Now()
	changed := old.number == 0 || !sameFamily(old.a, a) || !sameFamily(old.aaaa, aaaa) ||
		available(old.a, started) != available(a, published) ||
		available(old.aaaa, started) != available(aaaa, published)
	c.current.Store(next)
	return Update{Snapshot: next.snapshot(published), Changed: changed}, nil
}

func available(f family, now time.Time) bool {
	return len(f.records) != 0 && now.Before(f.validUntil)
}

func sameFamily(left, right family) bool {
	if left.negative != right.negative || left.ttl != right.ttl || len(left.records) != len(right.records) {
		return false
	}
	for i, record := range left.records {
		if !dns.IsDuplicate(record, right.records[i]) {
			return false
		}
	}
	return true
}

// Resolve returns one borrowed immutable RRset and its absolute expiry. The
// authdns engine copies it and caps TTL using ValidUntil. Callers must not mutate
// the borrowed records. Query.Now must come from the same non-rewinding clock as
// Config.Clock. Negative, expired, uninitialized and non-apex queries return
// authdns.ErrUnavailable; no answer path invokes the target resolver.
func (c *Cache) Resolve(ctx context.Context, query authdns.Query) (authdns.DynamicAnswer, error) {
	if err := ctx.Err(); err != nil {
		return authdns.DynamicAnswer{}, err
	}
	if query.Name != c.key.Origin || query.Owner != c.key.Origin || query.Origin != c.key.Origin {
		return authdns.DynamicAnswer{}, authdns.ErrUnavailable
	}
	current := c.current.Load()
	var selected family
	switch query.Type {
	case dns.TypeA:
		selected = current.a
	case dns.TypeAAAA:
		selected = current.aaaa
	default:
		return authdns.DynamicAnswer{}, authdns.ErrUnavailable
	}
	if current.number == 0 || query.Now.Before(current.refreshedAt) || len(selected.records) == 0 ||
		!query.Now.Before(selected.validUntil) {
		return authdns.DynamicAnswer{}, authdns.ErrUnavailable
	}
	return authdns.DynamicAnswer{Records: selected.records, ValidUntil: selected.validUntil}, nil
}

// Snapshot copies a coherent generation using one clock observation. Expired
// records are omitted, so a monitoring or storage caller cannot accidentally
// mistake a retained but stale generation for fresh data.
func (c *Cache) Snapshot() Snapshot { return c.current.Load().snapshot(c.clock.Now()) }

// DefaultRecords returns fresh copied default records from one coherent view.
func (c *Cache) DefaultRecords() ([]dns.RR, error) { return c.Snapshot().DefaultRecords() }

func (g *generation) snapshot(now time.Time) Snapshot {
	if g.number == 0 {
		return Snapshot{ObservedAt: now}
	}
	deadline := g.a.validUntil
	if g.aaaa.validUntil.Before(deadline) {
		deadline = g.aaaa.validUntil
	}
	return Snapshot{
		Generation: g.number, RefreshedAt: g.refreshedAt, ObservedAt: now,
		NextRefresh: deadline, A: g.a.snapshot(now), AAAA: g.aaaa.snapshot(now),
	}
}

func (f family) snapshot(now time.Time) Family {
	result := Family{Negative: f.negative, ValidUntil: f.validUntil}
	if !now.Before(f.validUntil) {
		return result
	}
	remaining := remainingTTL(f.validUntil, now)
	for _, record := range f.records {
		copyRecord := dns.Copy(record)
		copyRecord.Header().Ttl = min(copyRecord.Header().Ttl, remaining)
		result.Records = append(result.Records, copyRecord)
	}
	return result
}

func remainingTTL(until, now time.Time) uint32 {
	seconds := int64(until.Sub(now) / time.Second)
	if seconds <= 0 {
		return 0
	}
	if seconds > math.MaxInt32 {
		return math.MaxInt32
	}
	return uint32(seconds)
}

// Run refreshes both families immediately and halfway to the next expiry.
// A failed refresh leaves the prior deadlines intact. Publication errors stop
// the worker so a supervisor can reconcile the serial and durable image.
func (c *Cache) Run(ctx context.Context, retry time.Duration, publish func(context.Context, Update) error, onError func(error)) error {
	if retry <= 0 || publish == nil {
		return authdns.ErrZone
	}
	for ctx.Err() == nil {
		update, err := c.Refresh(ctx)
		at := c.clock.Now().Add(retry)
		if err != nil {
			if onError != nil {
				onError(err)
			}
		} else {
			if err = publish(ctx, update); err != nil {
				return err
			}
			snap := update.Snapshot
			if span := snap.NextRefresh.Sub(snap.ObservedAt); span > 0 {
				at = snap.ObservedAt.Add(span / 2)
			}
		}
		timer := timeshim.NewTimerAt(c.clock, at)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return ctx.Err()
}
