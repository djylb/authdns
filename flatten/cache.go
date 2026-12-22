package flatten

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync/atomic"
	"time"

	"github.com/djylb/authdns"
	"github.com/djylb/authdns/internal/configerr"
	"github.com/djylb/authdns/internal/deadline"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

// Error is a stable configuration or refresh error suitable for errors.Is.
type Error string

// Error returns the diagnostic text.
func (e Error) Error() string { return string(e) }

// Is groups configuration failures under authdns.ErrConfig and negative results
// under authdns.ErrUnavailable.
func (e Error) Is(target error) bool {
	return e == ErrConfig && target == configerr.ErrInvalid || e == ErrNegative && target == authdns.ErrUnavailable
}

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
	// ErrNegative indicates that the target answered that it has no address of
	// the requested family. It also matches authdns.ErrUnavailable, because the
	// name itself keeps its declared type; the caller decides what to serve.
	ErrNegative Error = "flatten: target has no such address"
)

// staleTTL is the TTL of records served after their expiry, as RFC 8767
// recommends.
const staleTTL = 30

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
// MaxTTL=300 seconds, MaxDepth=8 CNAME hops, MaxRecords=256 records and
// Timeout=5 seconds. The last three apply to each address family on its own, so
// that one cannot exhaust the other. MaxTTL cannot exceed the DNS signed TTL
// range. Size the depth and record budgets for the trusted resolver in use.
//
// DefaultTTL is the TTL of default records, which do not count down with the
// cached result. Zero selects 60 seconds; MaxTTL caps it.
//
// MaxStale is how long a result stays in use after its expiry while no refresh
// succeeds. Zero stops at the expiry, a negative value keeps the last result
// until the next success. Stale records have a TTL of at most 30 seconds.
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
	MaxStale    time.Duration
	MaxDepth    int
	MaxRecords  int
	MaxTTL      uint32
	DefaultTTL  uint32
}

// Key identifies the fixed target cache. Persisted storage must also separate
// A from AAAA and preserve the original absolute expiration times. Generation
// numbers are local to an instance and are not a substitute for PolicyEpoch.
type Key struct {
	Origin      string
	Target      string
	PolicyEpoch uint64
}

// State classifies the usable result of one address family.
type State uint8

const (
	// Unavailable means that there is no usable result, positive or negative.
	// It is no reason to withdraw the record type; only Negative is.
	Unavailable State = iota
	// Positive means that the target has the addresses in Records.
	Positive
	// Negative means that the target answered that it has no such address. This
	// is never returned as local NODATA, because a declared dynamic type must
	// retain its DNSSEC namespace. Whoever publishes the zone decides whether to
	// withdraw the type.
	Negative
)

// Family is a copied view of one address family, which is refreshed, expires and
// fails on its own. Records contain the local origin's addresses with TTL capped
// at the remaining lifetime. Stale marks a result past its ValidUntil that
// Config.MaxStale keeps in use until UsableUntil. A zero UsableUntil on a usable
// result means that it has no end. RefreshedAt is the start of the lookup that
// gave the result. Err is the failure of the last lookup, or nil if it succeeded.
type Family struct {
	RefreshedAt time.Time
	ValidUntil  time.Time
	UsableUntil time.Time
	Err         error
	Records     []dns.RR
	State       State
	Stale       bool
}

// Snapshot is a coherent, caller-owned view of both families. Generation counts
// the refreshes that gave a result for at least one of them. NextRefresh is the
// earliest ValidUntil of the results, possibly already in the past, or zero
// without any. Callers may refresh earlier, and must choose a separate bounded
// retry delay for a family with an Err.
type Snapshot struct {
	ObservedAt  time.Time
	NextRefresh time.Time
	A           Family
	AAAA        Family
	Generation  uint64
	defaultTTL  uint32
}

// DefaultRecords returns an independent copy of all positive records that were
// usable at this view's ObservedAt, with Config.DefaultTTL. Without any it
// returns ErrNegative if the target denied both families, and
// authdns.ErrUnavailable otherwise. Delayed publishers must obtain a new
// Cache.Snapshot. A caller updating a previously declared type must check the
// State of a missing family: only Negative means that the target has no such
// address. While it is Unavailable, keep what was published.
func (s Snapshot) DefaultRecords() ([]dns.RR, error) {
	if s.A.State == Negative && s.AAAA.State == Negative {
		return nil, ErrNegative
	}
	if len(s.A.Records)+len(s.AAAA.Records) == 0 {
		return nil, authdns.ErrUnavailable
	}
	records := make([]dns.RR, 0, len(s.A.Records)+len(s.AAAA.Records))
	for _, family := range [2]Family{s.A, s.AAAA} {
		for _, record := range family.Records {
			record = dns.Copy(record)
			record.Header().Ttl = s.defaultTTL
			records = append(records, record)
		}
	}
	return records, nil
}

// Update reports one refresh. Changed means that the default records or the
// published types differ: a family has other addresses, another state, or
// recovered after its addresses were no longer usable. A renewal with another
// received TTL and a failed lookup do not count. When Changed is true the
// embedding publisher must update default records, advance its persisted SOA
// serial and notify secondaries as one zone publication.
type Update struct {
	Snapshot Snapshot
	Changed  bool
}

type family struct {
	refreshedAt time.Time
	validUntil  time.Time
	usableUntil time.Time // zero means no end
	records     []dns.RR
	stale       []dns.RR // records with the TTL for use after validUntil
	err         error
	ttl         uint32
	state       State
}

// familyTypes gives the index of each family in a generation.
var familyTypes = [2]uint16{dns.TypeA, dns.TypeAAAA}

type generation struct {
	families [len(familyTypes)]family
	number   uint64
}

// Cache is a fixed apex alias with atomically published A and AAAA results.
// Construct it with New. It implements authdns.Resolver. Refresh calls serialize
// by rejecting overlap, while Resolve never waits for a refresh or performs I/O.
type Cache struct {
	clock      timeshim.Clock
	resolver   TargetResolver
	key        Key
	current    atomic.Pointer[generation]
	timeout    time.Duration
	maxStale   time.Duration
	maxDepth   int
	maxRecords int
	maxTTL     uint32
	defaultTTL uint32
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
	if config.DefaultTTL == 0 {
		config.DefaultTTL = 60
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
		timeout: config.Timeout, maxStale: config.MaxStale, maxDepth: config.MaxDepth,
		maxRecords: config.MaxRecords, maxTTL: config.MaxTTL,
		defaultTTL: min(config.DefaultTTL, config.MaxTTL),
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

// Refresh resolves the configured target's A and AAAA one after the other, each
// under its own injected-clock timeout, and publishes the outcome at once. CNAME
// TTLs and terminal RRset or negative SOA TTLs bound freshness. Time spent looking
// up data consumes that lifetime: expiry is measured conservatively from the start
// of the family's lookup.
//
// A valid negative response replaces that family's old addresses. A temporary
// lookup/protocol failure leaves the family's previous result and its original
// expiry untouched and only sets Family.Err; the result is marked Stale once
// Config.MaxStale extends it. Refresh returns an error if no family succeeded.
// An injected resolver must honor context cancellation; this package does not
// spawn an unbounded goroutine to compensate for a broken resolver.
func (c *Cache) Refresh(ctx context.Context) (Update, error) {
	update, ok, err := c.refresh(ctx, [len(familyTypes)]bool{true, true})
	if ok {
		err = nil
	}
	return update, err
}

// refresh looks up the selected families. It reports whether any of them
// succeeded and the joined errors of those that failed.
func (c *Cache) refresh(ctx context.Context, selected [len(familyTypes)]bool) (update Update, ok bool, err error) {
	if !c.busy.CompareAndSwap(false, true) {
		return Update{Snapshot: c.Snapshot()}, false, ErrBusy
	}
	defer c.busy.Store(false)
	next := *c.current.Load()
	var renewed [len(familyTypes)]*family
	var failures []error
	for i, qtype := range familyTypes {
		if !selected[i] {
			continue
		}
		started := c.clock.Now()
		found, lookupErr := c.lookupFamily(ctx, qtype)
		if lookupErr != nil {
			next.families[i].err = lookupErr
			failures = append(failures, fmt.Errorf("flatten %s: %w", dns.TypeToString[qtype], lookupErr))
			continue
		}
		c.setDeadlines(&found, started)
		renewed[i] = &found
	}
	published := c.clock.Now()
	for i, found := range renewed {
		if found == nil {
			continue
		}
		old := next.families[i]
		update.Changed = update.Changed || !sameFamily(old, *found) ||
			available(old, found.refreshedAt) != available(*found, published)
		next.families[i] = *found
		ok = true
	}
	if ok {
		next.number++
	}
	c.current.Store(&next)
	update.Snapshot = c.view(&next, published)
	return update, ok, errors.Join(failures...)
}

func (c *Cache) lookupFamily(ctx context.Context, qtype uint16) (family, error) {
	ctx, cancel := deadline.WithTimeout(ctx, c.clock, c.timeout)
	defer cancel()
	budget := c.maxRecords
	return c.lookup(ctx, qtype, &budget)
}

func (c *Cache) setDeadlines(f *family, started time.Time) {
	f.refreshedAt = started
	f.validUntil = started.Add(time.Duration(f.ttl) * time.Second)
	f.usableUntil = f.validUntil
	if c.maxStale == 0 {
		return
	}
	f.usableUntil = time.Time{}
	if c.maxStale > 0 {
		f.usableUntil = f.validUntil.Add(c.maxStale)
	}
	for _, record := range f.records {
		aged := dns.Copy(record)
		aged.Header().Ttl = min(aged.Header().Ttl, staleTTL)
		f.stale = append(f.stale, aged)
	}
}

// at returns the state of f at now and whether it is past its expiry.
func (f *family) at(now time.Time) (state State, stale bool) {
	if f.state == Unavailable || now.Before(f.validUntil) {
		return f.state, false
	}
	if f.usableUntil.IsZero() || now.Before(f.usableUntil) {
		return f.state, true
	}
	return Unavailable, false
}

func available(f family, now time.Time) bool {
	state, _ := f.at(now)
	return state == Positive
}

// sameFamily compares what gets published, which excludes the received TTL.
func sameFamily(left, right family) bool {
	if left.state != right.state || len(left.records) != len(right.records) {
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
// Config.Clock. A negative result returns ErrNegative, so that a wrapping
// resolver can serve its published default instead. Unusable, uninitialized and
// non-apex queries return authdns.ErrUnavailable. No answer path invokes the
// target resolver.
func (c *Cache) Resolve(ctx context.Context, query authdns.Query) (authdns.DynamicAnswer, error) {
	if err := ctx.Err(); err != nil {
		return authdns.DynamicAnswer{}, err
	}
	if query.Name != c.key.Origin || query.Owner != c.key.Origin || query.Origin != c.key.Origin {
		return authdns.DynamicAnswer{}, authdns.ErrUnavailable
	}
	index := slices.Index(familyTypes[:], query.Type)
	if index < 0 {
		return authdns.DynamicAnswer{}, authdns.ErrUnavailable
	}
	selected := &c.current.Load().families[index]
	if query.Now.Before(selected.refreshedAt) {
		return authdns.DynamicAnswer{}, authdns.ErrUnavailable
	}
	state, stale := selected.at(query.Now)
	switch {
	case state == Negative:
		return authdns.DynamicAnswer{}, ErrNegative
	case state != Positive:
		return authdns.DynamicAnswer{}, authdns.ErrUnavailable
	case stale:
		return authdns.DynamicAnswer{Records: selected.stale, ValidUntil: selected.usableUntil}, nil
	default:
		return authdns.DynamicAnswer{Records: selected.records, ValidUntil: selected.validUntil}, nil
	}
}

// Snapshot copies both families using one clock observation. Records that are
// no longer usable are omitted and those past their expiry are marked Stale, so
// a caller cannot mistake a retained result for fresh data.
func (c *Cache) Snapshot() Snapshot { return c.view(c.current.Load(), c.clock.Now()) }

// DefaultRecords returns usable copied default records from one coherent view.
func (c *Cache) DefaultRecords() ([]dns.RR, error) { return c.Snapshot().DefaultRecords() }

func (c *Cache) view(g *generation, now time.Time) Snapshot {
	var next time.Time
	for i := range g.families {
		if until := g.families[i].validUntil; next.IsZero() || !until.IsZero() && until.Before(next) {
			next = until
		}
	}
	return Snapshot{
		Generation: g.number, ObservedAt: now, NextRefresh: next, defaultTTL: c.defaultTTL,
		A: g.families[0].snapshot(now), AAAA: g.families[1].snapshot(now),
	}
}

func (f *family) snapshot(now time.Time) Family {
	state, stale := f.at(now)
	result := Family{State: state, Stale: stale, RefreshedAt: f.refreshedAt, ValidUntil: f.validUntil, UsableUntil: f.usableUntil, Err: f.err}
	if state != Positive {
		return result
	}
	records, until := f.records, f.validUntil
	if stale {
		records, until = f.stale, f.usableUntil
	}
	remaining := uint32(math.MaxInt32)
	if !until.IsZero() {
		remaining = remainingTTL(until, now)
	}
	for _, record := range records {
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

// Run refreshes both families immediately and then each of them halfway to its
// expiry, or after retry if its lookup failed. It calls publish after every
// refresh that gave a result, even if the other family failed, and onError with
// the failures. These leave the prior result and deadlines intact. Publication
// errors stop the worker so a supervisor can reconcile the serial and durable
// image.
func (c *Cache) Run(ctx context.Context, retry time.Duration, publish func(context.Context, Update) error, onError func(error)) error {
	if retry <= 0 || publish == nil {
		return authdns.ErrZone
	}
	var due [len(familyTypes)]time.Time
	for ctx.Err() == nil {
		now := c.clock.Now()
		var selected [len(familyTypes)]bool
		for i := range due {
			selected[i] = !now.Before(due[i])
		}
		update, ok, err := c.refresh(ctx, selected)
		if err != nil && onError != nil {
			onError(err)
		}
		if ok {
			if err = publish(ctx, update); err != nil {
				return err
			}
		}
		snap, again := update.Snapshot, c.clock.Now().Add(retry)
		for i, view := range [len(familyTypes)]Family{snap.A, snap.AAAA} {
			if !selected[i] {
				continue
			}
			due[i] = again
			if span := view.ValidUntil.Sub(snap.ObservedAt); ok && view.Err == nil && span > 0 {
				due[i] = snap.ObservedAt.Add(span / 2)
			}
		}
		timer := timeshim.NewTimerAt(c.clock, slices.MinFunc(due[:], time.Time.Compare))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return ctx.Err()
}
