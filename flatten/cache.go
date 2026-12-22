package flatten

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"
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
	// ErrBusy indicates an overlapping lookup, a second Run, or a manual
	// refresh while Run has two results of a family left to publish.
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
// It must support concurrent calls for different address families. It owns
// recursive resolution, DNSSEC validation and permitted network access.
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
// MaxStale is how long addresses stay in use after expiry while no refresh
// succeeds. Zero stops at the expiry, a negative value keeps the last result
// until the next success. Stale records have a TTL of at most 30 seconds.
// A positive answer with a zero TTL is stale immediately. Negative answers
// are never extended.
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
// successful family lookups, including renewals. NextRefresh is the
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
// Construct it with New. It implements authdns.Resolver.
// Resolve never waits for a refresh or performs I/O.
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

	mu     sync.Mutex
	busy   [len(familyTypes)]bool
	runner *refresher
}

// New validates a fixed alias. A family can be served as soon as its lookup
// succeeds. The local apex cannot directly or indirectly alias itself.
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

// Refresh looks up both families concurrently. Each result becomes visible as
// soon as it arrives. Refresh waits for both lookups and returns a final snapshot.
// Changed reports whether either installation changed the usable view. Refresh
// returns a lookup error only if both families failed.
//
// CNAME TTLs and terminal RRset or negative SOA TTLs bound freshness from the
// start of each family's lookup. A negative answer replaces old addresses.
// A failed lookup sets Family.Err and leaves the old result and deadlines intact.
//
// Refresh can be called between scheduled lookups during Run, also from its
// callbacks. It returns ErrBusy if either family has a lookup in progress, or
// two results that Run has not finished publishing. Run publishes successful
// manual results in the same order as scheduled results. When Run stops before
// a lookup has started, Refresh returns context.Canceled.
func (c *Cache) Refresh(ctx context.Context) (Update, error) {
	c.mu.Lock()
	if c.busy[0] || c.busy[1] || c.runner != nil && c.runner.full() {
		c.mu.Unlock()
		return Update{Snapshot: c.Snapshot()}, ErrBusy
	}
	c.busy = [len(familyTypes)]bool{true, true}
	r := c.runner
	var results [len(familyTypes)]publication
	if r == nil {
		c.mu.Unlock()
		var workers sync.WaitGroup
		for i := range familyTypes {
			workers.Go(func() { results[i] = c.refreshFamily(ctx, i) })
		}
		workers.Wait()
	} else {
		var done [len(familyTypes)]chan struct{}
		for i := range familyTypes {
			done[i] = make(chan struct{})
			r.requests[i] <- func(worker context.Context) publication {
				lookup, cancel := context.WithCancel(ctx)
				stop := context.AfterFunc(worker, cancel)
				defer stop()
				defer cancel()
				results[i] = c.refreshFamily(lookup, i)
				close(done[i])
				return results[i]
			}
		}
		c.mu.Unlock()
		for i := range familyTypes {
			select {
			case <-done[i]:
			case <-r.exited[i]:
				// The worker has returned, which depends on no callback.
				// Prefer a lookup that it completed before.
				select {
				case <-done[i]:
				default:
					return Update{Snapshot: c.Snapshot()}, context.Canceled
				}
			}
		}
	}
	update := Update{Snapshot: c.Snapshot(), Changed: results[0].changed || results[1].changed}
	if results[0].err != nil && results[1].err != nil {
		return update, errors.Join(results[0].err, results[1].err)
	}
	return update, nil
}

type refreshRequest func(context.Context) publication

type publication struct {
	view    *generation
	at      time.Time
	err     error
	done    chan struct{}
	family  int
	changed bool
}

// maxUnpublished is how many results of one family may wait for publish. A
// scheduled lookup starts after the family's last result was published, and a
// manual one is refused at this bound, so that enqueuing under mu never blocks
// and no lookup waits for a callback.
const maxUnpublished = 2

type refresher struct {
	*Cache
	updates     chan publication
	requests    [len(familyTypes)]chan refreshRequest
	exited      [len(familyTypes)]chan struct{}
	unpublished [len(familyTypes)]int // guarded by Cache.mu
	callbacks   sync.WaitGroup
}

// full reports whether a family cannot queue another result. The caller holds mu.
func (r *refresher) full() bool {
	return slices.Contains(r.unpublished[:], maxUnpublished)
}

func (c *Cache) refreshFamily(ctx context.Context, i int) publication {
	start := c.clock.Now()
	qtype := familyTypes[i]
	found, err := c.lookupFamily(ctx, qtype)
	var p publication
	if err == nil {
		c.setDeadlines(&found, start)
	} else {
		p.err = fmt.Errorf("flatten %s: %w", dns.TypeToString[qtype], err)
	}

	p.at = c.clock.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	next := *c.current.Load()
	p.view = &next
	if err != nil {
		next.families[i].err = err
	} else {
		p.changed = !sameFamily(next.families[i], found, p.at)
		next.families[i] = found
		next.number++
	}
	c.current.Store(&next)
	c.busy[i] = false
	if err == nil && c.runner != nil {
		p.done = make(chan struct{})
		p.family = i
		c.runner.unpublished[i]++
		c.runner.updates <- p
	}
	return p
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
	// RFC 2308 section 5 forbids reuse of an expired negative answer.
	if c.maxStale == 0 || f.state == Negative {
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

// Compare the usable states and addresses at installation, ignoring TTLs.
func sameFamily(left, right family, now time.Time) bool {
	before, _ := left.at(now)
	after, _ := right.at(now)
	if before != after {
		return false
	}
	if before != Positive {
		return true
	}
	if len(left.records) != len(right.records) {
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

// Run refreshes each family immediately and then halfway to its expiry. After
// a failure or a result with no remaining lifetime it waits retry, which must
// be positive. Run calls publish serially for each success in installation
// order. Each worker reports its own failures to onError, if set, which may
// run concurrently with publish and other error callbacks. A publication
// error stops both workers so the caller can reconcile the durable image.
// Run waits for all lookups and callbacks before returning.
func (c *Cache) Run(ctx context.Context, retry time.Duration, publish func(context.Context, Update) error, onError func(error)) error {
	if retry <= 0 || publish == nil {
		return ErrConfig
	}
	c.mu.Lock()
	if c.runner != nil || c.busy[0] || c.busy[1] {
		c.mu.Unlock()
		return ErrBusy
	}
	r := &refresher{Cache: c, updates: make(chan publication, maxUnpublished*len(familyTypes))}
	for i := range familyTypes {
		r.requests[i] = make(chan refreshRequest, 1)
		r.exited[i] = make(chan struct{})
		c.busy[i] = true
	}
	c.runner = r
	c.mu.Unlock()

	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
		r.callbacks.Wait()
		c.mu.Lock()
		c.runner = nil
		c.busy = [len(familyTypes)]bool{}
		c.mu.Unlock()
	}()
	for i := range familyTypes {
		workers.Go(func() { r.runFamily(ctx, i, retry, onError) })
	}
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case p := <-r.updates:
			if err := publish(ctx, Update{Snapshot: c.view(p.view, p.at), Changed: p.changed}); err != nil {
				return err
			}
			c.mu.Lock()
			r.unpublished[p.family]--
			c.mu.Unlock()
			close(p.done)
		}
	}
	return ctx.Err()
}

func (r *refresher) runFamily(ctx context.Context, i int, retry time.Duration, onError func(error)) {
	defer close(r.exited[i])
	var request refreshRequest
	for ctx.Err() == nil {
		var p publication
		if request == nil {
			p = r.refreshFamily(ctx, i)
		} else {
			p = request(ctx)
		}
		due := p.at.Add(retry)
		if p.err != nil {
			if onError != nil && ctx.Err() == nil {
				// An error handler may itself request a manual refresh.
				p.done = make(chan struct{})
				r.callbacks.Go(func() {
					defer close(p.done)
					onError(p.err)
				})
			}
		} else if span := p.view.families[i].validUntil.Sub(p.at); span > 0 {
			due = p.at.Add(span / 2)
		}
		request = r.wait(ctx, i, due, p.done)
	}
}

// A manual request reserves both families under mu. If the timer fires at
// the same time, take the reservation instead of starting a second lookup.
func (r *refresher) wait(ctx context.Context, i int, due time.Time, done <-chan struct{}) refreshRequest {
	if done != nil {
		select {
		case <-ctx.Done():
			return nil
		case request := <-r.requests[i]:
			return request
		case <-done:
		}
	}
	timer := timeshim.NewTimerAt(r.clock, due)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil
	case request := <-r.requests[i]:
		return request
	case <-timer.C:
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.busy[i] {
			return <-r.requests[i]
		}
		r.busy[i] = true
		return nil
	}
}
