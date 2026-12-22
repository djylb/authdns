package authdns

import (
	"math"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Limits bounds UDP work, retained prefix keys and concurrent use of the
// listeners. Zero selects the default. A negative value disables Slip or
// the indicated reservation and removes the limit in every other field.
// Source prefixes are IPv4 /24 or IPv6 /56. One response reserves 1232
// bytes before evaluation. Unused bytes are returned after packing.
// A second starts with the first query after the previous one ended.
type Limits struct {
	// QueriesPerSecond bounds the evaluated queries of all sources. Default 20,000.
	QueriesPerSecond int
	// PerPrefix bounds the evaluated queries of one source prefix. Default 200.
	PerPrefix int
	// BytesPerSecond bounds the response bytes of all sources. Default 8 MiB.
	BytesPerSecond int
	// Prefixes is the number of source prefixes counted separately in one
	// second. Default 4096. Further prefixes share one common bucket.
	Prefixes int
	// Shared bounds the evaluated queries of the common bucket. The default is
	// half of QueriesPerSecond, and at least PerPrefix.
	Shared int
	// Slip answers every Nth query over a limit with an empty truncated
	// response, so that a real resolver behind a crowded or spoofed prefix can
	// retry over TCP. The default is 2; a negative value drops all of them.
	// At most QueriesPerSecond such responses are sent in addition.
	Slip int
	// Connections bounds the open TCP and TLS connections of all listeners of
	// Serve and ServeTLS together. Default 256.
	Connections int
	// ConnectionsPerPrefix bounds those of one source prefix. Default 32.
	ConnectionsPerPrefix int
	// Services bounds the updates, notifications and transfers in progress over
	// UDP, TCP, TLS and QUIC. Default 64. Excess datagrams are dropped,
	// TCP and TLS connections closed and QUIC streams cancelled.
	Services int
	// ServicesPerPrefix bounds those of one source prefix. Default 8.
	ServicesPerPrefix int
	// ReservedServices keeps this many Services slots for updates and
	// notifications together. Default 4, reduced to at most half of Services.
	// A negative value disables the reservation. An explicit reservation
	// can cover all slots. Unlimited services need no reservation.
	ReservedServices int
	// ReservedServicesPerPrefix applies the same rule to ServicesPerPrefix.
	// Default 1, reduced to zero for a single slot.
	ReservedServicesPerPrefix int
}

// LimitStats counts queries over a limit, by the limit that stopped them, and
// separately the refused connections and services.
type LimitStats struct {
	// Queries and Bytes count the server-wide limits.
	Queries uint64
	Bytes   uint64
	// Source counts source prefixes over their own limit and queries without a
	// valid source address.
	Source uint64
	// Shared counts the common bucket of prefixes without their own.
	Shared uint64
	// Responses counts the response rate limit.
	Responses uint64
	// Truncated is how many of all these were allowed a truncated response.
	// The remaining ones were dropped.
	Truncated uint64
	// Connections and ConnectionsPerPrefix count connections closed at once.
	Connections          uint64
	ConnectionsPerPrefix uint64
	// Services and ServicesPerPrefix count updates, notifications and transfers
	// that were not started, including transfers denied by reservations.
	Services          uint64
	ServicesPerPrefix uint64
}

// Total returns the number of queries over any limit. Connections and services
// are not queries.
func (s LimitStats) Total() uint64 {
	return s.Queries + s.Bytes + s.Source + s.Shared + s.Responses
}

// Dropped returns the number of queries that received no response.
func (s LimitStats) Dropped() uint64 { return s.Total() - min(s.Total(), s.Truncated) }

const (
	unlimited                = math.MaxInt
	defaultBuckets           = 4096
	defaultSlip              = 2
	reservedReply            = 1232
	defaultQueries           = 20_000
	defaultPrefix            = 200
	defaultByteRate          = 8 << 20
	defaultConnections       = 256
	defaultPrefixConnections = 32
	defaultServices          = 64
	defaultPrefixServices    = 8
)

// bound applies the shared meaning of a limit: zero is the default and a
// negative value is unlimited.
func bound(value, standard int) int {
	switch {
	case value < 0:
		return unlimited
	case value == 0:
		return standard
	default:
		return value
	}
}

// slipEvery returns the slip interval, or zero when nothing is truncated.
func slipEvery(value int) int {
	if value < 0 {
		return 0
	}
	return bound(value, defaultSlip)
}

func slips(excess, every int) bool { return every > 0 && excess%every == 0 }

// buckets counts events per key within one second. Keys beyond the capacity
// share one bucket, so a full table never refuses a new key by itself.
type buckets[K comparable] struct {
	start  time.Time
	counts map[K]int
	shared int
	// window numbers the seconds, from one.
	window uint64
}

// advance starts a new window if the current one is over. A clock that was set
// back ends it too. Concurrent queries may read the clock in another order than
// they arrive here, which is less than a second apart.
func (b *buckets[K]) advance(now time.Time) bool {
	elapsed := now.Sub(b.start)
	if b.window != 0 && elapsed < time.Second && elapsed > -time.Second {
		return false
	}
	b.reset()
	b.start = now
	b.window++
	return true
}

func (b *buckets[K]) reset() {
	if b.counts == nil {
		b.counts = make(map[K]int)
	}
	clear(b.counts)
	b.shared = 0
}

// add counts one event and returns its position in the bucket it belongs to.
func (b *buckets[K]) add(key K, capacity int) (count int, shared bool) {
	count, exists := b.counts[key]
	if !exists && len(b.counts) >= capacity {
		b.shared++
		return b.shared, true
	}
	count++
	b.counts[key] = count
	return count, false
}

type verdict uint8

const (
	verdictDrop verdict = iota
	verdictTruncate
	verdictPass
)

type budget struct {
	sources     buckets[netip.Prefix]
	config      Limits // as set
	limits      Limits // normalized
	queries     int
	bytes       int
	excess      int
	slipped     int
	mu          sync.Mutex
	overQueries atomic.Uint64
	overBytes   atomic.Uint64
	overSource  atomic.Uint64
	overShared  atomic.Uint64
	truncated   atomic.Uint64
	// enabled is false without any limit, so that the query path takes no lock.
	enabled atomic.Bool
}

func reservation(value, total, standard int) int {
	if value == 0 {
		return min(standard, total/2)
	}
	return max(0, value)
}

func (l Limits) normalized() Limits {
	l.QueriesPerSecond = bound(l.QueriesPerSecond, defaultQueries)
	l.PerPrefix = bound(l.PerPrefix, defaultPrefix)
	l.BytesPerSecond = bound(l.BytesPerSecond, defaultByteRate)
	l.Prefixes = bound(l.Prefixes, defaultBuckets)
	shared := l.QueriesPerSecond
	if shared != unlimited {
		shared = max(shared/2, l.PerPrefix)
	}
	l.Shared = bound(l.Shared, shared)
	l.Slip = slipEvery(l.Slip)
	l.Connections = bound(l.Connections, defaultConnections)
	l.ConnectionsPerPrefix = bound(l.ConnectionsPerPrefix, defaultPrefixConnections)
	l.Services = bound(l.Services, defaultServices)
	l.ServicesPerPrefix = bound(l.ServicesPerPrefix, defaultPrefixServices)
	l.ReservedServices = reservation(l.ReservedServices, l.Services, 4)
	l.ReservedServicesPerPrefix = reservation(l.ReservedServicesPerPrefix, l.ServicesPerPrefix, 1)
	return l
}

// SetLimits replaces the limits while the server is running. Queries already
// counted in the current second still count, and connections and services in
// progress continue. No query is counted while QueriesPerSecond, PerPrefix and
// BytesPerSecond are all negative.
func (s *Server) SetLimits(limits Limits) {
	s.budget.mu.Lock()
	defer s.budget.mu.Unlock()
	s.budget.set(limits)
	applied := &s.budget.limits
	s.connections.set(slotLimit(applied.Connections, 0), slotLimit(applied.ConnectionsPerPrefix, 0))
	s.services.set(slotLimit(applied.Services, applied.ReservedServices), slotLimit(applied.ServicesPerPrefix, applied.ReservedServicesPerPrefix))
}

// Limits returns the limits as they were set.
func (s *Server) Limits() Limits {
	s.budget.mu.Lock()
	defer s.budget.mu.Unlock()
	return s.budget.config
}

// set requires mu, or an unshared budget.
func (b *budget) set(limits Limits) {
	b.config, b.limits = limits, limits.normalized()
	b.enabled.Store(limits.QueriesPerSecond >= 0 || limits.PerPrefix >= 0 || limits.BytesPerSecond >= 0)
}

// admit accounts for one message. Every passed message must be finished with the
// returned window; a truncated or dropped one must not. Callers skip both unless
// enabled is set.
func (b *budget) admit(address netip.Addr, now time.Time, truncatable bool) (verdict, uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sources.advance(now) {
		b.queries, b.bytes, b.excess, b.slipped = 0, 0, 0, 0
	}
	reason, excess := b.check(address)
	if reason == nil {
		b.queries++
		b.bytes += reservedReply
		return verdictPass, b.sources.window
	}
	reason.Add(1)
	if !truncatable || !address.IsValid() || b.slipped >= b.limits.QueriesPerSecond || !slips(excess, b.limits.Slip) {
		return verdictDrop, 0
	}
	b.slipped++
	b.truncated.Add(1)
	return verdictTruncate, 0
}

// check returns the counter of the exceeded limit, or nil, and how far that
// limit has been exceeded in this second.
func (b *budget) check(address netip.Addr) (reason *atomic.Uint64, excess int) {
	if b.queries >= b.limits.QueriesPerSecond {
		b.excess++
		return &b.overQueries, b.excess
	}
	if b.bytes > b.limits.BytesPerSecond-reservedReply {
		b.excess++
		return &b.overBytes, b.excess
	}
	if b.limits.PerPrefix == unlimited {
		return nil, 0
	}
	if !address.IsValid() {
		return &b.overSource, 0
	}
	count, shared := b.sources.add(sourcePrefix(address), b.limits.Prefixes)
	switch {
	case shared && count > b.limits.Shared:
		return &b.overShared, count - b.limits.Shared
	case !shared && count > b.limits.PerPrefix:
		return &b.overSource, count - b.limits.PerPrefix
	default:
		return nil, 0
	}
}

func (b *budget) finish(window uint64, size int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if window == b.sources.window {
		b.bytes -= reservedReply - size
	}
}

func (s *Server) limitStats() LimitStats {
	b := &s.budget
	return LimitStats{
		Queries: b.overQueries.Load(), Bytes: b.overBytes.Load(),
		Source: b.overSource.Load(), Shared: b.overShared.Load(),
		Responses: s.rrl.over.Load(), Truncated: b.truncated.Load() + s.rrl.truncated.Load(),
		Connections: s.connections.overTotal.Load(), ConnectionsPerPrefix: s.connections.overPrefix.Load(),
		Services: s.services.overTotal.Load(), ServicesPerPrefix: s.services.overPrefix.Load(),
	}
}

func sourcePrefix(address netip.Addr) netip.Prefix {
	address = address.Unmap()
	bits := 56
	if address.Is4() {
		bits = 24
	}
	return netip.PrefixFrom(address, bits).Masked()
}
