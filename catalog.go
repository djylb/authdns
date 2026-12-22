package authdns

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"sync/atomic"

	"github.com/djylb/authdns/transfer"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

type catalog struct {
	journal    *transfer.Store
	zones      map[string]*Zone
	generation uint64
	revision   uint64
}

// Config configures query evaluation. A nil Clock uses timeshim.Real. UDP is
// limited by default. DisableLimits is intended for an already bounded embedding
// transport or isolated benchmarks; it does not disable DNS protocol size limits.
type Config struct {
	Metrics  MetricsSink
	Observer QueryObserver
	Wire     WireObserver
	Cookies  *CookieJar
	RRL      RRL
	// Capture pins application state once before dynamic evaluation. Fast static
	// replies do not invoke it. Returned state must remain immutable for the call.
	Capture       func(ctx context.Context, query Query) (any, error)
	Clock         timeshim.Clock
	Limits        Limits
	DisableLimits bool
	DisableFast   bool
	// MaxDynamicRecords bounds one resolver result. Zero selects the DNS message limit.
	MaxDynamicRecords int
}

// Client describes the transport peer, independent of any supplied ECS option.
// Rate limits always use Address, never the client-controlled ECS value.
type Client struct {
	Address   netip.Addr
	Transport Transport
}

// Server holds an atomically published catalog and aggregate counters. Create it
// with New. One instance can be shared by UDP, TCP and management previews.
type Server struct {
	metrics    MetricsSink
	observer   QueryObserver
	wire       WireObserver
	cookies    *CookieJar
	rrl        *responseBudget
	db         *database
	view       atomic.Pointer[catalog]
	clock      timeshim.Clock
	capture    func(ctx context.Context, query Query) (any, error)
	budget     *budget
	stats      counters
	fastOff    bool
	maxDynamic int
}

// New creates an authoritative engine with an empty catalog.
func New(config Config) *Server {
	s := &Server{metrics: config.Metrics, observer: config.Observer, wire: config.Wire, cookies: config.Cookies, rrl: newResponseBudget(config.RRL), clock: timeshim.Or(config.Clock), fastOff: config.DisableFast || config.Observer != nil || config.Wire != nil, capture: config.Capture}
	s.maxDynamic = config.MaxDynamicRecords
	if s.maxDynamic <= 0 {
		s.maxDynamic = dns.MaxMsgSize
	}
	s.view.Store(&catalog{zones: make(map[string]*Zone)})
	if !config.DisableLimits {
		s.budget = newBudget(config.Limits)
	}
	return s
}

// Replace atomically replaces the complete catalog. Duplicate origins are an
// error and leave the current generation unchanged.
func (s *Server) Replace(zones ...*Zone) error {
	if s.db != nil {
		return ErrRevision
	}
	index, err := indexZones(zones)
	if err != nil {
		return err
	}
	for {
		old := s.view.Load()
		next := &catalog{zones: index, generation: old.generation + 1}
		if s.view.CompareAndSwap(old, next) {
			return nil
		}
	}
}

func indexZones(zones []*Zone) (map[string]*Zone, error) {
	index := make(map[string]*Zone, len(zones))
	for _, zone := range zones {
		if zone == nil || zone.soa == nil || index[zone.origin] != nil {
			return nil, fmt.Errorf("%w: nil or duplicate zone", ErrZone)
		}
		index[zone.origin] = zone
	}
	return index, nil
}

// Publish replaces one zone, sharing all unaffected zone objects. Concurrent
// publishers cannot overwrite each other's updates.
func (s *Server) Publish(zone *Zone) error {
	if s.db != nil {
		return ErrRevision
	}
	if zone == nil || zone.soa == nil {
		return fmt.Errorf("%w: nil zone", ErrZone)
	}
	for {
		old := s.view.Load()
		index := maps.Clone(old.zones)
		index[zone.origin] = zone
		if s.view.CompareAndSwap(old, &catalog{zones: index, generation: old.generation + 1}) {
			return nil
		}
	}
}

// Remove atomically removes an origin. It is a no-op for a missing zone.
func (s *Server) Remove(origin string) error {
	if s.db != nil {
		return ErrRevision
	}
	name, err := Name(origin)
	if err != nil {
		return err
	}
	for {
		old := s.view.Load()
		if old.zones[name] == nil {
			return nil
		}
		index := maps.Clone(old.zones)
		delete(index, name)
		if s.view.CompareAndSwap(old, &catalog{zones: index, generation: old.generation + 1}) {
			return nil
		}
	}
}

// Generation identifies the current catalog publication.
func (s *Server) Generation() uint64 { return s.view.Load().generation }

func (c *catalog) find(name string, qtype uint16) *Zone {
	for ancestor := name; ancestor != ""; ancestor = parent(ancestor) {
		zone := c.zones[ancestor]
		if zone == nil {
			continue
		}
		if qtype == dns.TypeDS && ancestor == name && name != "." {
			for above := parent(name); above != ""; above = parent(above) {
				if parentZone := c.zones[above]; parentZone != nil && parentZone.cut(name) == name {
					return parentZone
				}
			}
		}
		return zone
	}
	return nil
}
