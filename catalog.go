package authdns

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/djylb/authdns/transfer"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

type catalog struct {
	bridging   sync.Once
	bridges    map[string]*Zone
	journal    *transfer.Store
	zones      map[string]*Zone
	generation uint64
	revision   uint64
}

// Config configures query evaluation. A nil Clock uses timeshim.Real. UDP is
// limited by default. Set all of Limits to negative values for an embedding
// transport that is already bounded. DNS protocol size limits always apply.
type Config struct {
	Metrics  MetricsSink
	Observer QueryObserver
	Wire     WireObserver
	Cookies  *CookieJar
	RRL      RRL
	// Capture pins application state once before dynamic evaluation. Fast static
	// replies do not invoke it. Returned state must remain immutable for the call.
	Capture func(ctx context.Context, query Query) (any, error)
	Clock   timeshim.Clock
	Limits  Limits
	// Journal bounds the IXFR history and the number of zones that offer
	// transfers.
	Journal     transfer.StoreOptions
	DisableFast bool
	// MaxDynamicRecords bounds one resolver result. Without a positive value only
	// the DNS message size does.
	MaxDynamicRecords int
}

// Client describes the transport peer, independent of any supplied ECS option.
// Rate limits always use Address, never the client-controlled ECS value.
type Client struct {
	Address   netip.Addr
	Transport Transport
	// Verified reports that Address cannot be spoofed: the request arrived on a
	// stream or carried a valid cookie of Config.Cookies. Listeners set it for an
	// UpdateService. Answering ordinary queries ignores it.
	Verified bool
}

// Server holds an atomically published catalog and aggregate counters. Create it
// with New. One instance can be shared by UDP, TCP and management previews.
type Server struct {
	metrics  MetricsSink
	observer QueryObserver
	wire     WireObserver
	cookies  *CookieJar
	db       *database
	view     atomic.Pointer[catalog]
	journal  transfer.StoreOptions
	clock    timeshim.Clock
	capture  func(ctx context.Context, query Query) (any, error)
	stats    counters
	budget   budget
	// connections and services are shared by all listeners.
	connections slots
	services    slots
	rrl         responseBudget
	fastOff     bool
	maxDynamic  int
}

// New creates an authoritative engine with an empty catalog.
func New(config Config) *Server {
	s := &Server{metrics: config.Metrics, observer: config.Observer, wire: config.Wire, cookies: config.Cookies, clock: timeshim.Or(config.Clock), journal: config.Journal, fastOff: config.DisableFast || config.Observer != nil, capture: config.Capture}
	s.maxDynamic = config.MaxDynamicRecords
	if s.maxDynamic <= 0 {
		s.maxDynamic = dns.MaxMsgSize
	}
	s.view.Store(&catalog{zones: make(map[string]*Zone), journal: transfer.NewStore(config.Journal)})
	s.SetLimits(config.Limits)
	s.SetRRL(config.RRL)
	return s
}

// advance builds the next generation and stages the transfer images of the
// changed origins with it. It owns zones.
func (c *catalog) advance(zones map[string]*Zone, revision uint64, changed ...string) (*catalog, error) {
	next := &catalog{zones: zones, journal: c.journal, generation: c.generation + 1, revision: revision}
	var batch *transfer.Batch
	for _, origin := range changed {
		before, after := c.zones[origin], zones[origin]
		if before == after {
			continue
		}
		offered := before != nil && before.image != nil
		if after == nil || after.image == nil {
			if offered {
				if batch == nil {
					batch = c.journal.Batch()
				}
				batch.Remove(origin)
			}
			continue
		}
		if offered && after.image.Serial() == before.image.Serial() && sameRecords(after.records, before.records) {
			if !maps.Equal(signers(after.image), signers(before.image)) {
				return nil, fmt.Errorf("transfer image of %s: %w: other signing keys", origin, transfer.ErrSerial)
			}
			// Only serving behavior or signatures differ. Secondaries keep the
			// image of this serial until the caller advances it.
			kept := *after
			kept.image = before.image
			kept.refresh = earliest(after.refresh, before.refresh)
			zones[origin] = &kept
			continue
		}
		if batch == nil {
			batch = c.journal.Batch()
		}
		if err := batch.Publish(after.image); err != nil {
			return nil, fmt.Errorf("transfer image of %s: %w", origin, err)
		}
	}
	if batch != nil {
		next.journal = batch.Store()
	}
	return next, nil
}

type imageSigner struct {
	tag        uint16
	algorithm  uint8
	keyRecords bool
}

// signers returns the keys whose signatures an image holds.
func signers(image *transfer.Snapshot) map[imageSigner]bool {
	found := make(map[imageSigner]bool)
	for _, rr := range image.Records() {
		if sig, ok := rr.(*dns.RRSIG); ok {
			kind := sig.TypeCovered
			found[imageSigner{tag: sig.KeyTag, algorithm: sig.Algorithm, keyRecords: kind == dns.TypeDNSKEY || kind == dns.TypeCDS || kind == dns.TypeCDNSKEY}] = true
		}
	}
	return found
}

func sameRecords(a, b []dns.RR) bool {
	if len(a) != len(b) {
		return false
	}
	known := make(map[string]struct{}, len(a))
	for _, rr := range a {
		known[rr.String()] = struct{}{}
	}
	for _, rr := range b {
		if _, ok := known[rr.String()]; !ok {
			return false
		}
	}
	return true
}

func earliest(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

// Replace atomically replaces the complete catalog. Duplicate origins are an
// error and leave the current generation unchanged. A zone that offers
// transfers needs a newer serial if its records or signing keys changed, or
// transfer.ErrSerial is returned.
func (s *Server) Replace(zones ...*Zone) error {
	if s.db != nil {
		return ErrRevision
	}
	for {
		index, err := indexZones(zones)
		if err != nil {
			return err
		}
		old := s.view.Load()
		next, err := old.advance(index, 0, origins(old.zones, index)...)
		if err != nil {
			return err
		}
		if s.view.CompareAndSwap(old, next) {
			return nil
		}
	}
}

func origins(before, after map[string]*Zone) []string {
	names := slices.Collect(maps.Keys(after))
	for name := range before {
		if after[name] == nil {
			names = append(names, name)
		}
	}
	return names
}

func (z *Zone) publishable() bool { return z != nil && (z.soa != nil || z.refused) }

func indexZones(zones []*Zone) (map[string]*Zone, error) {
	index := make(map[string]*Zone, len(zones))
	for _, zone := range zones {
		if !zone.publishable() || index[zone.origin] != nil {
			return nil, fmt.Errorf("%w: nil or duplicate zone", ErrZone)
		}
		index[zone.origin] = zone
	}
	return index, nil
}

// Publish replaces one zone, sharing all unaffected zone objects. Concurrent
// publishers cannot overwrite each other's updates. Serials of zones that offer
// transfers follow the rule of Replace.
func (s *Server) Publish(zone *Zone) error {
	if s.db != nil {
		return ErrRevision
	}
	if !zone.publishable() {
		return fmt.Errorf("%w: nil zone", ErrZone)
	}
	for {
		old := s.view.Load()
		index := maps.Clone(old.zones)
		index[zone.origin] = zone
		next, err := old.advance(index, 0, zone.origin)
		if err != nil {
			return err
		}
		if s.view.CompareAndSwap(old, next) {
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
		next, advanceErr := old.advance(index, 0, name)
		if advanceErr != nil {
			return advanceErr
		}
		if s.view.CompareAndSwap(old, next) {
			return nil
		}
	}
}

// Generation identifies the current catalog publication.
func (s *Server) Generation() uint64 { return s.view.Load().generation }

// find selects the zone with the longest matching origin, including refused
// names. DS records belong to the parent side of a zone cut.
func (c *catalog) find(name string, qtype uint16) *Zone {
	zone := c.enclosing(name)
	if zone == nil || qtype != dns.TypeDS || name == "." || !zone.refused && zone.origin != name {
		return zone
	}
	above := zone
	if !zone.refused {
		above = c.enclosing(parent(name))
	}
	for ; above != nil; above = c.enclosing(parent(above.origin)) {
		if above.refused {
			if bridge := c.bridge(name); bridge != nil {
				return bridge
			}
			return above
		}
		if above.cut(name) == name {
			return above
		}
	}
	return zone
}

// bridge returns the zone that proves the delegation at name across a refused
// name. A validating resolver needs the DS answers of every name from there down
// to the delegated zone. The index is built once per generation.
func (c *catalog) bridge(name string) *Zone {
	c.bridging.Do(func() {
		c.bridges = make(map[string]*Zone)
		for origin, zone := range c.zones {
			if zone.refused || origin == "." {
				continue
			}
			above := c.enclosing(parent(origin))
			for above != nil && above.refused {
				above = c.enclosing(parent(above.origin))
			}
			if above == nil || above.cut(origin) != origin {
				continue
			}
			for between := origin; between != above.origin; between = parent(between) {
				c.bridges[between] = above
			}
		}
	})
	return c.bridges[name]
}

func (c *catalog) enclosing(name string) *Zone {
	for ; name != ""; name = parent(name) {
		if zone := c.zones[name]; zone != nil {
			return zone
		}
	}
	return nil
}

func (c *catalog) refuses(name string) bool {
	zone := c.enclosing(name)
	return zone != nil && zone.refused
}
