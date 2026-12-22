package smart

import (
	"cmp"
	"crypto/rand"
	"encoding/binary"
	"math"
	"net/netip"
	"slices"
	"time"
)

// LatencySource returns a local, immutable estimate for a whole client
// prefix and node. ValidUntil is an exclusive Unix millisecond deadline.
type LatencySource interface {
	Latency(prefix netip.Prefix, node uint64) (delay time.Duration, validUntil int64, ok bool)
}

// Point is a position in degrees.
type Point struct{ Latitude, Longitude float64 }

// LocationSource maps an entire client prefix to one representative point.
type LocationSource interface {
	Location(prefix netip.Prefix) (Point, bool)
}

// Site applies a percentage bias to great-circle distance. Positive bias
// attracts more traffic. Bias must be between -99 and 99.
type Site struct {
	Point
	Bias int
}

// Routing configures optional local ranking within a matched priority tier.
// Inputs must be immutable. Measured latency takes precedence over distance.
// MultiValue draws a new weighted sample without replacement for each query.
type Routing struct {
	Latency    LatencySource
	Locations  LocationSource
	Sites      map[uint64]Site
	MultiValue bool
	// Random overrides the default entropy source for reproducible testing.
	Random func() uint64
}

func (p Point) valid() bool { return math.Abs(p.Latitude) <= 90 && math.Abs(p.Longitude) <= 180 }

func (p Point) distance(site Site) float64 {
	const rad = math.Pi / 180
	x, y := math.Sin((site.Latitude-p.Latitude)*rad/2), math.Sin((site.Longitude-p.Longitude)*rad/2)
	a := x*x + math.Cos(p.Latitude*rad)*math.Cos(site.Latitude*rad)*y*y
	return math.Asin(math.Sqrt(min(1, a))) * float64(100-site.Bias)
}

func (r *Routing) sample(bucket uint64) uint64 {
	if r == nil || !r.MultiValue {
		return bucket
	}
	if r.Random != nil {
		return r.Random()
	}
	var entropy [8]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return bucket
	}
	return binary.BigEndian.Uint64(entropy[:])
}

func (s *Selector) order(q Query, eligible Mask, rank []int, out *Answer) {
	r := q.Routing
	if r == nil || !q.Prefix.IsValid() || q.Prefix.Bits() == 0 {
		return
	}
	var origin Point
	var located bool
	if r.Locations != nil {
		origin, located = r.Locations.Location(q.Prefix)
		located = located && origin.valid()
	}
	if !located && r.Latency == nil {
		return
	}
	var times [inlineCandidates]time.Duration
	var distances [inlineCandidates]float64
	latency, distance := times[:], distances[:]
	if s.n > inlineCandidates {
		latency = make([]time.Duration, s.n)
		distance = make([]float64, s.n)
	}
	for _, i := range rank {
		latency[i] = math.MaxInt64
		distance[i] = math.MaxFloat64
		if !eligible.Contains(i) {
			continue
		}
		id := s.nodes[i].id
		if r.Latency != nil {
			if d, end, ok := r.Latency.Latency(q.Prefix, id); ok && d >= 0 && end > q.Now {
				latency[i] = d
				out.TTLSeconds = min(out.TTLSeconds, remainingTTL(end, q.Now))
			}
		}
		if located {
			if site, ok := r.Sites[id]; ok && site.valid() && site.Bias >= -99 && site.Bias <= 99 {
				distance[i] = origin.distance(site)
			}
		}
	}
	slices.SortStableFunc(rank, func(a, b int) int {
		return cmp.Or(cmp.Compare(latency[a], latency[b]), cmp.Compare(distance[a], distance[b]))
	})
}

// Measurements is a reference in-memory source keyed by normalized bucket.
type Measurements map[netip.Prefix]map[uint64]Measurement

// Measurement expires at Until (Unix milliseconds).
type Measurement struct {
	Delay time.Duration
	Until int64
}

// Latency looks up the exact measured prefix, without inferring shorter scopes.
func (m Measurements) Latency(p netip.Prefix, node uint64) (time.Duration, int64, bool) {
	v, ok := m[p][node]
	return v.Delay, v.Until, ok
}

// Locations is an immutable table of homogeneous client buckets.
type Locations map[netip.Prefix]Point

// Location reports an exact match only.
func (m Locations) Location(p netip.Prefix) (Point, bool) { v, ok := m[p]; return v, ok }
