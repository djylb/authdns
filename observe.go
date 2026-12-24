package authdns

import (
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// ResponseMetric contains no source addresses or DNS names.
type ResponseMetric struct {
	Elapsed   time.Duration
	Size      int
	Rcode     int
	Transport Transport
	Truncated bool
}

// MetricsSink receives one observation per encoded query response. Its
// implementation must be safe for concurrent calls and must not block.
type MetricsSink interface{ ObserveResponse(metric ResponseMetric) }

// QueryEvent contains opt-in query details and the corresponding metric.
type QueryEvent struct {
	At     time.Time
	Source netip.Addr
	Name   string
	Type   uint16
	Metric ResponseMetric
}

// QueryObserver receives query details. Implementations must be concurrent
// and nonblocking. No events are generated unless explicitly configured.
type QueryObserver interface{ ObserveQuery(event QueryEvent) }

// QueryQueue is a bounded nonblocking adapter for a log consumer.
type QueryQueue struct {
	events  chan QueryEvent
	dropped atomic.Uint64
}

// NewQueryQueue creates a queue with the requested capacity. A nonpositive
// capacity selects an unbuffered handoff.
func NewQueryQueue(capacity int) *QueryQueue {
	return &QueryQueue{events: make(chan QueryEvent, max(0, capacity))}
}

// ObserveQuery drops the event if a consumer cannot keep up.
func (q *QueryQueue) ObserveQuery(e QueryEvent) {
	select {
	case q.events <- e:
	default:
		q.dropped.Add(1)
	}
}

// Events exposes the event stream. Use a context to stop the consumer.
func (q *QueryQueue) Events() <-chan QueryEvent { return q.events }

// Dropped returns the cumulative number of dropped events.
func (q *QueryQueue) Dropped() uint64 { return q.dropped.Load() }

func (s *Server) report(at time.Time, c Client, size int, m *dns.Msg) {
	transport := c.Transport
	metric := ResponseMetric{Transport: transport, Size: size, Elapsed: s.clock.Now().Sub(at)}
	if m != nil {
		metric.Rcode, metric.Truncated = m.Rcode, m.Truncated
	}
	if s.metrics != nil {
		s.metrics.ObserveResponse(metric)
	}
	if s.observer != nil && m != nil && len(m.Question) == 1 {
		question := m.Question[0]
		s.observer.ObserveQuery(QueryEvent{At: at, Source: c.Address, Name: question.Name, Type: question.Qtype, Metric: metric})
	}
}

// WireObserver receives every encoded response once, before it is sent, on the
// serving goroutine. Unlike a QueryObserver it keeps the fast path in use.
// Copy packet before returning. Never block on a consumer.
// Wire data may contain client identifiers and sensitive names.
type WireObserver interface {
	ObserveWire(at time.Time, peer netip.Addr, transport Transport, packet []byte)
}

func (s *Server) reportWire(c Client, packet []byte) {
	transport := c.Transport
	s.wire.ObserveWire(s.clock.Now(), c.Address, transport, packet)
}
