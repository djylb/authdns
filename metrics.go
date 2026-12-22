package authdns

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// ResponseTotals provides bounded, low-cardinality metrics for one transport.
// Elapsed is the sum of response processing times, excluding client addresses
// and names. Readings are individually atomic.
type ResponseTotals struct {
	Responses, Bytes, Truncated, Success, NXDomain, ServFail, Refused, Other uint64
	Elapsed                                                                  time.Duration
}

type transportTotals struct {
	responses, bytes, truncated, success, nxdomain, servfail, refused, other atomic.Uint64
	elapsed                                                                  atomic.Int64
}

// ResponseCounters is a concurrent MetricsSink. The zero value is ready to use.
type ResponseCounters struct{ totals [DoQ + 1]transportTotals }

// ObserveResponse records one response without allocating or taking locks.
func (c *ResponseCounters) ObserveResponse(m ResponseMetric) {
	if m.Transport > DoQ || m.Size < 0 {
		return
	}
	v := &c.totals[m.Transport]
	v.responses.Add(1)
	v.bytes.Add(uint64(m.Size))
	v.elapsed.Add(int64(max(m.Elapsed, 0)))
	if m.Truncated {
		v.truncated.Add(1)
	}
	switch m.Rcode {
	case dns.RcodeSuccess:
		v.success.Add(1)
	case dns.RcodeNameError:
		v.nxdomain.Add(1)
	case dns.RcodeServerFailure:
		v.servfail.Add(1)
	case dns.RcodeRefused:
		v.refused.Add(1)
	default:
		v.other.Add(1)
	}
}

// Totals returns cumulative metrics, or zero for an unknown transport.
func (c *ResponseCounters) Totals(transport Transport) ResponseTotals {
	if transport > DoQ {
		return ResponseTotals{}
	}
	v := &c.totals[transport]
	return ResponseTotals{Responses: v.responses.Load(), Bytes: v.bytes.Load(), Truncated: v.truncated.Load(), Elapsed: time.Duration(v.elapsed.Load()), Success: v.success.Load(), NXDomain: v.nxdomain.Load(), ServFail: v.servfail.Load(), Refused: v.refused.Load(), Other: v.other.Load()}
}

// LogOptions explicitly enables sensitive fields in structured query logs.
type LogOptions struct {
	IncludeName   bool
	IncludeSource bool
}

// Log drains the queue to logger until cancellation. Call it on a dedicated
// worker. By default neither client addresses nor query names are logged.
func (q *QueryQueue) Log(ctx context.Context, logger *slog.Logger, options LogOptions) error {
	if logger == nil {
		return ErrUnavailable
	}
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case event := <-q.events:
			m := event.Metric
			attrs := []slog.Attr{slog.Time("received", event.At), slog.String("transport", m.Transport.String()), slog.Int("qtype", int(event.Type)), slog.Int("rcode", m.Rcode), slog.Int("bytes", m.Size), slog.Duration("elapsed", m.Elapsed), slog.Bool("truncated", m.Truncated)}
			if options.IncludeName {
				attrs = append(attrs, slog.String("name", event.Name))
			}
			if options.IncludeSource {
				attrs = append(attrs, slog.String("source", event.Source.String()))
			}
			logger.LogAttrs(ctx, slog.LevelInfo, "dns query", attrs...)
		}
	}
	return ctx.Err()
}
