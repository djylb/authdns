// Package prometheus exports bounded authdns response metrics without global registration.
package prometheus

import (
	"github.com/djylb/authdns"
	prom "github.com/prometheus/client_golang/prometheus"
)

// Collector is both an authdns.MetricsSink and a prometheus.Collector.
type Collector struct {
	authdns.ResponseCounters
	responses, bytes, truncated, elapsed *prom.Desc
}

// New creates a collector for a single server or group of servers.
func New() *Collector {
	const transportLabel = "transport"
	return &Collector{
		responses: prom.NewDesc("authdns_responses_total", "Encoded DNS responses.", []string{transportLabel, "rcode"}, nil),
		bytes:     prom.NewDesc("authdns_response_bytes_total", "Encoded DNS response bytes.", []string{transportLabel}, nil),
		truncated: prom.NewDesc("authdns_truncated_total", "Truncated DNS responses.", []string{transportLabel}, nil),
		elapsed:   prom.NewDesc("authdns_processing_seconds_total", "Total DNS processing time.", []string{transportLabel}, nil),
	}
}

// Describe reports the fixed descriptor set.
func (c *Collector) Describe(ch chan<- *prom.Desc) {
	ch <- c.responses
	ch <- c.bytes
	ch <- c.truncated
	ch <- c.elapsed
}

// Collect exports cumulative counters using only bounded labels.
func (c *Collector) Collect(ch chan<- prom.Metric) {
	for t := authdns.UDP; t <= authdns.DoQ; t++ {
		v := c.Totals(t)
		for code, value := range map[string]uint64{"NOERROR": v.Success, "NXDOMAIN": v.NXDomain, "SERVFAIL": v.ServFail, "REFUSED": v.Refused, "OTHER": v.Other} {
			ch <- prom.MustNewConstMetric(c.responses, prom.CounterValue, float64(value), t.String(), code)
		}
		ch <- prom.MustNewConstMetric(c.bytes, prom.CounterValue, float64(v.Bytes), t.String())
		ch <- prom.MustNewConstMetric(c.truncated, prom.CounterValue, float64(v.Truncated), t.String())
		ch <- prom.MustNewConstMetric(c.elapsed, prom.CounterValue, v.Elapsed.Seconds(), t.String())
	}
}
