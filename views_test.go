package authdns

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type metricRecorder struct{ last ResponseMetric }

func (r *metricRecorder) ObserveResponse(m ResponseMetric) { r.last = m }

func TestTenantViewsAndLogging(t *testing.T) {
	first, zone, clock := fixtureServer(t, false)
	queue := NewQueryQueue(1)
	metrics := new(metricRecorder)
	second := New(Config{Clock: clock, Observer: queue, Metrics: metrics})
	leased, err := Compile(ZoneConfig{Origin: zone.origin, Records: zone.Records(), ValidUntil: clock.Now().Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if err = second.Publish(leased); err != nil {
		t.Fatal(err)
	}
	if _, err = NewViews(map[string]*Server{"a": first, "b": first}); err == nil {
		t.Fatal("aliased server")
	}
	views, err := NewViews(map[string]*Server{"a": first, "b": second})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := views.Lookup(""); ok {
		t.Fatal("tenant fallback")
	}
	if !second.Ready(0, time.Second, zone.origin) || second.Ready(0, time.Minute, zone.origin) {
		t.Fatal("routing margin")
	}
	q, err := question("www.example.test.", dns.TypeA, false).Pack()
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		reply, e := second.AppendReply(t.Context(), nil, q, Client{Transport: TCP})
		if e != nil || metrics.last.Size != len(reply) || metrics.last.Transport != TCP {
			t.Fatal(e, metrics.last)
		}
	}
	if queue.Dropped() != 1 || (<-queue.Events()).Name != "www.example.test." {
		t.Fatal("query log")
	}
	clock.Advance(time.Minute)
	if second.Ready(0, 0, zone.origin) || !first.Ready(0, 0, zone.origin) || first.Stats().Queries != 0 {
		t.Fatal("tenant isolation")
	}
}

type logBuffer struct {
	bytes.Buffer
	cancel context.CancelFunc
}

func (l *logBuffer) Write(p []byte) (int, error) { defer l.cancel(); return l.Buffer.Write(p) }
func TestStructuredLog(t *testing.T) {
	for _, details := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		out := &logBuffer{cancel: cancel}
		q := NewQueryQueue(1)
		event := QueryEvent{Name: "www.example.", Source: netip.MustParseAddr("192.0.2.3"), Metric: ResponseMetric{Transport: DoT}}
		q.ObserveQuery(event)
		err := q.Log(ctx, slog.New(slog.NewJSONHandler(out, nil)), LogOptions{IncludeName: details, IncludeSource: details})
		cancel()
		if !errors.Is(err, context.Canceled) || strings.Contains(out.String(), event.Name) != details || strings.Contains(out.String(), event.Source.String()) != details || !strings.Contains(out.String(), "dot") {
			t.Fatal(out.String(), err)
		}
	}
}

func TestHotBindingsAndAnycast(t *testing.T) {
	server, zone, _ := fixtureServer(t, false)
	v, err := NewViews(map[string]*Server{"old": server})
	if err != nil {
		t.Fatal(err)
	}
	if err = v.Replace(1, map[string]*Server{"new": server}); err != nil {
		t.Fatal(err)
	}
	if _, ok := v.Lookup("old"); ok || v.Revision() != 2 || !errors.Is(v.Replace(1, nil), ErrRevision) {
		t.Fatal("stale bindings")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var states []bool
	err = server.RunAnycast(ctx, Anycast{Origins: []string{zone.origin}, Interval: time.Second, Margin: 4 * time.Second, Timeout: time.Second, Probe: func(context.Context) bool { return true }, Set: func(_ context.Context, state bool) error {
		states = append(states, state)
		if state {
			cancel()
		}
		return nil
	}})
	if !errors.Is(err, context.Canceled) || len(states) != 3 || states[0] || !states[1] || states[2] {
		t.Fatal(states, err)
	}
}
