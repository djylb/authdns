package flatten

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/djylb/authdns"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

func TestStaleResultAfterFailedRefresh(t *testing.T) {
	for _, test := range []struct {
		name     string
		maxStale time.Duration
		age      time.Duration
		ttl      uint32
		state    State
		stale    bool
	}{
		{name: "fresh", maxStale: time.Minute, age: 59 * time.Second, ttl: 1, state: Positive},
		{name: "expired", maxStale: time.Minute, age: time.Minute, ttl: 30, state: Positive, stale: true},
		{name: "near the end", maxStale: time.Minute, age: 110 * time.Second, ttl: 10, state: Positive, stale: true},
		{name: "past the end", maxStale: time.Minute, age: 2 * time.Minute, state: Unavailable},
		{name: "disabled", age: time.Minute, state: Unavailable},
		{name: "without end", maxStale: -1, age: 1000 * time.Hour, ttl: 30, state: Positive, stale: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			clock := timeshim.NewFake(time.Unix(1_700_000_000, 0))
			fail := false
			cache, err := New(Config{Origin: "example.", Target: "target.example.net.", Clock: clock, MaxStale: test.maxStale,
				Resolver: LookupFunc(func(_ context.Context, name string, qtype uint16) (*dns.Msg, error) {
					if fail {
						return nil, errors.New("upstream unavailable")
					}
					return positive(name, qtype, 60, 1), nil
				})})
			if err != nil {
				t.Fatal(err)
			}
			first, err := cache.Refresh(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			clock.Advance(test.age)
			fail = true
			update, err := cache.Refresh(t.Context())
			view := update.Snapshot.A
			if err == nil || update.Changed || view.State != test.state || view.Stale != test.stale || !view.ValidUntil.Equal(first.Snapshot.A.ValidUntil) {
				t.Fatalf("view %+v, error %v", view, err)
			}
			answer, err := cache.Resolve(t.Context(), query(clock.Now(), dns.TypeA))
			if test.state == Unavailable {
				if !errors.Is(err, authdns.ErrUnavailable) || len(view.Records) != 0 {
					t.Fatal("unusable result served", err)
				}
			} else if err != nil || len(answer.Records) != 1 || !answer.ValidUntil.IsZero() && !clock.Now().Before(answer.ValidUntil) || view.Records[0].Header().Ttl != test.ttl {
				t.Fatalf("answer %+v, view %+v, error %v", answer, view, err)
			}
			if test.stale && answer.Records[0].Header().Ttl != staleTTL {
				t.Fatal("stale record keeps its original TTL")
			}
			fail = false
			update, err = cache.Refresh(t.Context())
			if err != nil || update.Snapshot.A.Stale || update.Changed != (test.state == Unavailable) {
				t.Fatalf("recovery %+v, error %v", update, err)
			}
		})
	}
}

func TestStaleNegativeAndMaterialize(t *testing.T) {
	clock := timeshim.NewFake(time.Unix(1_700_000_000, 0))
	cache, err := New(Config{Origin: "example.", Target: "target.example.net.", Clock: clock, MaxStale: time.Minute,
		Resolver: LookupFunc(func(_ context.Context, name string, qtype uint16) (*dns.Msg, error) {
			if qtype == dns.TypeAAAA {
				return negative(t, name, qtype, dns.RcodeNameError), nil
			}
			return positive(name, qtype, 60, 1), nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	if view := cache.Snapshot(); view.A.State != Unavailable || view.A.Stale {
		t.Fatalf("empty cache %+v", view)
	}
	started := clock.Now()
	if _, err = cache.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	// The negative result of the target lives for 15 seconds.
	clock.Advance(20 * time.Second)
	if view := cache.Snapshot(); view.AAAA.State != Negative || !view.AAAA.Stale || view.A.Stale {
		t.Fatalf("stale negative %+v", view)
	}
	if _, err = cache.Resolve(t.Context(), query(clock.Now(), dns.TypeAAAA)); !errors.Is(err, ErrNegative) {
		t.Fatal(err)
	}
	zone, err := cache.Materialize(authdns.ZoneConfig{Origin: "example."})
	if err != nil || len(zone.Records) != 1 || !zone.ValidUntil.Equal(started.Add(75*time.Second)) {
		t.Fatal(zone, err)
	}
}
