package flatten

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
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

func TestNegativeExpiresEvenWithMaxStale(t *testing.T) {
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
	zone, err := cache.Materialize(authdns.ZoneConfig{Origin: "example."})
	if err != nil || len(zone.Records) != 1 || !zone.ValidUntil.Equal(started.Add(15*time.Second)) {
		t.Fatal(zone, err)
	}
	clock.Advance(15 * time.Second)
	if view := cache.Snapshot(); view.AAAA.State != Unavailable || view.AAAA.Stale || view.A.State != Positive {
		t.Fatalf("expired negative %+v", view)
	}
	if _, err = cache.Resolve(t.Context(), query(clock.Now(), dns.TypeAAAA)); errors.Is(err, ErrNegative) || !errors.Is(err, authdns.ErrUnavailable) {
		t.Fatal(err)
	}
	if _, err = cache.Materialize(authdns.ZoneConfig{Origin: "example."}); !errors.Is(err, authdns.ErrUnavailable) {
		t.Fatal("static publication relied on expired negative evidence", err)
	}
}

func TestZeroTTLPositiveUsesMaxStaleAndRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Unix(1700000000, 0)
		clock := timeshim.NewFake(start)
		var fail bool
		c, err := New(Config{Clock: clock, Origin: "example.", Target: "target.example.net.", MaxStale: 3 * time.Second,
			Resolver: LookupFunc(func(_ context.Context, name string, kind uint16) (*dns.Msg, error) {
				if fail {
					return nil, ErrResponse
				}
				return positive(name, kind, 0, 1), nil
			})})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			done <- c.Run(ctx, 2*time.Second, func(_ context.Context, u Update) error {
				if u.Snapshot.Generation > 2 {
					return errors.New("early retry")
				}
				return nil
			}, nil)
		}()
		synctest.Wait()
		if s := c.Snapshot(); s.Generation != 2 || !s.A.Stale || !s.AAAA.Stale || !s.A.ValidUntil.Equal(start) {
			t.Fatal(s)
		}
		fail = true
		clock.Advance(time.Second)
		synctest.Wait()
		if c.Snapshot().A.Err != nil {
			t.Fatal("lookup before retry")
		}
		clock.Advance(time.Second)
		synctest.Wait()
		answer, err := c.Resolve(ctx, query(clock.Now(), dns.TypeA))
		if err != nil || !errors.Is(c.Snapshot().A.Err, ErrResponse) || !answer.ValidUntil.Equal(start.Add(3*time.Second)) || answer.Records[0].Header().Ttl != 0 {
			t.Fatal(answer, err, c.Snapshot())
		}
		clock.Advance(time.Second)
		if c.Snapshot().A.State != Unavailable {
			t.Fatal("failed retry extended stale deadline")
		}
		cancel()
		if err = <-done; !errors.Is(err, context.Canceled) || clock.Pending() != 0 {
			t.Fatal(err, clock.Pending())
		}
	})
}
