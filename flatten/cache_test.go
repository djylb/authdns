package flatten

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/authdns"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

func response(tb testing.TB, name string, qtype uint16, records ...string) *dns.Msg {
	tb.Helper()
	request := new(dns.Msg)
	request.SetQuestion(name, qtype)
	message := new(dns.Msg)
	message.SetReply(request)
	for _, text := range records {
		record, err := dns.NewRR(text)
		if err != nil {
			tb.Fatal(err)
		}
		message.Answer = append(message.Answer, record)
	}
	return message
}

func positive(name string, qtype uint16, ttl uint32, suffix byte) *dns.Msg {
	request := new(dns.Msg)
	request.SetQuestion(name, qtype)
	message := new(dns.Msg)
	message.SetReply(request)
	header := dns.RR_Header{Name: name, Rrtype: qtype, Class: dns.ClassINET, Ttl: ttl}
	if qtype == dns.TypeA {
		message.Answer = []dns.RR{&dns.A{Hdr: header, A: net.IP{192, 0, 2, suffix}}}
	} else {
		address := net.ParseIP("2001:db8::")
		address[15] = suffix
		message.Answer = []dns.RR{&dns.AAAA{Hdr: header, AAAA: address}}
	}
	return message
}

func newCache(tb testing.TB, clock *timeshim.Fake, resolver TargetResolver) *Cache {
	tb.Helper()
	cache, err := New(Config{Origin: "example.", Target: "target.example.net.", Clock: clock, Resolver: resolver})
	if err != nil {
		tb.Fatal(err)
	}
	return cache
}

func query(now time.Time, qtype uint16) authdns.Query {
	return authdns.Query{Name: "example.", Owner: "example.", Origin: "example.", Now: now, Type: qtype}
}

func TestConfig(t *testing.T) {
	resolver := LookupFunc(func(_ context.Context, name string, qtype uint16) (*dns.Msg, error) {
		return positive(name, qtype, 60, 1), nil
	})
	base := Config{Origin: "EXAMPLE", Target: "target.EXAMPLE.net", Resolver: resolver, PolicyEpoch: 42}
	cache, err := New(base)
	if err != nil {
		t.Fatal(err)
	}
	if cache.Key() != (Key{Origin: "example.", Target: "target.example.net.", PolicyEpoch: 42}) {
		t.Fatal(cache.Key())
	}
	cases := []struct {
		name   string
		mutate func(*Config)
		want   error
	}{
		{name: "missing origin", mutate: func(c *Config) { c.Origin = "" }, want: ErrConfig},
		{name: "missing target", mutate: func(c *Config) { c.Target = "" }, want: ErrConfig},
		{name: "missing resolver", mutate: func(c *Config) { c.Resolver = nil }, want: ErrConfig},
		{name: "root origin", mutate: func(c *Config) { c.Origin = "." }, want: ErrConfig},
		{name: "root target", mutate: func(c *Config) { c.Target = "." }, want: ErrConfig},
		{name: "wildcard", mutate: func(c *Config) { c.Target = "*.example.net." }, want: ErrConfig},
		{name: "self escaped", mutate: func(c *Config) { c.Target = `\101XAMPLE.` }, want: ErrLoop},
		{name: "depth below bound", mutate: func(c *Config) { c.MaxDepth = -1 }, want: ErrConfig},
		{name: "depth above bound", mutate: func(c *Config) { c.MaxDepth = 33 }, want: nil},
		{name: "records below bound", mutate: func(c *Config) { c.MaxRecords = -1 }, want: ErrConfig},
		{name: "records above bound", mutate: func(c *Config) { c.MaxRecords = 4097 }, want: nil},
		{name: "negative timeout", mutate: func(c *Config) { c.Timeout = -time.Second }, want: ErrConfig},
		{name: "invalid max TTL", mutate: func(c *Config) { c.MaxTTL = 1 << 31 }, want: ErrConfig},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			config := base
			test.mutate(&config)
			if _, newErr := New(config); !errors.Is(newErr, test.want) {
				t.Fatalf("New error %v, want %v", newErr, test.want)
			}
		})
	}
}

func TestChainTTLAndCopiedExports(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	clock := timeshim.NewFake(start)
	var calls atomic.Int32
	resolver := LookupFunc(func(_ context.Context, name string, qtype uint16) (*dns.Msg, error) {
		calls.Add(1)
		if name == "target.example.net." {
			return response(t, name, qtype, "target.example.net. 90 IN CNAME middle.example.net."), nil
		}
		if qtype == dns.TypeA {
			return response(t, name, qtype,
				"middle.example.net. 30 IN CNAME end.example.net.",
				"end.example.net. 60 IN A 192.0.2.2",
				"end.example.net. 80 IN A 192.0.2.1",
				"end.example.net. 60 IN A 192.0.2.2"), nil
		}
		return response(t, name, qtype,
			"middle.example.net. 30 IN CNAME end.example.net.",
			"end.example.net. 20 IN AAAA 2001:db8::1"), nil
	})
	cache := newCache(t, clock, resolver)
	update, err := cache.Refresh(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	view := update.Snapshot
	if !update.Changed || view.Generation != 2 || calls.Load() != 4 ||
		!view.NextRefresh.Equal(start.Add(20*time.Second)) || !view.AAAA.RefreshedAt.Equal(start) ||
		!view.A.ValidUntil.Equal(start.Add(30*time.Second)) ||
		len(view.A.Records) != 2 || view.A.Records[0].Header().Ttl != 30 ||
		view.AAAA.Records[0].Header().Ttl != 20 {
		t.Fatalf("incorrect chain publication: %+v calls=%d", update, calls.Load())
	}
	if view.A.Records[0].(*dns.A).A.String() != "192.0.2.1" || view.A.Records[0].Header().Name != "example." {
		t.Fatal("flattening did not normalize owner and address order")
	}
	view.A.Records[0].(*dns.A).A[3] = 99
	view.A.Records[0].Header().Ttl = 999
	defaults, err := cache.DefaultRecords()
	if err != nil {
		t.Fatal(err)
	}
	defaults[0].(*dns.A).A[3] = 88
	answer, err := cache.Resolve(t.Context(), query(clock.Now(), dns.TypeA))
	if err != nil || answer.Records[0].(*dns.A).A.String() != "192.0.2.1" ||
		!answer.ValidUntil.Equal(start.Add(30*time.Second)) || answer.Scope != 0 {
		t.Fatalf("export mutated cache: %+v %v", answer, err)
	}
	second, err := cache.Refresh(t.Context())
	if err != nil || second.Changed || second.Snapshot.Generation != 4 {
		t.Fatalf("same data must renew without content change: %+v %v", second, err)
	}
	if clock.Pending() != 0 {
		t.Fatal("completed refresh leaked timer")
	}
}

func TestFamiliesRefreshIndependently(t *testing.T) {
	clock := timeshim.NewFake(time.Unix(1_700_000_000, 0))
	upstream := errors.New("upstream unavailable")
	fail := map[uint16]bool{dns.TypeAAAA: true}
	address := byte(1)
	cache := newCache(t, clock, LookupFunc(func(_ context.Context, name string, qtype uint16) (*dns.Msg, error) {
		if fail[qtype] {
			return nil, upstream
		}
		return positive(name, qtype, 10, address), nil
	}))
	first, err := cache.Refresh(t.Context())
	if err != nil || !first.Changed || first.Snapshot.A.Err != nil || !errors.Is(first.Snapshot.AAAA.Err, upstream) || first.Snapshot.AAAA.State != Unavailable ||
		!first.Snapshot.NextRefresh.Equal(clock.Now().Add(10*time.Second)) {
		t.Fatalf("one working family: %+v %v", first, err)
	}
	if _, err = cache.Materialize(authdns.ZoneConfig{Origin: "example."}); !errors.Is(err, authdns.ErrUnavailable) {
		t.Fatal("unknown family denied by a static zone", err)
	}
	fail[dns.TypeAAAA] = false
	if update, refreshErr := cache.Refresh(t.Context()); refreshErr != nil || !update.Changed || update.Snapshot.AAAA.Err != nil {
		t.Fatalf("second family: %+v %v", update, refreshErr)
	}
	clock.Advance(5 * time.Second)
	fail[dns.TypeAAAA], address = true, 2
	update, err := cache.Refresh(t.Context())
	if err != nil {
		t.Fatal("partial refresh", err)
	}
	view := update.Snapshot
	if !update.Changed || view.A.Records[0].(*dns.A).A[3] != 2 || view.AAAA.Records[0].(*dns.AAAA).AAAA[15] != 1 ||
		!view.A.RefreshedAt.Equal(clock.Now()) || !view.AAAA.ValidUntil.Equal(first.Snapshot.A.ValidUntil) {
		t.Fatalf("partial refresh: %+v", update)
	}
	fail[dns.TypeA] = true
	failed, err := cache.Refresh(t.Context())
	if !errors.Is(err, upstream) || failed.Changed || failed.Snapshot.Generation != view.Generation || failed.Snapshot.A.Err == nil || !failed.Snapshot.A.ValidUntil.Equal(view.A.ValidUntil) {
		t.Fatalf("failed refresh changed a result: %+v %v", failed, err)
	}
	clock.Advance(5 * time.Second)
	if _, err = cache.Resolve(t.Context(), query(clock.Now(), dns.TypeA)); err != nil {
		t.Fatal("current family lost", err)
	}
	if _, err = cache.Resolve(t.Context(), query(clock.Now(), dns.TypeAAAA)); !errors.Is(err, authdns.ErrUnavailable) {
		t.Fatal("failure extended the other family", err)
	}
	clock.Advance(5 * time.Second)
	if _, err = cache.DefaultRecords(); !errors.Is(err, authdns.ErrUnavailable) {
		t.Fatal("expired data exported", err)
	}
}

func TestReceivedTTLIsNoChange(t *testing.T) {
	clock := timeshim.NewFake(time.Unix(1_700_000_000, 0))
	ttl := uint32(200)
	cache := newCache(t, clock, LookupFunc(func(_ context.Context, name string, qtype uint16) (*dns.Msg, error) {
		return positive(name, qtype, ttl, 1), nil
	}))
	for i, received := range []uint32{200, 53, 46} {
		ttl = received
		update, err := cache.Refresh(t.Context())
		if err != nil || update.Changed != (i == 0) || update.Snapshot.A.Records[0].Header().Ttl != received {
			t.Fatalf("TTL %d: %+v %v", received, update, err)
		}
		defaults, err := update.Snapshot.DefaultRecords()
		if err != nil || defaults[0].Header().Ttl != 60 {
			t.Fatal("default records follow the cache lifetime", defaults, err)
		}
		clock.Advance(7 * time.Second)
	}
}

func TestAtomicPublicationAndOverlap(t *testing.T) {
	synctest.Test(t, testAtomicPublicationAndOverlap)
}

func testAtomicPublicationAndOverlap(t *testing.T) {
	clock := timeshim.NewFake(time.Unix(1_700_000_000, 0))
	var second atomic.Bool
	entered := make(chan struct{})
	release := make(chan struct{})
	resolver := LookupFunc(func(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
		address := byte(1)
		if second.Load() {
			address = 2
			if qtype == dns.TypeAAAA {
				close(entered)
				select {
				case <-release:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
		}
		return positive(name, qtype, 60, address), nil
	})
	cache := newCache(t, clock, resolver)
	if _, err := cache.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	second.Store(true)
	type result struct {
		update Update
		err    error
	}
	done := make(chan result, 1)
	go func() {
		update, err := cache.Refresh(t.Context())
		done <- result{update: update, err: err}
	}()
	<-entered
	synctest.Wait()
	if _, err := cache.Refresh(t.Context()); !errors.Is(err, ErrBusy) {
		t.Fatal("overlapping refresh accepted", err)
	}
	var readers sync.WaitGroup
	for range 4 {
		readers.Go(func() {
			for range 50 {
				view := cache.Snapshot()
				if view.Generation != 3 || view.A.Records[0].(*dns.A).A[3] != 2 ||
					view.AAAA.Records[0].(*dns.AAAA).AAAA[15] != 1 {
					t.Error("the completed family was not published independently")
				}
			}
		})
	}
	readers.Wait()
	close(release)
	completed := <-done
	if completed.err != nil || completed.update.Snapshot.Generation != 4 ||
		completed.update.Snapshot.A.Records[0].(*dns.A).A[3] != 2 ||
		completed.update.Snapshot.AAAA.Records[0].(*dns.AAAA).AAAA[15] != 2 {
		t.Fatal("publication did not replace both families", completed)
	}
}

func TestInjectedTimeout(t *testing.T) {
	synctest.Test(t, testInjectedTimeout)
}

func testInjectedTimeout(t *testing.T) {
	clock := timeshim.NewFake(time.Unix(1_700_000_000, 0))
	entered := make(chan struct{})
	cache := newCache(t, clock, LookupFunc(func(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
		if qtype == dns.TypeAAAA {
			return positive(name, qtype, 60, 1), nil
		}
		close(entered)
		<-ctx.Done()
		return nil, ctx.Err()
	}))
	done := make(chan error, 1)
	go func() {
		_, err := cache.Refresh(t.Context())
		done <- err
	}()
	<-entered
	synctest.Wait()
	clock.Advance(5 * time.Second)
	if err := <-done; err != nil {
		t.Fatal("hanging family starved the other", err)
	}
	view := cache.Snapshot()
	if !errors.Is(view.A.Err, context.DeadlineExceeded) || view.A.State != Unavailable || view.AAAA.State != Positive || clock.Pending() != 0 {
		t.Fatalf("injected timeout not enforced or timer leaked: %+v", view)
	}
}

func TestExpiryRecoveryAndSubsecondTTL(t *testing.T) {
	clock := timeshim.NewFake(time.Unix(1_700_000_000, 0))
	cache := newCache(t, clock, LookupFunc(func(_ context.Context, name string, qtype uint16) (*dns.Msg, error) {
		return positive(name, qtype, 1, 1), nil
	}))
	if _, err := cache.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	clock.Advance(500 * time.Millisecond)
	view := cache.Snapshot()
	if len(view.A.Records) != 1 || view.A.Records[0].Header().Ttl != 0 {
		t.Fatal("subsecond remaining TTL must floor to zero", view)
	}
	clock.Advance(500 * time.Millisecond)
	if _, err := cache.Resolve(t.Context(), query(clock.Now(), dns.TypeA)); !errors.Is(err, authdns.ErrUnavailable) {
		t.Fatal("expiry boundary is inclusive", err)
	}
	update, err := cache.Refresh(t.Context())
	if err != nil || !update.Changed || len(update.Snapshot.A.Records) != 1 {
		t.Fatal("same-data recovery must signal publication", update, err)
	}
}

func TestLateResolverCannotPublishAfterDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := timeshim.NewFake(time.Unix(1_700_000_000, 0))
		cache := newCache(t, clock, LookupFunc(func(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
			<-ctx.Done()
			return positive(name, qtype, 60, 1), nil
		}))
		done := make(chan error, 1)
		go func() {
			_, err := cache.Refresh(t.Context())
			done <- err
		}()
		synctest.Wait()
		clock.Advance(6 * time.Second)
		if err := <-done; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("late successful response bypassed timeout", err)
		}
		if cache.Snapshot().Generation != 0 || clock.Pending() != 0 {
			t.Fatal("late response published a generation or leaked a timer")
		}
	})
}

func negative(tb testing.TB, name string, qtype uint16, rcode int) *dns.Msg {
	tb.Helper()
	message := response(tb, name, qtype)
	message.Rcode = rcode
	soa, err := dns.NewRR("example.net. 60 IN SOA ns.example.net. hostmaster.example.net. 1 60 60 600 15")
	if err != nil {
		tb.Fatal(err)
	}
	message.Ns = []dns.RR{soa}
	return message
}

func TestNegativeIsUnavailableAndHasBoundedDeadline(t *testing.T) {
	clock := timeshim.NewFake(time.Unix(1_700_000_000, 0))
	allNegative := false
	cache := newCache(t, clock, LookupFunc(func(_ context.Context, name string, qtype uint16) (*dns.Msg, error) {
		if allNegative || qtype == dns.TypeAAAA {
			return negative(t, name, qtype, dns.RcodeSuccess), nil
		}
		return positive(name, qtype, 60, 1), nil
	}))
	update, err := cache.Refresh(t.Context())
	if err != nil || update.Snapshot.AAAA.State != Negative ||
		!update.Snapshot.NextRefresh.Equal(clock.Now().Add(15*time.Second)) {
		t.Fatal("negative TTL not bounded by SOA", update, err)
	}
	if _, err = cache.Resolve(t.Context(), query(clock.Now(), dns.TypeAAAA)); !errors.Is(err, ErrNegative) {
		t.Fatal("negative response became local NODATA", err)
	}
	defaults, err := update.Snapshot.DefaultRecords()
	if err != nil || len(defaults) != 1 || defaults[0].Header().Rrtype != dns.TypeA {
		t.Fatal("wrong positive defaults", defaults, err)
	}
	allNegative = true
	update, err = cache.Refresh(t.Context())
	if err != nil || !update.Changed || update.Snapshot.A.State != Negative {
		t.Fatal("negative did not replace old addresses", update, err)
	}
	if _, err = cache.DefaultRecords(); !errors.Is(err, ErrNegative) || !errors.Is(err, authdns.ErrUnavailable) {
		t.Fatal("all-negative cache exported addresses", err)
	}
	clock.Advance(15 * time.Second)
	if _, err = cache.Resolve(t.Context(), query(clock.Now(), dns.TypeAAAA)); errors.Is(err, ErrNegative) || !errors.Is(err, authdns.ErrUnavailable) {
		t.Fatal("expired negative result still asserted", err)
	}
}

func TestResolveNeverLooksUpClientNames(t *testing.T) {
	clock := timeshim.NewFake(time.Unix(1_700_000_000, 0))
	var calls atomic.Int32
	cache := newCache(t, clock, LookupFunc(func(_ context.Context, name string, qtype uint16) (*dns.Msg, error) {
		calls.Add(1)
		return positive(name, qtype, 60, 1), nil
	}))
	if _, err := cache.Resolve(t.Context(), query(clock.Now(), dns.TypeA)); !errors.Is(err, authdns.ErrUnavailable) {
		t.Fatal("uninitialized resolver returned data")
	}
	if calls.Load() != 0 {
		t.Fatal("Resolve invoked upstream")
	}
	if _, err := cache.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*authdns.Query){
		func(q *authdns.Query) { q.Name = "arbitrary.invalid." },
		func(q *authdns.Query) { q.Owner = "*.example." },
		func(q *authdns.Query) { q.Origin = "another.example." },
		func(q *authdns.Query) { q.Type = dns.TypeTXT },
		func(q *authdns.Query) { q.Now = q.Now.Add(-time.Second) },
	} {
		request := query(clock.Now(), dns.TypeA)
		mutate(&request)
		if _, err := cache.Resolve(t.Context(), request); !errors.Is(err, authdns.ErrUnavailable) {
			t.Fatal("mismatched query accepted", request, err)
		}
	}
	if calls.Load() != 2 {
		t.Fatal("query path performed additional lookups", calls.Load())
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := cache.Resolve(ctx, query(clock.Now(), dns.TypeA)); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled query accepted", err)
	}
}

func BenchmarkResolve(b *testing.B) {
	clock := timeshim.NewFake(time.Unix(1_700_000_000, 0))
	cache := newCache(b, clock, LookupFunc(func(_ context.Context, name string, qtype uint16) (*dns.Msg, error) {
		return positive(name, qtype, 60, 1), nil
	}))
	if _, err := cache.Refresh(b.Context()); err != nil {
		b.Fatal(err)
	}
	request := query(clock.Now(), dns.TypeA)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := cache.Resolve(b.Context(), request); err != nil {
			b.Fatal(err)
		}
	}
}

func TestMaterializeApex(t *testing.T) {
	clock := timeshim.NewFake(time.Unix(1700000000, 0))
	cache, err := New(Config{Origin: "example.", Target: "target.test.", Clock: clock, Resolver: LookupFunc(func(ctx context.Context, name string, kind uint16) (*dns.Msg, error) {
		return positive(name, kind, 60, 4), nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = cache.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	alias, err := dns.NewRR("example. 20 IN CNAME target.test.")
	if err != nil {
		t.Fatal(err)
	}
	input := authdns.ZoneConfig{Origin: "example.", Records: []dns.RR{alias}}
	output, err := cache.Materialize(input)
	if err != nil {
		t.Fatal(err)
	}
	if len(output.Records) != 2 || output.Records[0].Header().Ttl != 20 || output.Records[1].Header().Ttl != 20 || !output.ValidUntil.Equal(clock.Now().Add(time.Minute)) {
		t.Fatal(output)
	}
	input.Records = nil
	output, err = cache.Materialize(input)
	if err != nil || output.Records[0].Header().Ttl != 60 {
		t.Fatal(err)
	}
	clock.Advance(time.Minute)
	if _, err = cache.Materialize(input); !errors.Is(err, authdns.ErrUnavailable) {
		t.Fatal(err)
	}
}

func TestRefreshWorker(t *testing.T) {
	clock := timeshim.NewFake(time.Unix(1700000000, 0))
	c := newCache(t, clock, LookupFunc(func(_ context.Context, name string, kind uint16) (*dns.Msg, error) {
		return positive(name, kind, 30, 12), nil
	}))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	called := false
	err := c.Run(ctx, time.Second, func(_ context.Context, update Update) error {
		called = update.Changed && update.Snapshot.Generation == 1
		cancel()
		return nil
	}, nil)
	if !called || !errors.Is(err, context.Canceled) {
		t.Fatal(called, err)
	}
}

func TestRefreshWorkerRetriesOnlyFailedFamily(t *testing.T) {
	synctest.Test(t, testRefreshWorkerRetriesOnlyFailedFamily)
}

func testRefreshWorkerRetriesOnlyFailedFamily(t *testing.T) {
	clock := timeshim.NewFake(time.Unix(1700000000, 0))
	var calls4, calls6 int
	c := newCache(t, clock, LookupFunc(func(_ context.Context, name string, qtype uint16) (*dns.Msg, error) {
		if qtype == dns.TypeAAAA {
			calls6++
			if calls6 < 3 {
				return nil, errors.New("upstream unavailable")
			}
			return negative(t, name, qtype, dns.RcodeSuccess), nil
		}
		calls4++
		return positive(name, qtype, 60, 1), nil
	}))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	type event struct {
		update Update
		err    error
	}
	events := make(chan event)
	send := func(e event) {
		select {
		case events <- e:
		case <-ctx.Done():
		}
	}
	done := make(chan error, 1)
	go func() {
		done <- c.Run(ctx, time.Second, func(_ context.Context, update Update) error {
			send(event{update: update})
			return nil
		}, func(err error) { send(event{err: err}) })
	}()
	next := func() event { return <-events }
	step := func() {
		t.Helper()
		synctest.Wait()
		clock.Advance(time.Second)
	}
	failed, published := next(), next()
	if failed.err == nil {
		failed, published = published, failed
	}
	if failed.err == nil || !published.update.Changed || published.update.Snapshot.A.State != Positive {
		t.Fatalf("missing publication or error: %+v %+v", published, failed)
	}
	step()
	if e := next(); e.err == nil {
		t.Fatal("failed family not retried")
	}
	step()
	if e := next(); !e.update.Changed || e.update.Snapshot.AAAA.State != Negative {
		t.Fatalf("recovery not published: %+v", e)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if calls4 != 1 || calls6 != 3 {
		t.Fatal("lookups", calls4, calls6)
	}
}

func TestShortTTLWhileOtherFamilyTimesOut(t *testing.T) {
	for _, fast := range familyTypes {
		t.Run(dns.TypeToString[fast], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Unix(1700000000, 0)
				clock := timeshim.NewFake(start)
				c := newCache(t, clock, LookupFunc(func(ctx context.Context, name string, kind uint16) (*dns.Msg, error) {
					if kind == fast {
						return positive(name, kind, 4, 1), nil
					}
					<-ctx.Done()
					return nil, ctx.Err()
				}))
				done := make(chan error, 1)
				go func() {
					_, err := c.Refresh(t.Context())
					done <- err
				}()
				synctest.Wait()
				answer, err := c.Resolve(t.Context(), query(clock.Now(), fast))
				if err != nil || !answer.ValidUntil.Equal(start.Add(4*time.Second)) {
					t.Errorf("during the lookup: %+v %v", answer, err)
				}
				clock.Advance(5 * time.Second)
				synctest.Wait()
				if err = <-done; err != nil || clock.Pending() != 0 {
					t.Fatal("refresh", err, clock.Pending())
				}
				if _, err = c.Resolve(t.Context(), query(clock.Now(), fast)); !errors.Is(err, authdns.ErrUnavailable) {
					t.Fatal("delayed lookup extended the TTL", err)
				}
			})
		})
	}
}

func TestChangedWhenResultExpiresDuringRefresh(t *testing.T) {
	for _, state := range []string{"positive", "negative"} {
		t.Run(state, func(t *testing.T) {
			clock := timeshim.NewFake(time.Unix(1700000000, 0))
			delay := false
			c := newCache(t, clock, LookupFunc(func(_ context.Context, name string, kind uint16) (*dns.Msg, error) {
				if kind == dns.TypeAAAA {
					return nil, ErrResponse
				}
				if delay {
					clock.Advance(2 * time.Second)
				}
				if state == "negative" {
					m := negative(t, name, kind, dns.RcodeSuccess)
					m.Ns[0].Header().Ttl = 4
					return m, nil
				}
				return positive(name, kind, 4, 1), nil
			}))
			if _, err := c.Refresh(t.Context()); err != nil {
				t.Fatal(err)
			}
			clock.Advance(3 * time.Second)
			delay = true
			update, err := c.Refresh(t.Context())
			if err != nil || !update.Changed || update.Snapshot.A.State == Unavailable || update.Snapshot.A.ValidUntil.Sub(clock.Now()) != 2*time.Second {
				t.Fatal("missed restoration", update, err)
			}
		})
	}
}

func TestRunInvalidRetry(t *testing.T) {
	c := newCache(t, timeshim.NewFake(time.Unix(1700000000, 0)), LookupFunc(func(context.Context, string, uint16) (*dns.Msg, error) {
		return nil, ErrResponse
	}))
	for _, retry := range []time.Duration{-time.Second, 0} {
		err := c.Run(t.Context(), retry, func(context.Context, Update) error { return nil }, nil)
		if !errors.Is(err, authdns.ErrConfig) || !errors.Is(err, ErrConfig) {
			t.Fatalf("retry %v: %v", retry, err)
		}
	}
}

func TestRunRenewsShortTTLBeforeOtherFamilyTimesOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Unix(1700000000, 0)
		clock := timeshim.NewFake(start)
		c := newCache(t, clock, LookupFunc(func(ctx context.Context, name string, kind uint16) (*dns.Msg, error) {
			if kind == dns.TypeA {
				return positive(name, kind, 4, 1), nil
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}))
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var updates []Update
		var failure error
		done := make(chan error, 1)
		go func() {
			done <- c.Run(ctx, time.Second, func(_ context.Context, u Update) error {
				updates = append(updates, u)
				return nil
			}, func(err error) { failure = err })
		}()
		for i := range 3 {
			clock.AdvanceTo(start.Add(time.Duration(2*i) * time.Second))
			synctest.Wait()
			if len(updates) != i+1 || updates[i].Changed != (i == 0) || failure != nil ||
				!updates[i].Snapshot.A.RefreshedAt.Equal(clock.Now()) || !updates[i].Snapshot.A.ValidUntil.Equal(clock.Now().Add(4*time.Second)) {
				t.Fatalf("round %d: %+v, %v", i, updates, failure)
			}
		}
		clock.Advance(time.Second)
		synctest.Wait()
		if !errors.Is(failure, context.DeadlineExceeded) || c.Snapshot().A.State != Positive {
			t.Fatal(failure, c.Snapshot())
		}
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) || clock.Pending() != 0 {
			t.Fatal(err, clock.Pending())
		}
	})
}

func TestPublishErrorStopsOtherLookup(t *testing.T) {
	clock := timeshim.NewFake(time.Unix(1700000000, 0))
	entered := make(chan struct{})
	var stopped atomic.Bool
	c := newCache(t, clock, LookupFunc(func(ctx context.Context, name string, kind uint16) (*dns.Msg, error) {
		if kind == dns.TypeA {
			<-entered
			return positive(name, kind, 4, 1), nil
		}
		close(entered)
		<-ctx.Done()
		stopped.Store(true)
		return nil, ctx.Err()
	}))
	failure := errors.New("publication failed")
	err := c.Run(t.Context(), time.Second, func(ctx context.Context, _ Update) error {
		if _, refreshErr := c.Refresh(ctx); !errors.Is(refreshErr, ErrBusy) {
			t.Error(refreshErr)
		}
		return failure
	}, nil)
	if !errors.Is(err, failure) || !stopped.Load() || clock.Pending() != 0 {
		t.Fatal(err, stopped.Load(), clock.Pending())
	}
}

func TestRunErrorCallbackCannotDelayPublication(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := timeshim.NewFake(time.Unix(1700000000, 0))
		reporting := make(chan struct{})
		c := newCache(t, clock, LookupFunc(func(ctx context.Context, name string, kind uint16) (*dns.Msg, error) {
			if kind == dns.TypeAAAA {
				return nil, ErrResponse
			}
			select {
			case <-reporting:
				return positive(name, kind, 4, 1), nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}))
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		var published int
		go func() {
			done <- c.Run(ctx, time.Second, func(_ context.Context, _ Update) error {
				published++
				return nil
			}, func(error) {
				close(reporting)
				<-ctx.Done()
			})
		}()
		synctest.Wait()
		clock.Advance(2 * time.Second)
		synctest.Wait()
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) || published != 2 || clock.Pending() != 0 {
			t.Fatal(err, published, clock.Pending())
		}
	})
}

func TestRefreshDuringRunPublishesAndReschedules(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := timeshim.NewFake(time.Unix(1700000000, 0))
		short := false
		c := newCache(t, clock, LookupFunc(func(_ context.Context, name string, kind uint16) (*dns.Msg, error) {
			if short {
				return positive(name, kind, 4, 2), nil
			}
			return positive(name, kind, 60, 1), nil
		}))
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var updates []Update
		done := make(chan error, 1)
		go func() {
			done <- c.Run(ctx, time.Second, func(_ context.Context, u Update) error {
				updates = append(updates, u)
				return nil
			}, nil)
		}()
		synctest.Wait()
		clock.Advance(time.Second)
		short = true
		u, err := c.Refresh(ctx)
		if err != nil || !u.Changed || u.Snapshot.Generation != 4 || !u.Snapshot.A.ValidUntil.Equal(clock.Now().Add(4*time.Second)) {
			t.Fatal(u, err)
		}
		synctest.Wait()
		if len(updates) != 4 {
			t.Fatal("missing manual publication", updates)
		}
		clock.Advance(2 * time.Second)
		synctest.Wait()
		cancel()
		if err = <-done; !errors.Is(err, context.Canceled) || clock.Pending() != 0 || len(updates) != 6 {
			t.Fatal(err, clock.Pending(), updates)
		}
		for i, update := range updates {
			if update.Snapshot.Generation != uint64(i+1) || update.Changed != (i < 4) {
				t.Fatalf("publication %d: %+v", i, update)
			}
		}
	})
}

func TestRunJoinsManualRefreshAtShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := timeshim.NewFake(time.Unix(1700000000, 0))
		blocked := false
		c := newCache(t, clock, LookupFunc(func(ctx context.Context, name string, kind uint16) (*dns.Msg, error) {
			if blocked {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return positive(name, kind, 60, 1), nil
		}))
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			done <- c.Run(ctx, time.Second, func(context.Context, Update) error { return nil }, nil)
		}()
		synctest.Wait()
		blocked = true
		manual := make(chan error, 1)
		go func() {
			_, err := c.Refresh(t.Context())
			manual <- err
		}()
		synctest.Wait()
		if _, err := c.Refresh(ctx); !errors.Is(err, ErrBusy) {
			t.Fatal("overlap", err)
		}
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) || clock.Pending() != 0 {
			t.Fatal(err, clock.Pending())
		}
		if err := <-manual; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		blocked = false
		if _, err := c.Refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
	})
}

func TestRefreshFromRunCallbacks(t *testing.T) {
	for _, callback := range []string{"publish", "onError"} {
		t.Run(callback, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				clock := timeshim.NewFake(time.Unix(1700000000, 0))
				var fail atomic.Bool
				fail.Store(callback == "onError")
				c := newCache(t, clock, LookupFunc(func(_ context.Context, name string, kind uint16) (*dns.Msg, error) {
					if kind == dns.TypeAAAA && fail.Swap(false) {
						return nil, ErrResponse
					}
					return positive(name, kind, 60, 1), nil
				}))
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				trigger := make(chan struct{})
				manual := make(chan error, 1)
				refresh := func() {
					<-trigger
					_, err := c.Refresh(ctx)
					manual <- err
				}
				done := make(chan error, 1)
				var published int
				go func() {
					done <- c.Run(ctx, time.Second, func(_ context.Context, _ Update) error {
						published++
						if callback == "publish" && published == 2 {
							refresh()
						}
						return nil
					}, func(error) { refresh() })
				}()
				synctest.Wait()
				close(trigger)
				synctest.Wait()
				cancel()
				if err := <-done; !errors.Is(err, context.Canceled) || clock.Pending() != 0 {
					t.Fatal(err, clock.Pending())
				}
				want := 4
				if callback == "onError" {
					want = 3
				}
				if err := <-manual; err != nil || published != want {
					t.Fatal(err, published)
				}
			})
		})
	}
}

func TestRepeatedRefreshFromPublish(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := timeshim.NewFake(time.Unix(1700000000, 0))
		c := newCache(t, clock, LookupFunc(func(_ context.Context, name string, kind uint16) (*dns.Msg, error) {
			return positive(name, kind, 60, 1), nil
		}))
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var published int
		var manual []error
		done := make(chan error, 1)
		go func() {
			done <- c.Run(ctx, time.Second, func(context.Context, Update) error {
				published++
				if published == 2 {
					for range 3 {
						_, err := c.Refresh(ctx)
						manual = append(manual, err)
					}
				}
				return nil
			}, nil)
		}()
		synctest.Wait()
		// The second and third request find two results of a family waiting
		// for this callback.
		if len(manual) != 3 || manual[0] != nil || !errors.Is(manual[1], ErrBusy) || !errors.Is(manual[2], ErrBusy) || published != 4 {
			t.Fatal(manual, published)
		}
		if _, err := c.Refresh(ctx); err != nil {
			t.Fatal("after the callback", err)
		}
		synctest.Wait()
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) || clock.Pending() != 0 || published != 6 {
			t.Fatal(err, clock.Pending(), published)
		}
	})
}

func TestRefreshFromPublishAfterCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := timeshim.NewFake(time.Unix(1700000000, 0))
		c := newCache(t, clock, LookupFunc(func(_ context.Context, name string, kind uint16) (*dns.Msg, error) {
			return positive(name, kind, 60, 1), nil
		}))
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var manual error
		err := c.Run(ctx, time.Second, func(running context.Context, _ Update) error {
			synctest.Wait()
			cancel()
			synctest.Wait()
			// Only the end of Run can release this request.
			_, manual = c.Refresh(context.WithoutCancel(running))
			return nil
		}, nil)
		if !errors.Is(err, context.Canceled) || !errors.Is(manual, context.Canceled) || clock.Pending() != 0 {
			t.Fatal(err, manual, clock.Pending())
		}
	})
}
