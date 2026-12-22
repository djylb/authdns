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

func TestResponseValidationAndBounds(t *testing.T) {
	cases := []struct {
		name      string
		records   []string
		mutate    func(*dns.Msg)
		configure func(*Config)
		want      error
	}{
		{name: "self loop", records: []string{"target.example.net. 60 IN CNAME target.example.net."}, want: ErrLoop},
		{name: "origin loop", records: []string{"target.example.net. 60 IN CNAME example."}, want: ErrLoop},
		{name: "two hop loop", records: []string{
			"target.example.net. 60 IN CNAME other.example.net.",
			"other.example.net. 60 IN CNAME target.example.net.",
		}, want: ErrLoop},
		{name: "depth", records: []string{
			"target.example.net. 60 IN CNAME other.example.net.",
			"other.example.net. 60 IN CNAME third.example.net.",
		}, configure: func(c *Config) { c.MaxDepth = 1 }, want: ErrLimit},
		{name: "record budget", records: []string{
			"target.example.net. 60 IN A 192.0.2.1",
			"target.example.net. 60 IN A 192.0.2.2",
		}, configure: func(c *Config) { c.MaxRecords = 1 }, want: ErrLimit},
		{name: "CNAME with A", records: []string{
			"target.example.net. 60 IN CNAME other.example.net.",
			"target.example.net. 60 IN A 192.0.2.1",
		}, want: ErrResponse},
		{name: "multiple CNAME", records: []string{
			"target.example.net. 60 IN CNAME one.example.net.",
			"target.example.net. 60 IN CNAME two.example.net.",
		}, want: ErrResponse},
		{name: "empty incomplete", want: ErrResponse},
		{name: "NXDOMAIN without SOA", mutate: func(m *dns.Msg) { m.Rcode = dns.RcodeNameError }, want: ErrResponse},
		{name: "SERVFAIL", mutate: func(m *dns.Msg) { m.Rcode = dns.RcodeServerFailure }, want: ErrResponse},
		{name: "truncated", mutate: func(m *dns.Msg) { m.Truncated = true }, want: ErrResponse},
		{name: "request", mutate: func(m *dns.Msg) { m.Response = false }, want: ErrResponse},
		{name: "wrong question", mutate: func(m *dns.Msg) { m.Question[0].Name = "other.example.net." }, want: ErrResponse},
		{name: "wrong type", mutate: func(m *dns.Msg) { m.Question[0].Qtype = dns.TypeTXT }, want: ErrResponse},
		{name: "wrong class", mutate: func(m *dns.Msg) { m.Question[0].Qclass = dns.ClassCHAOS }, want: ErrResponse},
		{name: "nil record", mutate: func(m *dns.Msg) { m.Answer = []dns.RR{nil} }, want: ErrResponse},
		{name: "typed nil address", mutate: func(m *dns.Msg) { m.Answer = []dns.RR{(*dns.A)(nil)} }, want: ErrResponse},
		{name: "typed nil SOA", mutate: func(m *dns.Msg) { m.Ns = []dns.RR{(*dns.SOA)(nil)} }, want: ErrResponse},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			clock := timeshim.NewFake(time.Unix(1_700_000_000, 0))
			resolver := LookupFunc(func(_ context.Context, name string, qtype uint16) (*dns.Msg, error) {
				message := response(t, name, qtype, test.records...)
				if test.mutate != nil {
					test.mutate(message)
				}
				return message, nil
			})
			config := Config{Origin: "example.", Target: "target.example.net.", Clock: clock, Resolver: resolver}
			if test.configure != nil {
				test.configure(&config)
			}
			cache, err := New(config)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = cache.Refresh(t.Context()); !errors.Is(err, test.want) {
				t.Fatalf("Refresh error %v, want %v", err, test.want)
			}
			if cache.Snapshot().Generation != 0 {
				t.Fatal("failed refresh published a partial generation")
			}
		})
	}
}

func TestSeparateLookupLoopAndNegativeChain(t *testing.T) {
	clock := timeshim.NewFake(time.Unix(1_700_000_000, 0))
	loop := true
	cache := newCache(t, clock, LookupFunc(func(_ context.Context, name string, qtype uint16) (*dns.Msg, error) {
		if name == "target.example.net." {
			return response(t, name, qtype, "target.example.net. 7 IN CNAME other.example.net."), nil
		}
		if loop {
			return response(t, name, qtype, "other.example.net. 9 IN CNAME target.example.net."), nil
		}
		return negative(t, name, qtype, dns.RcodeNameError), nil
	}))
	if _, err := cache.Refresh(t.Context()); !errors.Is(err, ErrLoop) {
		t.Fatal("loop across resolver calls accepted", err)
	}
	loop = false
	update, err := cache.Refresh(t.Context())
	if err != nil || update.Snapshot.A.State != Negative ||
		!update.Snapshot.NextRefresh.Equal(clock.Now().Add(7*time.Second)) {
		t.Fatal("negative chain TTL ignored", update, err)
	}
}

func FuzzRefreshTTLBounds(f *testing.F) {
	f.Add(uint32(60), uint32(300), uint32(10), uint32(5))
	f.Add(uint32(0), uint32(300), uint32(10), uint32(1))
	f.Add(uint32(1<<31), uint32(300), uint32(10), uint32(0))
	f.Add(uint32(300), uint32(1<<31), uint32(1<<31-1), uint32(299))
	f.Fuzz(func(t *testing.T, aliasTTL, aTTL, aaaaTTL, elapsed uint32) {
		start := time.Unix(1_700_000_000, 0)
		clock := timeshim.NewFake(start)
		cache := newCache(t, clock, LookupFunc(func(_ context.Context, name string, qtype uint16) (*dns.Msg, error) {
			ttl := aTTL
			if qtype == dns.TypeAAAA {
				ttl = aaaaTTL
			}
			message := positive("end.example.net.", qtype, ttl, 1)
			message.Question[0].Name = name
			message.Answer = append([]dns.RR{&dns.CNAME{
				Hdr:    dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: aliasTTL},
				Target: "end.example.net.",
			}}, message.Answer...)
			return message, nil
		}))
		update, err := cache.Refresh(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		// RFC 2181's received TTL high bit means zero, not a huge cache age.
		normalize := func(value uint32) uint32 {
			if value >= 1<<31 {
				return 0
			}
			return value
		}
		wantA := min(uint32(300), normalize(aliasTTL), normalize(aTTL))
		wantAAAA := min(uint32(300), normalize(aliasTTL), normalize(aaaaTTL))
		if !update.Snapshot.A.ValidUntil.Equal(start.Add(time.Duration(wantA)*time.Second)) ||
			!update.Snapshot.AAAA.ValidUntil.Equal(start.Add(time.Duration(wantAAAA)*time.Second)) {
			t.Fatal("family TTL exceeds an input bound")
		}
		clock.Advance(time.Duration(elapsed) * time.Second)
		for _, test := range []struct {
			qtype uint16
			ttl   uint32
		}{{qtype: dns.TypeA, ttl: wantA}, {qtype: dns.TypeAAAA, ttl: wantAAAA}} {
			answer, resolveErr := cache.Resolve(t.Context(), query(clock.Now(), test.qtype))
			if elapsed >= test.ttl {
				if !errors.Is(resolveErr, authdns.ErrUnavailable) {
					t.Fatal("expired family remained available")
				}
			} else if resolveErr != nil || answer.ValidUntil.After(start.Add(time.Duration(test.ttl)*time.Second)) {
				t.Fatal("fresh family missing or extended", resolveErr)
			}
		}
	})
}
