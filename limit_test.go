package authdns

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// noLimits leaves the query path without any accounting.
var noLimits = Limits{QueriesPerSecond: -1, PerPrefix: -1, BytesPerSecond: -1}

// prefixAddress returns an address in the numbered IPv4 /24.
func prefixAddress(number int) netip.Addr {
	var raw [4]byte
	binary.BigEndian.PutUint32(raw[:], uint32(10<<24|number<<8|1))
	return netip.AddrFrom4(raw)
}

func limitedServer(t *testing.T, config Config) (*Server, []byte) {
	t.Helper()
	_, zone, clock := fixtureServer(t, false)
	config.Clock = clock
	server := New(config)
	if err := server.Publish(zone); err != nil {
		t.Fatal(err)
	}
	packet, err := question("www.example.test.", dns.TypeA, true).Pack()
	if err != nil {
		t.Fatal(err)
	}
	return server, packet
}

func TestFullBucketsRefuseNoSource(t *testing.T) {
	server, packet := limitedServer(t, Config{RRL: RRL{Responses: 5}})
	for i := range 6000 {
		reply, err := server.AppendReply(t.Context(), nil, packet, Client{Address: prefixAddress(i)})
		message := new(dns.Msg)
		if err != nil || message.Unpack(reply) != nil || message.Truncated || len(message.Answer) == 0 {
			t.Fatalf("source prefix %d refused: %v", i, err)
		}
	}
	if stats := server.Stats(); stats.Limited != (LimitStats{}) || stats.Responses != 6000 {
		t.Fatalf("stats %+v", stats)
	}
}

func TestSharedBucketKeepsRoomForCountedSources(t *testing.T) {
	b := new(budget)
	b.set(Limits{QueriesPerSecond: 10, PerPrefix: 4, Prefixes: 1, Slip: -1})
	now := time.Date(2026, time.December, 22, 0, 0, 0, 0, time.UTC)
	take := func(source int, at time.Time) bool {
		passed, _ := b.admit(prefixAddress(source), at, false)
		return passed == verdictPass
	}
	if !take(0, now) {
		t.Fatal("first source refused")
	}
	passed := 0
	for i := 1; i <= 20; i++ {
		if take(i, now) {
			passed++
		}
	}
	if passed != 5 || b.overShared.Load() != 15 {
		t.Fatalf("shared bucket passed %d, refused %d", passed, b.overShared.Load())
	}
	if !take(0, now) {
		t.Fatal("counted source crowded out by the shared bucket")
	}
	if !take(20, now.Add(time.Second)) {
		t.Fatal("shared bucket survived the second")
	}
	for range 10 {
		take(20, now.Add(time.Second))
	}
	if take(20, now.Add(1500*time.Millisecond)) || !take(20, now.Add(-time.Hour)) {
		t.Fatal("a clock that was set back kept the old second")
	}
}

func TestLimitReasons(t *testing.T) {
	address := prefixAddress(1)
	for _, test := range []struct {
		name   string
		limits Limits
		client netip.Addr
		want   LimitStats
	}{
		{name: "queries", limits: Limits{QueriesPerSecond: 1}, client: address, want: LimitStats{Queries: 3, Truncated: 1}},
		{name: "bytes", limits: Limits{BytesPerSecond: reservedReply}, client: address, want: LimitStats{Bytes: 3, Truncated: 1}},
		{name: "source", limits: Limits{PerPrefix: 1}, client: address, want: LimitStats{Source: 3, Truncated: 1}},
		{name: "always truncate", limits: Limits{PerPrefix: 1, Slip: 1}, client: address, want: LimitStats{Source: 3, Truncated: 3}},
		{name: "never truncate", limits: Limits{PerPrefix: 1, Slip: -1}, client: address, want: LimitStats{Source: 3}},
		{name: "truncation is bounded", limits: Limits{QueriesPerSecond: 1, Slip: 1}, client: address, want: LimitStats{Queries: 3, Truncated: 1}},
		{name: "no address", client: netip.Addr{}, want: LimitStats{Source: 4}},
		{name: "unlimited", limits: noLimits, client: address},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := New(Config{Limits: test.limits})
			for range 4 {
				server.budget.admit(test.client, time.Unix(0, 0), true)
			}
			if got := server.Stats().Limited; got != test.want || got.Dropped() != got.Total()-got.Truncated {
				t.Fatalf("got %+v, want %+v", got, test.want)
			}
		})
	}
}

func TestSlipAsksForTCPWithoutEvaluation(t *testing.T) {
	cookies := new(CookieJar)
	cookies.Rotate([16]byte{1})
	server, _ := limitedServer(t, Config{Cookies: cookies, Limits: Limits{PerPrefix: 1, Slip: 2}})
	request := question("www.example.test.", dns.TypeA, true)
	request.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0123456789abcdef"}}
	packet, err := request.Pack()
	if err != nil {
		t.Fatal(err)
	}
	client := Client{Address: prefixAddress(1)}
	var reply []byte
	for i, want := range []error{nil, ErrLimited, nil} {
		if reply, err = server.AppendReply(t.Context(), nil, packet, client); !errors.Is(err, want) {
			t.Fatalf("query %d: %v", i, err)
		}
	}
	message := new(dns.Msg)
	if err = message.Unpack(reply); err != nil {
		t.Fatal(err)
	}
	// Resolvers discard a reply that lacks the cookie they sent.
	if !message.Truncated || message.Id != request.Id || len(message.Answer) != 0 || message.Question[0] != request.Question[0] ||
		message.IsEdns0() == nil || len(message.IsEdns0().Option) != 1 {
		t.Fatal(message)
	}
	client.Transport = TCP
	if reply, err = server.AppendReply(t.Context(), nil, packet, client); err != nil || message.Unpack(reply) != nil || message.Truncated || len(message.Answer) == 0 {
		t.Fatal("retry over TCP failed", message, err)
	}
	if stats := server.Stats(); stats.Truncated != 1 || stats.Responses != 3 || stats.Limited.Dropped() != 1 {
		t.Fatalf("stats %+v", stats)
	}
}

func TestReplaceLimitsWhileRunning(t *testing.T) {
	server, packet := limitedServer(t, Config{Limits: noLimits})
	client := Client{Address: prefixAddress(1)}
	ask := func() error {
		_, err := server.AppendReply(t.Context(), nil, packet, client)
		return err
	}
	for range 300 {
		if err := ask(); err != nil {
			t.Fatal("unlimited server refused", err)
		}
	}
	server.SetLimits(Limits{QueriesPerSecond: 3, Slip: -1})
	for range 2 {
		if err := ask(); err != nil {
			t.Fatal("unlimited queries were counted", err)
		}
	}
	server.SetLimits(Limits{QueriesPerSecond: 2, Slip: -1})
	if err := ask(); !errors.Is(err, ErrLimited) {
		t.Fatal("work done before the change was forgotten", err)
	}
	server.SetLimits(noLimits)
	if err := ask(); err != nil || server.Limits() != noLimits {
		t.Fatal("limits not removed", err, server.Limits())
	}
	server.SetRRL(RRL{Responses: 1, Slip: -1})
	if first, second := ask(), ask(); first != nil || !errors.Is(second, ErrLimited) {
		t.Fatal("response limit not installed", first, second)
	}
	server.SetRRL(RRL{})
	if err := ask(); err != nil {
		t.Fatal("response limit not removed", err)
	}
	if got := server.Stats().Limited; got != (LimitStats{Queries: 1, Responses: 1}) {
		t.Fatalf("stats %+v", got)
	}
}

func TestByteReservationReturnsUnusedBytes(t *testing.T) {
	server, packet := limitedServer(t, Config{Limits: Limits{BytesPerSecond: 2 * reservedReply}})
	for i := range 5 {
		if _, err := server.AppendReply(t.Context(), nil, packet, Client{Address: prefixAddress(i)}); err != nil {
			t.Fatal("small replies charged at the full reservation", err)
		}
	}
}

func TestNegativeOptions(t *testing.T) {
	for _, options := range []NetworkOptions{{UDPWorkers: -1}, {MaxTCPQueries: -1}, {WriteTimeout: -1}, {ServiceTimeout: -1}} {
		if err := New(Config{}).Serve(t.Context(), nil, newMemoryListener(), options); !errors.Is(err, ErrConfig) {
			t.Fatalf("%+v: %v", options, err)
		}
	}
	for _, limits := range []ImportLimits{{Bytes: -1}, {Records: -1}} {
		if _, err := ParseZone(strings.NewReader(""), "example.test.", limits); !errors.Is(err, ErrConfig) {
			t.Fatalf("%+v: %v", limits, err)
		}
	}
}
