package authdns_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/djylb/authdns"
	"github.com/djylb/authdns/dnssec"
	"github.com/djylb/authdns/transfer"
	"github.com/djylb/authdns/tsig"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

// All protocol times follow the configured clock, also over real sockets.
func TestConfiguredClock(t *testing.T) {
	for name, now := range map[string]time.Time{
		"past":   time.Date(2001, time.February, 3, 0, 0, 0, 0, time.UTC),
		"future": time.Date(2090, time.February, 3, 0, 0, 0, 0, time.UTC),
	} {
		t.Run(name, func(t *testing.T) { testConfiguredClock(t, now) })
	}
}

func testConfiguredClock(t *testing.T, now time.Time) {
	t.Helper()
	const origin = "example.test."
	clock := timeshim.NewFake(now)
	records, err := authdns.ParseZone(strings.NewReader("@ 300 IN SOA ns hostmaster 1 3600 600 86400 30\n@ 300 IN NS ns\nns.example.test. 300 IN A 192.0.2.53\n"), origin, authdns.ImportLimits{})
	if err != nil {
		t.Fatal(err)
	}
	zone, err := authdns.Compile(authdns.ZoneConfig{Origin: origin, Records: records, Transfer: true})
	if err != nil {
		t.Fatal(err)
	}
	server := authdns.New(authdns.Config{Clock: clock})
	if err = server.Publish(zone); err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	keys := []tsig.Key{{Name: "transfer.example.", Secret: base64.StdEncoding.EncodeToString(secret)}}
	notices := make(chan transfer.Notice, 4)
	transfers, err := transfer.New(transfer.Config{
		Clock: clock, Current: server.TransferView,
		Policy: transfer.Policy{Keys: keys, Peers: []transfer.Peer{{Prefix: netip.MustParsePrefix("127.0.0.0/8"), KeyName: keys[0].Name, Zones: []string{origin}}}},
		OnNotify: func(_ context.Context, notice transfer.Notice) error {
			notices <- notice
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	packets, err := lc.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	streams, err := lc.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx, packets, streams, authdns.NetworkOptions{Transfers: transfers}) }()
	defer func() {
		cancel()
		if serveErr := <-done; !errors.Is(serveErr, context.Canceled) {
			t.Error(serveErr)
		}
	}()
	target := func(address net.Addr) transfer.Target {
		return transfer.Target{Address: netip.MustParseAddrPort(address.String()), KeyName: keys[0].Name}
	}
	notifier, err := transfer.NewNotifier(transfer.NotifyOptions{Clock: clock, Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	if err = server.Notify(t.Context(), origin, notifier, target(packets.LocalAddr())); err != nil || len(notices) != 1 {
		t.Fatal("notification", err)
	}
	fetcher, err := transfer.NewFetcher(transfer.FetchOptions{Clock: clock, Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	if snapshot, fetchErr := fetcher.FetchAXFR(t.Context(), origin, target(streams.Addr())); fetchErr != nil || snapshot.Serial() != 1 {
		t.Fatal("transfer", fetchErr)
	}
	system, err := transfer.NewNotifier(transfer.NotifyOptions{Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	if err = server.Notify(t.Context(), origin, system, target(packets.LocalAddr())); !errors.Is(err, transfer.ErrAuthentication) || len(notices) != 1 {
		t.Fatal("accepted a notification of another time", err)
	}
	testSIG0Clock(t, clock)
}

func testSIG0Clock(t *testing.T, clock timeshim.Clock) {
	t.Helper()
	pair := func(name string) (dns.KEY, dnssec.Key) {
		generated, err := dnssec.Generate(name, dns.ED25519, 60)
		if err != nil {
			t.Fatal(err)
		}
		public := dns.KEY{DNSKEY: generated.DNSKEY}
		public.Hdr.Rrtype, public.Flags = dns.TypeKEY, 0
		return public, generated
	}
	public, client := pair("client.example.")
	reply, host := pair("server.example.")
	commits := 0
	handler, err := authdns.NewUpdateHandler(authdns.UpdateConfig{
		Clock: clock,
		Policy: authdns.UpdatePolicy{
			PublicKeys: []dns.KEY{public}, ResponseKey: &authdns.SIG0Key{Key: reply, Private: host.Private},
			Authorize: func(context.Context, authdns.UpdateRequest) error { return nil },
		},
		Commit: func(context.Context, authdns.UpdateRequest) error {
			commits++
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	send := func(signed time.Time) ([]byte, error) {
		at := uint32(signed.Unix())
		sig := &dns.SIG{SignerName: public.Hdr.Name, Algorithm: public.Algorithm, KeyTag: public.KeyTag(), Inception: at - 30, Expiration: at + 30}
		update := new(dns.Msg).SetUpdate("example.test.")
		update.Insert([]dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: "example.test.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{"x"}}})
		raw, signErr := sig.Sign(client.Private, update)
		if signErr != nil {
			t.Fatal(signErr)
		}
		return handler.ServeUpdate(t.Context(), raw, authdns.Client{Address: netip.MustParseAddr("192.0.2.80")})
	}
	encoded, err := send(clock.Now())
	response := new(dns.Msg)
	if err != nil || response.Unpack(encoded) != nil || response.Rcode != dns.RcodeSuccess || commits != 1 || len(response.Extra) == 0 {
		t.Fatal(response)
	}
	stamp := uint32(clock.Now().Unix())
	if sig, ok := response.Extra[len(response.Extra)-1].(*dns.SIG); !ok || stamp-sig.Inception > 60 || sig.Expiration-stamp > 60 {
		t.Fatal("reply signed for another time", response)
	}
	if _, err = send(time.Now()); !errors.Is(err, authdns.ErrPacket) || commits != 1 {
		t.Fatal("accepted a signature of another time", err)
	}
}

// Cancellation ends an exchange with a silent peer at once.
func TestNotifierCancellation(t *testing.T) {
	var lc net.ListenConfig
	silent, err := lc.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = silent.Close() }()
	server, zone := authdns.New(authdns.Config{}), authdns.ZoneConfig{Origin: "example.test.", Transfer: true}
	if zone.Records, err = authdns.ParseZone(strings.NewReader("@ 300 IN SOA ns hostmaster 1 3600 600 86400 30\n@ 300 IN NS ns.example.net.\n"), zone.Origin, authdns.ImportLimits{}); err != nil {
		t.Fatal(err)
	}
	compiled, err := authdns.Compile(zone)
	if err != nil {
		t.Fatal(err)
	}
	if err = server.Publish(compiled); err != nil {
		t.Fatal(err)
	}
	notifier, err := transfer.NewNotifier(transfer.NotifyOptions{Timeout: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- server.Notify(ctx, zone.Origin, notifier, transfer.Target{Address: netip.MustParseAddrPort(silent.LocalAddr().String()), Unsigned: true})
	}()
	if _, _, err = silent.ReadFrom(make([]byte, 512)); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err = <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
