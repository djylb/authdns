package authdns

import (
	"context"
	"errors"
	"math"
	"net"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/authdns/dnssec"
	"github.com/djylb/authdns/transfer"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

func testSecondary(t *testing.T, clock *timeshim.Fake, options DatabaseOptions, dial transfer.DialFunc) Secondary {
	t.Helper()
	server, err := Open(t.Context(), Config{Clock: clock}, options)
	if err != nil {
		t.Fatal(err)
	}
	fetcher, err := transfer.NewFetcher(transfer.FetchOptions{Clock: clock, Dial: dial})
	if err != nil {
		t.Fatal(err)
	}
	target := transfer.Target{Address: netip.AddrPortFrom(netip.IPv6Loopback(), 53), Unsigned: true}
	return Secondary{Server: server, Origin: "example.test.", Fetcher: fetcher, Primary: target}
}

// fullOnly serves one request per pipe in a synctest bubble.
func fullOnly(t *testing.T, image func() []dns.RR) transfer.DialFunc {
	t.Helper()
	return func(context.Context, string, string) (net.Conn, error) {
		client, peer := net.Pipe()
		go func() {
			defer func() {
				if err := peer.Close(); err != nil {
					t.Error(err)
				}
			}()
			conn := &dns.Conn{Conn: peer}
			request, err := conn.ReadMsg()
			if err != nil {
				t.Error(err)
				return
			}
			reply := new(dns.Msg).SetReply(request)
			reply.Authoritative = true
			switch request.Question[0].Qtype {
			case dns.TypeIXFR:
				reply.Rcode = dns.RcodeRefused
			case dns.TypeAXFR:
				reply.Answer = image()
				reply.Answer = append(reply.Answer, reply.Answer[0])
			default:
				t.Error("unexpected query", request.Question)
				return
			}
			if err = conn.WriteMsg(reply); err != nil {
				t.Error(err)
			}
		}()
		return client, nil
	}
}

func TestSecondarySignatureExpiryPreservesSerial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, zone, clock := fixtureServer(t, true)
		signer := zone.signer.(*dnssec.Signer)
		trust, err := signer.DS(0)
		if err != nil {
			t.Fatal(err)
		}
		store := new(memoryEntries)
		options := DatabaseOptions{Store: store, Policy: func(context.Context, string) (SigningPolicy, error) {
			return SigningPolicy{Trust: trust, Signer: signer}, nil
		}}
		var image []dns.RR
		dial := fullOnly(t, func() []dns.RR { return slices.Clone(image) })
		r := testSecondary(t, clock, options, dial)
		cfg := ZoneConfig{Origin: r.Origin, Records: fixtureRecords(t), ValidUntil: clock.Now().Add(48 * time.Hour)}
		soa := cfg.Records[0].(*dns.SOA)
		soa.Serial, soa.Expire = 6, 48*3600
		if err = r.Server.Commit(t.Context(), 0, "", cfg); err != nil {
			t.Fatal(err)
		}
		base, _ := r.Server.view.Load().journal.Load(r.Origin)
		clock.Advance(25 * time.Hour)
		if r.Server.Ready(1, 0, r.Origin) || r.Server.TransferView(r.Origin) != nil {
			t.Fatal("serving expired signatures")
		}
		signedImage := func() []dns.RR {
			records, exportErr := zone.ExportRecords()
			if exportErr != nil {
				t.Fatal(exportErr)
			}
			snap, snapshotErr := transfer.NewSnapshot(r.Origin, records)
			if snapshotErr != nil {
				t.Fatal(snapshotErr)
			}
			return snap.Records()
		}
		image = signedImage()
		if _, err = r.Refresh(t.Context()); !errors.Is(err, transfer.ErrSerial) || r.Server.Revision() != 1 {
			t.Fatal("rollback before EXPIRE", err, r.Server.Revision())
		}
		image = base.Records()
		if _, err = r.Refresh(t.Context()); err != nil || len(store.entries) != 2 || !store.entries[1].Renew || r.Server.Ready(2, 0, r.Origin) {
			t.Fatal("identical confirmation must only extend the lease", err)
		}
		if reply := r.Server.Answer(t.Context(), question(r.Origin, dns.TypeSOA, true), Client{}); reply.Rcode != dns.RcodeServerFailure {
			t.Fatal("renewal revived expired signatures", reply)
		}
		clock.Advance(24 * time.Hour)
		r = testSecondary(t, clock, options, dial)
		image = signedImage()
		if _, err = r.Refresh(t.Context()); !errors.Is(err, transfer.ErrSerial) {
			t.Fatal("lost renewed lease on replay", err)
		}
		clock.Advance(24 * time.Hour)
		image = signedImage()
		if _, err = r.Refresh(t.Context()); err != nil || len(store.entries) != 3 || !store.entries[2].Replace || r.Server.view.Load().zones[r.Origin].Serial() != 1 {
			t.Fatal("recovery at EXPIRE", err)
		}
	})
}

func TestSecondaryAXFROnly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := timeshim.NewFake(time.Now())
		store := new(memoryEntries)
		records := fixtureRecords(t)
		soa := records[0].(*dns.SOA)
		soa.Serial = math.MaxUint32
		r := testSecondary(t, clock, DatabaseOptions{Store: store}, fullOnly(t, func() []dns.RR { return slices.Clone(records) }))
		if _, err := r.Refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
		base, _ := r.Server.view.Load().journal.Load(r.Origin)
		slices.Reverse(records[1:])
		for range 3 {
			clock.Advance(12 * time.Hour)
			if _, err := r.Refresh(t.Context()); err != nil {
				t.Fatal(err)
			}
			last := store.entries[len(store.entries)-1]
			current, _ := r.Server.view.Load().journal.Load(r.Origin)
			if current != base || !last.Renew || len(last.Wire) != 0 || !last.ValidUntil.Equal(clock.Now().Add(24*time.Hour)) {
				t.Fatal("expected lease renewal without a new image")
			}
		}
		soa.Retry++
		if _, err := r.Refresh(t.Context()); !errors.Is(err, transfer.ErrSerialConflict) || errors.Is(err, transfer.ErrSerial) || r.Server.Revision() != 4 {
			t.Fatal("same serial with changed SOA", err)
		}
		soa.Retry--
		soa.Serial = math.MaxInt32
		if _, err := r.Refresh(t.Context()); !errors.Is(err, transfer.ErrSerial) || r.Server.Revision() != 4 {
			t.Fatal("half range", err)
		}
		soa.Serial = 0
		if _, err := r.Refresh(t.Context()); err != nil || len(store.entries) != 5 || r.Server.view.Load().zones[r.Origin].Serial() != 0 || store.entries[4].Replace {
			t.Fatal("serial wrap", err)
		}
		if err := r.WaitRefresh(t.Context()); err != nil {
			t.Fatal("success must clear the last failure", err)
		}
	})
}

func TestSecondaryWaitRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := timeshim.NewFake(time.Now())
		r := testSecondary(t, clock, DatabaseOptions{Store: new(memoryEntries)}, func(context.Context, string, string) (net.Conn, error) {
			return nil, ErrUnavailable
		})
		if err := r.WaitRefresh(t.Context()); err != nil {
			t.Fatal("never refreshed", err)
		}
		if _, err := r.Refresh(t.Context()); !errors.Is(err, ErrUnavailable) {
			t.Fatal(err)
		}
		if err := r.WaitRefresh(t.Context()); !errors.Is(err, ErrUnavailable) {
			t.Error("idle", err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := r.WaitRefresh(ctx); !errors.Is(err, context.Canceled) {
			t.Error("cancelled wait", err)
		}
		if err := r.Run(ctx, -time.Second, nil); !errors.Is(err, ErrConfig) {
			t.Error("negative retry", err)
		}
	})
}

func TestSecondaryRunShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := timeshim.NewFake(time.Now())
		r := testSecondary(t, clock, DatabaseOptions{Store: new(memoryEntries)}, func(context.Context, string, string) (net.Conn, error) {
			return nil, ErrUnavailable
		})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		release := make(chan struct{})
		done := make(chan error, 1)
		calls := 0
		go func() {
			done <- r.Run(ctx, 0, func(err error) {
				if !errors.Is(err, ErrUnavailable) {
					t.Error(err)
				}
				calls++
				if calls == 2 {
					<-release
				}
			})
		}()
		synctest.Wait()
		if at, ok := clock.Next(); !ok || !at.Equal(clock.Now().Add(time.Minute)) || calls != 1 {
			t.Error("default retry", at, calls)
		}
		clock.Advance(time.Minute)
		synctest.Wait()
		if err := r.WaitRefresh(t.Context()); !errors.Is(err, ErrUnavailable) || calls != 2 {
			t.Error("idle during callback", err, calls)
		}
		n := transfer.Notice{Origin: r.Origin, Peer: r.Primary.Address.Addr()}
		if err := r.Notify(t.Context(), n); err != nil {
			t.Error(err)
		}
		wait := make(chan error, 1)
		go func() { wait <- r.WaitRefresh(t.Context()) }()
		cancel()
		synctest.Wait()
		if len(done) != 0 || len(wait) != 0 {
			t.Error("service returned during callback or wait missed queued request")
		}
		close(release)
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Error(err)
		}
		if err := <-wait; !errors.Is(err, context.Canceled) {
			t.Error("pending request", err)
		}
		if err := r.WaitRefresh(t.Context()); !errors.Is(err, context.Canceled) {
			t.Error("idle after shutdown", err)
		}
		if _, ok := clock.Next(); ok {
			t.Error("timer still armed")
		}
	})
}

func TestSecondaryCancelWaitDuringRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := timeshim.NewFake(time.Now())
		release := make(chan struct{})
		r := testSecondary(t, clock, DatabaseOptions{Store: new(memoryEntries)}, func(ctx context.Context, _, _ string) (net.Conn, error) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-release:
				return nil, ErrUnavailable
			}
		})
		done := make(chan error, 1)
		go func() {
			_, err := r.Refresh(t.Context())
			done <- err
		}()
		synctest.Wait()
		ctx, cancel := context.WithCancel(t.Context())
		wait := make(chan error, 1)
		go func() { wait <- r.WaitRefresh(ctx) }()
		synctest.Wait()
		cancel()
		if err := <-wait; !errors.Is(err, context.Canceled) {
			t.Error(err)
		}
		close(release)
		if err := <-done; !errors.Is(err, ErrUnavailable) {
			t.Error("waiting cancelled the transfer", err)
		}
	})
}
