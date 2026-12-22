package authdns

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
)

type updateFunc func(ctx context.Context, packet []byte, client Client) ([]byte, error)

func (f updateFunc) ServeUpdate(ctx context.Context, packet []byte, client Client) ([]byte, error) {
	return f(ctx, packet, client)
}

// A slow update holds one slot until its deadline and never a query worker.
func TestServicesBesideQueries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, zone, _ := fixtureServer(t, false)
		cookies := new(CookieJar)
		cookies.Rotate([16]byte{1})
		server := New(Config{Cookies: cookies, Limits: Limits{Services: 1, ServicesPerPrefix: -1}})
		if err := server.Publish(zone); err != nil {
			t.Fatal(err)
		}
		clients := make(chan Client, 4)
		ended := make(chan error, 4)
		updates := updateFunc(func(ctx context.Context, _ []byte, client Client) ([]byte, error) {
			clients <- client
			<-ctx.Done()
			ended <- ctx.Err()
			return nil, ctx.Err()
		})
		conn := newMemoryPacketConn()
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() {
			done <- server.Serve(ctx, conn, nil, NetworkOptions{UDPWorkers: 1, Updates: updates, ServiceTimeout: time.Minute})
		}()
		peer := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:55000"))
		send := func(m *dns.Msg) {
			packet, err := m.Pack()
			if err != nil {
				t.Fatal(err)
			}
			conn.in <- datagram{data: packet, peer: peer}
			synctest.Wait()
		}
		update := new(dns.Msg).SetUpdate(zone.origin)
		response := update.Copy()
		response.Response = true
		send(response)
		if len(clients) != 0 {
			t.Fatal("served a response as an update")
		}
		send(update)
		if client := <-clients; client.Verified || client.Address != peer.AddrPort().Addr() {
			t.Fatalf("%+v", client)
		}
		send(update)
		if stats := server.Stats().Limited; stats != (LimitStats{Services: 1}) || len(clients) != 0 {
			t.Fatalf("%+v", stats)
		}
		query := question("www.example.test.", dns.TypeA, true)
		query.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: hex.EncodeToString(make([]byte, 8))}}
		send(query)
		var answer dns.Msg
		if err := answer.Unpack((<-conn.out).data); err != nil || len(answer.Answer) != 1 {
			t.Fatal("a blocked update delayed a query", err)
		}
		if len(ended) != 0 {
			t.Fatal("deadline came early")
		}
		if err := <-ended; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
		synctest.Wait()
		// The cookie from the answer proves the address.
		update.Extra = []dns.RR{answer.IsEdns0()}
		send(update)
		if client := <-clients; !client.Verified {
			t.Fatal("ignored a valid cookie")
		}
		server.SetLimits(Limits{Services: 2, ServicesPerPrefix: -1})
		update.Extra = nil
		send(update)
		if len(clients) != 1 {
			t.Fatal("a new limit does not apply")
		}
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) || len(ended) != 2 {
			t.Fatal("left before the services ended", err)
		}
	})
}
