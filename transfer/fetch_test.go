package transfer

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

func TestFetchAXFRInteroperability(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := timeshim.NewFake(time.Now())
		clientConn, serverConn := net.Pipe()
		result := make(chan error, 1)
		snapshot := testSnapshot(t, 22, 2)
		go func() {
			defer closeConnection(serverConn)
			transport := &dns.Transfer{Conn: &dns.Conn{Conn: serverConn}, TsigSecret: map[string]string{"transfer.example.": testSecret()}}
			request, err := transport.ReadMsg()
			if err != nil {
				result <- err
				return
			}
			response := new(dns.Msg)
			response.SetReply(request)
			response.Authoritative = true
			response.Answer = append(snapshot.Records(), dns.Copy(snapshot.soa))
			response.SetTsig("transfer.example.", dns.HmacSHA256, 300, clock.Now().Unix())
			result <- transport.WriteMsg(response)
		}()
		fetcher, err := NewFetcher(FetchOptions{Clock: clock, Keys: testKeys(), Dial: func(context.Context, string, string) (net.Conn, error) { return clientConn, nil }})
		if err != nil {
			t.Fatal(err)
		}
		fetched, err := fetcher.FetchAXFR(t.Context(), "example.test.", Target{Address: netip.MustParseAddrPort("192.0.2.53:53"), KeyName: "transfer.example."})
		if err != nil {
			t.Fatal(err)
		}
		if err = <-result; err != nil {
			t.Fatal(err)
		}
		if fetched.Serial() != 22 || len(fetched.Records()) != 5 {
			t.Fatal("incomplete imported snapshot")
		}
	})
}

func TestFetchCancellationClosesAndDrains(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := timeshim.NewFake(time.Now())
		clientConn, serverConn := net.Pipe()
		defer closeConnection(serverConn)
		read := make(chan struct{})
		readerDone := make(chan error, 1)
		go func() {
			transport := &dns.Transfer{Conn: &dns.Conn{Conn: serverConn}, TsigSecret: map[string]string{"transfer.example.": testSecret()}}
			_, err := transport.ReadMsg()
			readerDone <- err
			close(read)
		}()
		fetcher, err := NewFetcher(FetchOptions{Clock: clock, Keys: testKeys(), Dial: func(context.Context, string, string) (net.Conn, error) { return clientConn, nil }})
		if err != nil {
			t.Fatal(err)
		}
		result := make(chan error, 1)
		go func() {
			_, fetchErr := fetcher.FetchAXFR(t.Context(), "example.test.", Target{Address: netip.MustParseAddrPort("192.0.2.53:53"), KeyName: "transfer.example."})
			result <- fetchErr
		}()
		<-read
		if err = <-readerDone; err != nil {
			t.Fatal(err)
		}
		clock.Advance(30 * time.Second)
		if err = <-result; err == nil {
			t.Fatal("cancelled import succeeded")
		}
	})
}

func TestImportedSnapshotRequiresCompleteSOA(t *testing.T) {
	records := testRecords(t, 2, 1)
	if _, err := importedSnapshot("example.test.", records); !errors.Is(err, ErrResponse) {
		t.Fatal("missing closing SOA accepted")
	}
	closing := dns.Copy(records[0]).(*dns.SOA)
	closing.Serial++
	records = append(records, closing)
	if _, err := importedSnapshot("example.test.", records); !errors.Is(err, ErrResponse) {
		t.Fatal("different closing SOA accepted")
	}
}

func TestUnsignedTarget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		handler, clock := testHandler(t, 150, time.Now())
		if err := handler.SetPolicy(Policy{Peers: []Peer{{Prefix: netip.MustParsePrefix("192.0.2.5/32"), SourceOnly: true, Zones: []string{"example.test."}}}}); err != nil {
			t.Fatal(err)
		}
		client, peer := net.Pipe()
		result := make(chan error, 1)
		base := testSnapshot(t, 9, 1)
		go func() {
			defer closeConnection(peer)
			result <- serveTestIXFR(t.Context(), peer, handler, base)
		}()
		fetcher, err := NewFetcher(FetchOptions{Clock: clock, Dial: func(context.Context, string, string) (net.Conn, error) { return client, nil }})
		if err != nil {
			t.Fatal(err)
		}
		address := netip.MustParseAddrPort("192.0.2.53:53")
		if _, err = fetcher.FetchIXFR(t.Context(), base, Target{Address: address}); !errors.Is(err, ErrConfig) {
			t.Fatal("a missing key fell back to an unsigned request")
		}
		got, err := fetcher.FetchIXFR(t.Context(), base, Target{Address: address, Unsigned: true})
		if err != nil || got.Serial() != 10 {
			t.Fatal(err)
		}
		if err = <-result; err != nil {
			t.Fatal(err)
		}
	})
}
