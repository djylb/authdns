package authdns

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
)

type wireRecord struct {
	peer      netip.Addr
	packet    []byte
	transport Transport
}

type wireRecorder struct{ seen chan wireRecord }

func (r wireRecorder) ObserveWire(_ time.Time, peer netip.Addr, transport Transport, packet []byte) {
	r.seen <- wireRecord{peer: peer, transport: transport, packet: slices.Clone(packet)}
}

type wireDiscard struct{}

func (wireDiscard) ObserveWire(time.Time, netip.Addr, Transport, []byte) {}

func TestWireObserverSeesEveryAnswerOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, zone, clock := fixtureServer(t, false)
		records := zone.Records()
		for i := range 12 {
			records = append(records, recordsFor(t, fmt.Sprintf("large 60 IN TXT \"%03d%s\"", i, strings.Repeat("x", 180)))...)
		}
		zone, err := Compile(ZoneConfig{Origin: zone.Origin(), Records: records})
		if err != nil {
			t.Fatal(err)
		}
		recorder := wireRecorder{seen: make(chan wireRecord, 8)}
		server := New(Config{Clock: clock, Limits: noLimits, Wire: recorder})
		if err = server.Publish(zone); err != nil {
			t.Fatal(err)
		}
		packets, listener := newMemoryPacketConn(), newMemoryListener()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- server.Serve(ctx, packets, listener, NetworkOptions{}) }()
		client, backend := net.Pipe()
		defer func() {
			if closeErr := client.Close(); closeErr != nil {
				t.Error(closeErr)
			}
		}()
		listener.in <- addressedConn{Conn: backend}
		stream := &dns.Conn{Conn: client}
		peer := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:55000"))

		for _, c := range []struct {
			name      string
			rcode     int
			kind      uint16
			truncated bool
		}{
			{"www.example.test.", dns.RcodeSuccess, dns.TypeA, false},
			{"missing.example.test.", dns.RcodeNameError, dns.TypeA, false},
			{"large.example.test.", dns.RcodeSuccess, dns.TypeTXT, true},
		} {
			query, packErr := question(c.name, c.kind, false).Pack()
			if packErr != nil {
				t.Fatal(packErr)
			}
			packets.in <- datagram{data: query, peer: peer}
			sent := (<-packets.out).data
			checkWire(t, recorder, sent, netip.MustParseAddr("192.0.2.1"), UDP)
			var reply dns.Msg
			if err = reply.Unpack(sent); err != nil || reply.Rcode != c.rcode || reply.Truncated != c.truncated {
				t.Fatalf("%s over UDP: %v %s", c.name, err, &reply)
			}
			if _, err = stream.Write(query); err != nil {
				t.Fatal(err)
			}
			if sent, err = stream.ReadMsgHeader(nil); err != nil {
				t.Fatal(err)
			}
			checkWire(t, recorder, sent, netip.MustParseAddr("192.0.2.8"), TCP)
		}
		if fast := server.Stats().Fast; fast != 1 {
			t.Fatalf("%d answers took the fast path, want the static one over UDP", fast)
		}
		cancel()
		if err = <-done; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		if len(recorder.seen) != 0 {
			t.Fatal("an answer was observed twice")
		}
	})
}

func checkWire(t *testing.T, recorder wireRecorder, sent []byte, peer netip.Addr, transport Transport) {
	t.Helper()
	synctest.Wait()
	if len(recorder.seen) != 1 {
		t.Fatalf("%d observations of one answer", len(recorder.seen))
	}
	if got := <-recorder.seen; !bytes.Equal(got.packet, sent) || got.peer != peer || got.transport != transport {
		t.Fatalf("observed %+v, sent %x", got, sent)
	}
}

func TestWireObserverNoAllocation(t *testing.T) {
	_, zone, clock := fixtureServer(t, false)
	packet, err := question("www.example.test.", dns.TypeA, false).Pack()
	if err != nil {
		t.Fatal(err)
	}
	for name, observer := range map[string]WireObserver{"none": nil, "idle": wireDiscard{}} {
		server := New(Config{Clock: clock, Limits: noLimits, Wire: observer})
		if err = server.Publish(zone); err != nil {
			t.Fatal(err)
		}
		buffer, ctx, client := make([]byte, 0, 512), t.Context(), Client{Transport: TCP}
		allocs := testing.AllocsPerRun(1000, func() {
			output, callErr := server.AppendReply(ctx, buffer[:0], packet, client)
			if callErr != nil {
				t.Fatal(callErr)
			}
			buffer = output[:0]
		})
		if allocs != 0 || server.Stats().Fast != 1001 {
			t.Fatalf("observer %s: allocations/query=%g, fast answers %d", name, allocs, server.Stats().Fast)
		}
		t.Logf("observer %s: allocations/query=0", name)
	}
}
