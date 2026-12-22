package authdns

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
)

type datagram struct {
	data []byte
	peer net.Addr
}

type memoryPacketConn struct {
	in   chan datagram
	out  chan datagram
	done chan struct{}
	once sync.Once
}

func newMemoryPacketConn() *memoryPacketConn {
	return &memoryPacketConn{in: make(chan datagram, 1), out: make(chan datagram, 1), done: make(chan struct{})}
}

func (c *memoryPacketConn) ReadFrom(buffer []byte) (int, net.Addr, error) {
	select {
	case <-c.done:
		return 0, nil, net.ErrClosed
	case packet := <-c.in:
		return copy(buffer, packet.data), packet.peer, nil
	}
}

func (c *memoryPacketConn) WriteTo(buffer []byte, peer net.Addr) (int, error) {
	select {
	case <-c.done:
		return 0, net.ErrClosed
	case c.out <- datagram{data: append([]byte(nil), buffer...), peer: peer}:
		return len(buffer), nil
	}
}

func (c *memoryPacketConn) Close() error { c.once.Do(func() { close(c.done) }); return nil }
func (c *memoryPacketConn) LocalAddr() net.Addr {
	return net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.53:53"))
}
func (c *memoryPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *memoryPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memoryPacketConn) SetWriteDeadline(time.Time) error { return nil }

type memoryListener struct {
	in   chan net.Conn
	done chan struct{}
	once sync.Once
}

func newMemoryListener() *memoryListener {
	return &memoryListener{in: make(chan net.Conn, 8), done: make(chan struct{})}
}

func (l *memoryListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.in:
		return conn, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *memoryListener) Close() error { l.once.Do(func() { close(l.done) }); return nil }
func (l *memoryListener) Addr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.53:53"))
}

type addressedConn struct{ net.Conn }

func (c addressedConn) RemoteAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.8:53000"))
}
func (c addressedConn) LocalAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.53:53"))
}

func TestServeUDPWorkersAndShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, _, _ := fixtureServer(t, false)
		conn := newMemoryPacketConn()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- server.Serve(ctx, conn, nil, NetworkOptions{UDPWorkers: 2}) }()
		packet, err := question("www.example.test.", dns.TypeA, false).Pack()
		if err != nil {
			t.Fatal(err)
		}
		conn.in <- datagram{data: packet, peer: net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:55000"))}
		response := <-conn.out
		var msg dns.Msg
		if err = msg.Unpack(response.data); err != nil || len(msg.Answer) != 1 {
			t.Fatalf("response: %v %s", err, &msg)
		}
		cancel()
		if err = <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("shutdown: %v", err)
		}
		select {
		case <-conn.done:
		default:
			t.Fatal("UDP not closed")
		}
	})
}

func TestServeTCPPersistentFraming(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, zone, _ := fixtureServer(t, false)
		server := New(Config{Limits: noLimits})
		if err := server.Publish(zone); err != nil {
			t.Fatal(err)
		}
		listener := newMemoryListener()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- server.Serve(ctx, nil, listener, NetworkOptions{}) }()
		client, backend := net.Pipe()
		defer func() {
			if err := client.Close(); err != nil {
				t.Error(err)
			}
		}()
		listener.in <- addressedConn{Conn: backend}
		connection := &dns.Conn{Conn: client}
		for i := range 2 {
			q := question("www.example.test.", dns.TypeA, true)
			if err := connection.WriteMsg(q); err != nil {
				t.Fatal(err)
			}
			answer, err := connection.ReadMsg()
			if err != nil || len(answer.Answer) != 1 || answer.Id != q.Id {
				t.Fatalf("request %d: %v", i, err)
			}
		}
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	})
}

func TestTCPWriteDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer func() {
			if err := client.Close(); err != nil {
				t.Error(err)
			}
		}()
		defer func() {
			if err := server.Close(); err != nil {
				t.Error(err)
			}
		}()
		owner := newBoundedListener(newMemoryListener(), networkDefaults(NetworkOptions{WriteTimeout: time.Second}), new(slots))
		conn := &deadlineConn{Conn: server, owner: owner, expires: time.Now().Add(time.Minute)}
		done := make(chan error, 1)
		go func() { _, err := conn.Write([]byte{1}); done <- err }()
		// A synctest bubble advances to the pending I/O deadline once all
		// goroutines are durably blocked; no real sleeping or load threshold.
		err := <-done
		var timeout net.Error
		if !errors.As(err, &timeout) || !timeout.Timeout() {
			t.Fatalf("write timeout: %v", err)
		}
	})
}

func TestTCPConnectionLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		listener := newMemoryListener()
		server := New(Config{Limits: Limits{Connections: 1}})
		bounded := newBoundedListener(listener, networkDefaults(NetworkOptions{}), &server.connections)
		client1, backend1 := net.Pipe()
		client2, backend2 := net.Pipe()
		defer func() {
			if err := client1.Close(); err != nil {
				t.Error(err)
			}
		}()
		defer func() {
			if err := client2.Close(); err != nil {
				t.Error(err)
			}
		}()
		listener.in <- addressedConn{Conn: backend1}
		accepted, err := bounded.Accept()
		if err != nil {
			t.Fatal(err)
		}
		listener.in <- addressedConn{Conn: backend2}
		done := make(chan error, 1)
		go func() { _, acceptErr := bounded.Accept(); done <- acceptErr }()
		var buffer [1]byte
		if _, err = client2.Read(buffer[:]); !errors.Is(err, io.EOF) {
			t.Fatalf("limit: %v", err)
		}
		if stats := server.Stats().Limited; stats != (LimitStats{Connections: 1}) {
			t.Fatalf("%+v", stats)
		}
		// A new limit applies to a running listener.
		server.SetLimits(Limits{ConnectionsPerPrefix: 1})
		client3, backend3 := net.Pipe()
		defer func() { _ = client3.Close() }()
		listener.in <- addressedConn{Conn: backend3}
		if _, err = client3.Read(buffer[:]); !errors.Is(err, io.EOF) || server.Stats().Limited.ConnectionsPerPrefix != 1 {
			t.Fatalf("limit per prefix: %v", err)
		}
		if err = accepted.Close(); err != nil {
			t.Fatal(err)
		}
		if err = bounded.Close(); err != nil {
			t.Fatal(err)
		}
		if err = <-done; !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	})
}

type failingSocket struct {
	*memoryPacketConn
	addr     net.Addr
	deadline chan time.Time
}

var errSocketClose = errors.New("socket close failure")

func (f *failingSocket) LocalAddr() net.Addr                { return f.addr }
func (f *failingSocket) Close() error                       { return errors.Join(errSocketClose, f.memoryPacketConn.Close()) }
func (f *failingSocket) SetWriteDeadline(d time.Time) error { f.deadline <- d; return nil }

func TestListenerPolicy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, z, _ := fixtureServer(t, false)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		for _, addr := range []string{"0.0.0.0:53", "192.0.2.1:853"} {
			f := &failingSocket{memoryPacketConn: newMemoryPacketConn(), addr: net.UDPAddrFromAddrPort(netip.MustParseAddrPort(addr))}
			err := s.Serve(ctx, f, nil, NetworkOptions{})
			if !errors.Is(err, errSocketClose) || errors.Is(err, context.Canceled) {
				t.Error(addr, err)
			}
		}
		if err := s.ServeTLS(ctx, newMemoryListener(), &tls.Config{}, NetworkOptions{}); errors.Is(err, context.Canceled) {
			t.Error("DoT on port 53")
		}
		f := &failingSocket{memoryPacketConn: newMemoryPacketConn(), addr: newMemoryPacketConn().LocalAddr(), deadline: make(chan time.Time, 1)}
		ctx, cancel = context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- s.Serve(ctx, f, nil, NetworkOptions{}) }()
		raw, _ := question(z.origin, dns.TypeA, false).Pack()
		f.in <- datagram{data: raw, peer: f.addr}
		if d := <-f.deadline; !d.Equal(time.Now().Add(2 * time.Second)) {
			t.Error(d)
		}
		cancel()
		if err := <-done; !errors.Is(err, errSocketClose) || !errors.Is(err, context.Canceled) {
			t.Error(err)
		}
	})
}

func TestWildcardSource(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux loopback aliases")
	}
	for i, addr := range []string{"127.0.0.1", "127.0.0.2", "::1", "127.0.0.2"} {
		network, bind := "udp4", "0.0.0.0:0"
		if addr == "::1" {
			network, bind = "udp6", "[::]:0"
		}
		if i == 3 {
			network, bind = "udp", ":0"
		}
		c, err := net.ListenPacket(network, bind)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		s, _, _ := fixtureServer(t, false)
		done := make(chan error, 1)
		go func() { done <- s.Serve(ctx, c, nil, NetworkOptions{UDPWorkers: 2}) }()
		target := netip.AddrPortFrom(netip.MustParseAddr(addr), socketAddress(c.LocalAddr()).Port())
		client := dns.Client{Net: network, Timeout: time.Second}
		m, _, err := client.ExchangeContext(ctx, question("www.example.test.", dns.TypeA, false), target.String())
		cancel()
		if e := <-done; !errors.Is(e, context.Canceled) {
			t.Error(e)
		}
		if err != nil || len(m.Answer) != 1 {
			t.Error(addr, err)
		}
	}
}

type failingListener struct{ *memoryListener }

func (l failingListener) Close() error { return errors.Join(l.memoryListener.Close(), errSocketClose) }

type failingConn struct {
	addressedConn
	failure error
}

func (c failingConn) Close() error { return errors.Join(c.Conn.Close(), c.failure) }

func TestCloseAllCauses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _, _ := fixtureServer(t, false)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		listener := failingListener{newMemoryListener()}
		client, backend := net.Pipe()
		defer func() {
			if err := client.Close(); err != nil {
				t.Error(err)
			}
		}()
		failure := errors.New("connection close failure")
		listener.in <- failingConn{addressedConn{backend}, failure}
		done := make(chan error, 1)
		go func() { done <- s.Serve(ctx, nil, listener, NetworkOptions{}) }()
		synctest.Wait()
		cancel()
		err := <-done
		for _, target := range []error{failure, errSocketClose, context.Canceled} {
			if !errors.Is(err, target) {
				t.Error(target, err)
			}
		}
	})
}
