package authdns

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/djylb/authdns/internal/rrcheck"
	"github.com/djylb/authdns/transfer"

	"github.com/miekg/dns"
)

// NetworkOptions bounds listeners independently of DNS query semantics. Zero
// values select 4 UDP workers, 256 TCP connections (32 per source prefix),
// 128 requests per TCP connection, 2-second reads/writes and a 2-minute lifetime.
// Transfers are disabled unless an explicit transfer.Handler is supplied.
type NetworkOptions struct {
	secure             Transport
	Transfers          *transfer.Handler
	Updates            *UpdateHandler
	OnError            func(error)
	ReadTimeout        time.Duration
	WriteTimeout       time.Duration
	ConnectionLifetime time.Duration
	UDPWorkers         int
	MaxTCPConnections  int
	MaxTCPPerPrefix    int
	MaxTCPQueries      int
}

func networkDefaults(options NetworkOptions) NetworkOptions {
	if options.secure == UDP {
		options.secure = TCP
	}
	if options.UDPWorkers <= 0 {
		options.UDPWorkers = 4
	}
	if options.MaxTCPConnections <= 0 {
		options.MaxTCPConnections = 256
	}
	if options.MaxTCPPerPrefix <= 0 {
		options.MaxTCPPerPrefix = 32
	}
	if options.MaxTCPQueries <= 0 {
		options.MaxTCPQueries = 128
	}
	if options.ReadTimeout <= 0 {
		options.ReadTimeout = 2 * time.Second
	}
	if options.WriteTimeout <= 0 {
		options.WriteTimeout = 2 * time.Second
	}
	if options.ConnectionLifetime <= 0 {
		options.ConnectionLifetime = 2 * time.Minute
	}
	return options
}

// ListenAndServe binds a matching TCP/UDP address and serves until cancellation.
// Use an explicit interface address in a hosting application. Port zero selects
// one ephemeral port shared by both transports. Serve accepts injected sockets.
func (s *Server) ListenAndServe(ctx context.Context, address string, options NetworkOptions) error {
	var config net.ListenConfig
	tcp, err := config.Listen(ctx, "tcp", address)
	if err != nil {
		return err
	}
	udp, err := config.ListenPacket(ctx, "udp", tcp.Addr().String())
	if err != nil {
		return errors.Join(err, tcp.Close())
	}
	return s.Serve(ctx, udp, tcp, options)
}

// Serve takes ownership of its non-nil sockets and closes them before returning.
// UDP uses a fixed number of workers and the raw AppendReply path. TCP framing
// and TSIG use the mature DNS library, with bounded connections and explicit
// write deadlines added here. Network kernel deadlines and mature TSIG checking
// use wall time; pure engine policies use the configured injectable Clock.
func (s *Server) Serve(ctx context.Context, udp net.PacketConn, tcp net.Listener, options NetworkOptions) error {
	if udp == nil && tcp == nil {
		return fmt.Errorf("%w: at least one socket is required", ErrConfig)
	}
	var setup error
	if options.Updates != nil && options.Updates.server != s {
		setup = fmt.Errorf("%w: update server", ErrConfig)
	}
	if tcp != nil {
		port := socketAddress(tcp.Addr()).Port()
		if options.secure == DoT && port == 53 || options.secure != DoT && port == 853 {
			setup = fmt.Errorf("%w: reserved TCP port", ErrConfig)
		}
	}
	if setup == nil && udp != nil {
		socket, err := packetSocket(udp)
		if err != nil {
			setup = err
		} else {
			udp = socket
		}
	}
	if setup != nil {
		if udp != nil {
			setup = errors.Join(setup, udp.Close())
		}
		if tcp != nil {
			setup = errors.Join(setup, tcp.Close())
		}
		return setup
	}
	options = networkDefaults(options)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	failures := make(chan error, 1)
	var workers sync.WaitGroup
	var tcpServer *dns.Server
	var tcpDone chan error
	var listener *boundedListener
	if tcp != nil {
		listener = newBoundedListener(tcp, options)
		tcpServer = &dns.Server{
			Listener: listener, ReadTimeout: options.ReadTimeout,
			IdleTimeout:   func() time.Duration { return options.ReadTimeout },
			MaxTCPQueries: options.MaxTCPQueries,
		}
		normal := dns.HandlerFunc(func(writer dns.ResponseWriter, request *dns.Msg) {
			s.serveMessage(runCtx, writer, request, options)
		})
		tcpServer.Handler = normal
		if options.Transfers != nil {
			if err := options.Transfers.Bind(runCtx, tcpServer, normal); err != nil {
				if udp != nil {
					err = errors.Join(err, udp.Close())
				}
				return errors.Join(err, listener.Close())
			}
		}
		if options.Updates != nil {
			if err := options.Updates.bind(runCtx, tcpServer, options.OnError); err != nil {
				if udp != nil {
					err = errors.Join(err, udp.Close())
				}
				return errors.Join(err, listener.Close())
			}
		}
		tcpServer.DecorateReader = func(r dns.Reader) dns.Reader { return updateReader{r} }
		accept := tcpServer.MsgAcceptFunc
		if accept == nil {
			accept = dns.DefaultMsgAcceptFunc
		}
		tcpServer.MsgAcceptFunc = func(h dns.Header) dns.MsgAcceptAction {
			if h.Bits&0xf800 == 0 && h.Qdcount == 0 && h.Ancount == 0 && h.Nscount == 0 && h.Arcount == 1 {
				return dns.MsgAccept
			}
			return accept(h)
		}
		started := make(chan struct{})
		tcpServer.NotifyStartedFunc = func() { close(started) }
		tcpDone = make(chan error, 1)
		go func() { tcpDone <- tcpServer.ActivateAndServe() }()
		select {
		case <-started:
		case err := <-tcpDone:
			if udp != nil {
				err = errors.Join(err, udp.Close())
			}
			return errors.Join(err, listener.Close())
		}
	}
	if udp != nil {
		for range options.UDPWorkers {
			workers.Go(func() {
				if err := s.servePackets(runCtx, udp, options); err != nil {
					select {
					case failures <- err:
					default:
					}
				}
			})
		}
	}
	var result error
	tcpFinished := false
	select {
	case <-ctx.Done():
		result = ctx.Err()
	case result = <-failures:
	case result = <-tcpDone:
		tcpFinished = true
	}
	cancel()
	if udp != nil {
		result = joinClose(result, udp.Close())
	}
	if tcpServer != nil && !tcpFinished {
		result = joinClose(result, listener.Close())
		result = joinClose(result, tcpServer.ShutdownContext(context.WithoutCancel(ctx)))
		if err := <-tcpDone; err != nil && !errors.Is(err, net.ErrClosed) {
			result = errors.Join(result, err)
		}
	}
	workers.Wait()
	return result
}

func joinClose(cause, err error) error {
	if err == nil {
		return cause
	}
	if group, ok := err.(interface{ Unwrap() []error }); ok {
		for _, e := range group.Unwrap() {
			cause = joinClose(cause, e)
		}
		return cause
	}
	if errors.Is(err, net.ErrClosed) {
		return cause
	}
	return errors.Join(cause, err)
}

func (s *Server) servePackets(ctx context.Context, conn net.PacketConn, options NetworkOptions) error {
	packet := make([]byte, dns.MaxMsgSize)
	buffer := make([]byte, 0, 1232)
	for {
		n, peer, err := conn.ReadFrom(packet)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		client := Client{Address: peerAddress(peer)}
		buffer, err = s.packetReply(ctx, buffer[:0], packet[:n], client, options)
		if err != nil {
			continue
		}
		if err = conn.SetWriteDeadline(time.Now().Add(options.WriteTimeout)); err == nil {
			_, err = conn.WriteTo(buffer, peer)
		}
		if err != nil && options.OnError != nil {
			options.OnError(err)
		}
	}
}

func (s *Server) packetReply(ctx context.Context, buffer, packet []byte, client Client, options NetworkOptions) ([]byte, error) {
	var special func(context.Context, []byte, netip.Addr) ([]byte, error)
	transfers := options.Transfers
	if len(packet) >= 12 && options.Updates != nil && (packet[2]>>3)&15 == dns.OpcodeUpdate {
		special = options.Updates.Packet
	} else if len(packet) >= 12 && transfers != nil {
		if (packet[2]>>3)&15 == dns.OpcodeNotify {
			special = transfers.NotifyPacket
		} else if (packet[2]>>3)&15 == dns.OpcodeQuery && isTransferQuery(packet) {
			special = transfers.IXFRPacket
		}
	}
	if special != nil {
		second := s.clock.Now().Unix()
		if s.budget != nil && !s.budget.take(client.Address, second) {
			return buffer, ErrLimited
		}
		reply, err := special(ctx, packet, client.Address)
		if s.budget != nil {
			s.budget.finish(second, len(reply))
		}
		if err != nil {
			return buffer, err
		}
		return append(buffer, reply...), nil
	}
	return s.AppendReply(ctx, buffer, packet, client)
}

func isTransferQuery(packet []byte) bool {
	_, offset, err := dns.UnpackDomainName(packet, 12)
	return err == nil && offset+4 <= len(packet) && packet[offset] == 0 && (uint16(packet[offset+1]) == dns.TypeIXFR || uint16(packet[offset+1]) == dns.TypeAXFR)
}

func (s *Server) serveMessage(ctx context.Context, writer dns.ResponseWriter, request *dns.Msg, options NetworkOptions) {
	onError := options.OnError
	s.stats.queries.Add(1)
	client := Client{Address: peerAddress(writer.RemoteAddr()), Transport: options.secure}
	now := s.clock.Now()
	a, ok := writer.RemoteAddr().(*updateAddr)
	response, match := s.answerWire(ctx, s.view.Load(), request, client, now, !ok || rrcheck.ValidSubnetWire(a.packet))
	if err := writer.WriteMsg(response); err != nil {
		if onError != nil {
			onError(err)
		}
		return
	}
	s.observe(response, match)
	if s.wire != nil {
		if raw, err := response.Pack(); err == nil {
			s.reportWire(client, raw)
		}
	}
	if s.metrics != nil || s.observer != nil {
		s.report(now, client, response.Len(), response)
	}
}

func peerAddress(address net.Addr) netip.Addr {
	switch value := address.(type) {
	case *net.UDPAddr:
		return value.AddrPort().Addr().Unmap()
	case *net.TCPAddr:
		return value.AddrPort().Addr().Unmap()
	}
	host, _, err := net.SplitHostPort(address.String())
	if err != nil {
		return netip.Addr{}
	}
	parsed, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return parsed.Unmap()
}

type boundedListener struct {
	net.Listener

	options  NetworkOptions
	mu       sync.Mutex
	conns    map[*deadlineConn]netip.Prefix
	prefixes map[netip.Prefix]int
	closed   bool
}

func newBoundedListener(listener net.Listener, options NetworkOptions) *boundedListener {
	return &boundedListener{Listener: listener, options: options, conns: make(map[*deadlineConn]netip.Prefix), prefixes: make(map[netip.Prefix]int)}
}

func (l *boundedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		address := peerAddress(conn.RemoteAddr())
		prefix := sourcePrefix(address)
		l.mu.Lock()
		if l.closed || len(l.conns) >= l.options.MaxTCPConnections || !address.IsValid() || l.prefixes[prefix] >= l.options.MaxTCPPerPrefix {
			l.mu.Unlock()
			_ = conn.Close()
			continue
		}
		now := time.Now()
		wrapped := &deadlineConn{Conn: conn, owner: l, expires: now.Add(l.options.ConnectionLifetime)}
		if l.options.secure == DoT {
			// A TLS read can write handshake data before the first DNS frame.
			if err = conn.SetDeadline(now.Add(min(l.options.ReadTimeout, l.options.ConnectionLifetime))); err != nil {
				l.mu.Unlock()
				_ = conn.Close()
				continue
			}
		}
		l.conns[wrapped] = prefix
		l.prefixes[prefix]++
		l.mu.Unlock()
		return wrapped, nil
	}
}

func (l *boundedListener) Close() error {
	l.mu.Lock()
	l.closed = true
	conns := make([]*deadlineConn, 0, len(l.conns))
	for conn := range l.conns {
		conns = append(conns, conn)
	}
	l.mu.Unlock()
	err := l.Listener.Close()
	for _, conn := range conns {
		err = errors.Join(err, conn.Close())
	}
	return err
}

type deadlineConn struct {
	update atomic.Pointer[updateAddr]
	net.Conn
	owner    *boundedListener
	expires  time.Time
	once     sync.Once
	closeErr error
}

func (c *deadlineConn) SetReadDeadline(deadline time.Time) error {
	if deadline.IsZero() || deadline.After(c.expires) {
		deadline = c.expires
	}
	return c.Conn.SetReadDeadline(deadline)
}

func (c *deadlineConn) Write(packet []byte) (int, error) {
	deadline := time.Now().Add(c.owner.options.WriteTimeout)
	if deadline.After(c.expires) {
		deadline = c.expires
	}
	if err := c.SetWriteDeadline(deadline); err != nil {
		return 0, err
	}
	return c.Conn.Write(packet)
}

func (c *deadlineConn) Close() error {
	c.once.Do(func() {
		c.closeErr = c.Conn.Close()
		c.owner.mu.Lock()
		prefix := c.owner.conns[c]
		delete(c.owner.conns, c)
		c.owner.prefixes[prefix]--
		if c.owner.prefixes[prefix] == 0 {
			delete(c.owner.prefixes, prefix)
		}
		c.owner.mu.Unlock()
	})
	return c.closeErr
}

// ServeTLS serves DNS over TLS with the same deadlines, transfer permissions
// and connection budgets as Serve. It takes ownership of the listener.
// Port 53 is reserved for plaintext. Custom listeners with opaque addresses
// must enforce the same restriction before calling ServeTLS.
func (s *Server) ServeTLS(ctx context.Context, listener net.Listener, config *tls.Config, options NetworkOptions) error {
	if listener == nil {
		return ErrConfig
	}
	if config == nil {
		return errors.Join(ErrConfig, listener.Close())
	}
	cfg := config.Clone()
	cfg.MinVersion = max(cfg.MinVersion, tls.VersionTLS12)
	cfg.NextProtos = []string{"dot"}
	options.secure = DoT
	return s.Serve(ctx, nil, tls.NewListener(listener, cfg), options)
}
