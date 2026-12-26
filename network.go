package authdns

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/djylb/authdns/internal/deadline"
	"github.com/djylb/authdns/internal/rrcheck"
	"github.com/djylb/authdns/internal/transaction"
	"github.com/djylb/authdns/transfer"
	"github.com/miekg/dns"
)

// NetworkOptions bounds listeners independently of DNS query semantics. Zero
// values select 4 UDP workers, 128 requests per TCP connection, 2-second
// reads/writes, a 2-minute lifetime and a 5-second service timeout. Negative
// values are an error. Limits bounds connections and services.
// Transfers, incoming NOTIFY and updates need an explicit handler. Replace the
// policies of installed handlers with their SetPolicy methods while serving.
type NetworkOptions struct {
	secure    Transport
	Transfers *transfer.Handler
	Updates   UpdateService
	OnError   func(error)
	// ServiceTimeout ends the context of an update, a notification or a transfer
	// request over UDP. Transfers over a stream have transfer.Limits.Duration.
	ServiceTimeout     time.Duration
	ReadTimeout        time.Duration
	WriteTimeout       time.Duration
	ConnectionLifetime time.Duration
	UDPWorkers         int
	MaxTCPQueries      int
}

func networkDefaults(options NetworkOptions) NetworkOptions {
	if options.secure == UDP {
		options.secure = TCP
	}
	if options.UDPWorkers == 0 {
		options.UDPWorkers = 4
	}
	if options.MaxTCPQueries == 0 {
		options.MaxTCPQueries = 128
	}
	if options.ReadTimeout == 0 {
		options.ReadTimeout = 2 * time.Second
	}
	if options.WriteTimeout == 0 {
		options.WriteTimeout = 2 * time.Second
	}
	if options.ConnectionLifetime == 0 {
		options.ConnectionLifetime = 2 * time.Minute
	}
	if options.ServiceTimeout == 0 {
		options.ServiceTimeout = 5 * time.Second
	}
	return options
}

func (o NetworkOptions) valid() bool {
	return min(o.UDPWorkers, o.MaxTCPQueries) >= 0 &&
		min(o.ReadTimeout, o.WriteTimeout, o.ConnectionLifetime, o.ServiceTimeout) >= 0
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
// UDP uses a fixed number of workers and the raw AppendReply path. Updates,
// notifications and transfers run beside these workers in the slots of
// Limits.Services, so that a slow one never delays queries. Serve waits for
// them. A UDP socket bound to a wildcard address must be a *net.UDPConn, so that
// replies can leave from the address that was queried. TCP framing
// uses the mature DNS library, with bounded connections and explicit write
// deadlines added here. Kernel deadlines use wall time. The engine and each
// handler use their configured injectable Clock.
func (s *Server) Serve(ctx context.Context, udp net.PacketConn, tcp net.Listener, options NetworkOptions) error {
	if udp == nil && tcp == nil {
		return fmt.Errorf("%w: at least one socket is required", ErrConfig)
	}
	var setup error
	if tcp != nil {
		port := socketAddress(tcp.Addr()).Port()
		if options.secure == DoT && port == 53 || options.secure != DoT && port == 853 {
			setup = fmt.Errorf("%w: reserved TCP port", ErrConfig)
		}
	}
	if setup == nil && !options.valid() {
		setup = fmt.Errorf("%w: negative network option", ErrConfig)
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
		listener = newBoundedListener(tcp, options, &s.connections)
		tcpServer = &dns.Server{
			Listener: listener, ReadTimeout: options.ReadTimeout,
			IdleTimeout:   func() time.Duration { return options.ReadTimeout },
			MaxTCPQueries: options.MaxTCPQueries,
		}
		tcpServer.Handler = dns.HandlerFunc(func(writer dns.ResponseWriter, request *dns.Msg) {
			s.serveStream(runCtx, writer, request, options)
		})
		tcpServer.DecorateReader = func(r dns.Reader) dns.Reader { return wireReader{r} }
		tcpServer.MsgAcceptFunc = func(h dns.Header) dns.MsgAcceptAction {
			if h.Bits&0xf800 == 0 && h.Qdcount == 0 && h.Ancount == 0 && h.Nscount == 0 && h.Arcount == 1 {
				return dns.MsgAccept
			}
			// The 16-bit frame bounds the message. The service validates
			// transaction records after decoding the ordinary sections.
			if h.Bits&0x8000 == 0 && h.Qdcount == 1 {
				opcode := h.Bits >> 11 & 15
				if options.Updates != nil && opcode == dns.OpcodeUpdate || options.Transfers != nil && opcode == dns.OpcodeNotify {
					return dns.MsgAccept
				}
			}
			return dns.DefaultMsgAcceptFunc(h)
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
				if err := s.servePackets(runCtx, udp, options, &workers); err != nil {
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

func (s *Server) servePackets(ctx context.Context, conn net.PacketConn, options NetworkOptions, group *sync.WaitGroup) error {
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
		if serve, timeout := options.service(packet[:n], client.Transport); serve != nil {
			s.startService(ctx, group, service{serve: serve, timeout: timeout, packet: packet[:n], client: client, send: func(reply []byte) error {
				return options.sendPacket(conn, reply, peer)
			}})
			continue
		}
		buffer, err = s.AppendReply(ctx, buffer[:0], packet[:n], client)
		if err != nil {
			continue
		}
		if err = options.sendPacket(conn, buffer, peer); err != nil && options.OnError != nil {
			options.OnError(err)
		}
	}
}

func (o NetworkOptions) sendPacket(conn net.PacketConn, packet []byte, peer net.Addr) error {
	if err := conn.SetWriteDeadline(time.Now().Add(o.WriteTimeout)); err != nil {
		return err
	}
	_, err := conn.WriteTo(packet, peer)
	return err
}

type serviceFunc func(ctx context.Context, packet []byte, client Client, send func([]byte) error) error

// service is one request that a handler answers instead of the query engine.
type service struct {
	serve   serviceFunc
	send    func([]byte) error
	packet  []byte
	client  Client
	timeout time.Duration
}

// service selects the handler of a request that is not an ordinary query, or
// nil, and its deadline, or zero if the handler has its own. Datagram and stream
// listeners share this dispatch. Responses are never dispatched.
func (o NetworkOptions) service(packet []byte, transport Transport) (serviceFunc, time.Duration) {
	if len(packet) < 12 || packet[2]&0x80 != 0 {
		return nil, 0
	}
	opcode := int(packet[2]>>3) & 15
	switch {
	case o.Updates != nil && opcode == dns.OpcodeUpdate:
		return func(ctx context.Context, packet []byte, client Client, send func([]byte) error) error {
			reply, err := o.Updates.ServeUpdate(ctx, packet, client)
			if err != nil {
				return err
			}
			return send(reply)
		}, o.ServiceTimeout
	case o.Transfers == nil || !transfer.Accepts(packet):
		return nil, 0
	case !transport.IsStream():
		return func(ctx context.Context, packet []byte, client Client, send func([]byte) error) error {
			reply, err := o.Transfers.Packet(ctx, packet, client.Address)
			if err != nil {
				return err
			}
			return send(reply)
		}, o.ServiceTimeout
	}
	stream := func(ctx context.Context, packet []byte, client Client, send func([]byte) error) error {
		if client.Transport == DoQ {
			return o.Transfers.StreamDoQ(ctx, packet, client.Address, send)
		}
		return o.Transfers.Stream(ctx, packet, client.Address, send)
	}
	if opcode == dns.OpcodeNotify {
		return stream, o.ServiceTimeout
	}
	return stream, 0
}

// Only transfers use the QUERY opcode among dispatched services.
func (s *Server) acquireService(packet []byte, address netip.Addr) (slot, bool) {
	return s.services.acquire(address, packet[2]>>3&15 == dns.OpcodeQuery)
}

// startService answers one datagram outside the workers of ordinary queries. A
// datagram over a limit gets no reply: its sender could not authenticate one.
func (s *Server) startService(ctx context.Context, group *sync.WaitGroup, request service) {
	var window uint64
	counted := s.budget.enabled.Load()
	if counted {
		admitted, current := s.budget.admit(request.client.Address, s.clock.Now(), false)
		if admitted != verdictPass {
			return
		}
		window = current
	}
	finish := func(size int) {
		if counted {
			s.budget.finish(window, size)
		}
	}
	token, ok := s.acquireService(request.packet, request.client.Address)
	if !ok {
		finish(0)
		return
	}
	request.packet = slices.Clone(request.packet)
	group.Go(func() {
		defer s.services.release(token)
		size := 0
		defer func() { finish(size) }()
		send := request.send
		request.send = func(reply []byte) error {
			size = len(reply)
			return send(reply)
		}
		_ = s.runService(ctx, request)
	})
}

// runService calls the handler with its deadline. The caller holds a slot.
func (s *Server) runService(ctx context.Context, request service) error {
	if request.timeout > 0 {
		bounded, cancel := deadline.WithTimeout(ctx, s.clock, request.timeout)
		defer cancel()
		ctx = bounded
	}
	request.client.Verified = request.client.Transport.IsStream()
	if s.cookies != nil {
		cookie, code, verified := s.cookies.serviceCookie(request.packet, request.client, s.clock.Now())
		request.client.Verified = request.client.Verified || verified
		if cookie != nil || code != 0 {
			ctx = transaction.WithCookie(ctx, cookie, code)
		}
	}
	return request.serve(ctx, request.packet, request.client, request.send)
}

// ServeStreamService dispatches one bounded stream message to the configured
// update or transfer handler, sharing the server's service slots and cookies.
// It returns false for ordinary queries and packets without a handler. The
// transport supplies the authenticated peer address, framing and write deadline.
// On error it must close the stream.
func (s *Server) ServeStreamService(ctx context.Context, packet []byte, client Client, options NetworkOptions, send func([]byte) error) (bool, error) {
	if !client.Transport.IsStream() || send == nil || !options.valid() {
		return false, ErrConfig
	}
	if len(packet) > dns.MaxMsgSize {
		return false, ErrPacket
	}
	serve, timeout := networkDefaults(options).service(packet, client.Transport)
	if serve == nil {
		return false, nil
	}
	return true, s.runStreamService(ctx, service{serve: serve, timeout: timeout, packet: packet, client: client, send: send})
}

func (s *Server) runStreamService(ctx context.Context, request service) error {
	token, free := s.acquireService(request.packet, request.client.Address)
	if !free {
		return ErrLimited
	}
	defer s.services.release(token)
	return s.runService(ctx, request)
}

// serveStream handles one framed message. Requests with a transaction
// signature are processed from their original bytes.
func (s *Server) serveStream(ctx context.Context, writer dns.ResponseWriter, request *dns.Msg, options NetworkOptions) {
	if addr, ok := writer.RemoteAddr().(*wireAddr); ok {
		if serve, timeout := options.service(addr.packet, options.secure); serve != nil {
			client := Client{Address: peerAddress(addr.Addr), Transport: options.secure}
			err := s.runStreamService(ctx, service{serve: serve, timeout: timeout, packet: addr.packet, client: client, send: func(message []byte) error {
				_, writeErr := writer.Write(message)
				return writeErr
			}})
			if err != nil {
				// A partial transfer must not look complete.
				err = joinClose(err, writer.Close())
				if options.OnError != nil {
					options.OnError(err)
				}
			}
			return
		}
	}
	s.serveMessage(ctx, writer, request, options)
}

func (s *Server) serveMessage(ctx context.Context, writer dns.ResponseWriter, request *dns.Msg, options NetworkOptions) {
	onError := options.OnError
	s.stats.queries.Add(1)
	client := Client{Address: peerAddress(writer.RemoteAddr()), Transport: options.secure}
	now := s.clock.Now()
	a, ok := writer.RemoteAddr().(*wireAddr)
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

	slots   *slots
	options NetworkOptions
	mu      sync.Mutex
	conns   map[*deadlineConn]struct{}
	closed  bool
}

func newBoundedListener(listener net.Listener, options NetworkOptions, connections *slots) *boundedListener {
	return &boundedListener{Listener: listener, slots: connections, options: options, conns: make(map[*deadlineConn]struct{})}
}

func (l *boundedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		token, ok := l.slots.acquire(peerAddress(conn.RemoteAddr()), false)
		if !ok {
			_ = conn.Close()
			continue
		}
		now := time.Now()
		wrapped := &deadlineConn{Conn: conn, owner: l, token: token, expires: now.Add(l.options.ConnectionLifetime)}
		l.mu.Lock()
		l.conns[wrapped] = struct{}{}
		closed := l.closed
		l.mu.Unlock()
		if l.options.secure == DoT {
			// A TLS read can write handshake data before the first DNS frame.
			err = conn.SetDeadline(now.Add(min(l.options.ReadTimeout, l.options.ConnectionLifetime)))
		}
		if closed || err != nil {
			_ = wrapped.Close()
			continue
		}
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

// miekg/dns dispatches TCP frames serially per connection. Keep the original
// bytes of the current frame on that connection so that transaction signatures
// and compression offsets remain intact.
type wireAddr struct {
	net.Addr

	packet []byte
}

type wireReader struct{ dns.Reader }

func (r wireReader) ReadTCP(c net.Conn, timeout time.Duration) ([]byte, error) {
	raw, err := r.Reader.ReadTCP(c, timeout)
	if dc, ok := c.(*deadlineConn); ok {
		var addr *wireAddr
		if err == nil && len(raw) >= 12 {
			addr = &wireAddr{dc.Conn.RemoteAddr(), slices.Clone(raw)}
		}
		dc.frame.Store(addr)
	}
	return raw, err
}

type deadlineConn struct {
	net.Conn

	frame    atomic.Pointer[wireAddr]
	owner    *boundedListener
	token    slot
	expires  time.Time
	once     sync.Once
	closeErr error
}

func (c *deadlineConn) RemoteAddr() net.Addr {
	if addr := c.frame.Load(); addr != nil {
		return addr
	}
	return c.Conn.RemoteAddr()
}

func (c *deadlineConn) SetReadDeadline(until time.Time) error {
	if until.IsZero() || until.After(c.expires) {
		until = c.expires
	}
	return c.Conn.SetReadDeadline(until)
}

func (c *deadlineConn) Write(packet []byte) (int, error) {
	until := time.Now().Add(c.owner.options.WriteTimeout)
	if until.After(c.expires) {
		until = c.expires
	}
	if err := c.SetWriteDeadline(until); err != nil {
		return 0, err
	}
	return c.Conn.Write(packet)
}

func (c *deadlineConn) Close() error {
	c.once.Do(func() {
		c.closeErr = c.Conn.Close()
		c.owner.mu.Lock()
		delete(c.owner.conns, c)
		c.owner.mu.Unlock()
		c.owner.slots.release(c.token)
	})
	return c.closeErr
}

// ServeTLS serves DNS over TLS with the same deadlines and transfer permissions
// as Serve, and shares its Limits. It takes ownership of the listener.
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
