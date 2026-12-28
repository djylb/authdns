package encrypted

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/djylb/authdns"
	"github.com/djylb/authdns/transfer"
	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

// QUICOptions limits accepted connections, concurrent streams per connection,
// and stream lifetime. Defaults are 256 connections, 32 streams and 10 seconds.
// Negative values are an error.
type QUICOptions struct {
	Connections int
	Streams     int64
	Timeout     time.Duration
	Transfers   *transfer.Handler
	// Updates supplies local keys for ordinary queries only.
	Updates *authdns.UpdateHandler
}

// ServeQUIC accepts DNS over QUIC without early data. It closes the socket on
// return. A connection may carry concurrent, independent request streams.
func ServeQUIC(ctx context.Context, server *authdns.Server, conn net.PacketConn, config *tls.Config, options QUICOptions) (result error) {
	if conn == nil {
		return authdns.ErrConfig
	}
	defer func() {
		if e := conn.Close(); e != nil && !errors.Is(e, net.ErrClosed) {
			result = errors.Join(result, e)
		}
	}()
	if config == nil || server == nil || options.Connections < 0 || options.Streams < 0 || options.Timeout < 0 {
		return authdns.ErrConfig
	}
	addr, err := netip.ParseAddrPort(conn.LocalAddr().String())
	if err != nil || addr.Port() == 53 {
		return authdns.ErrConfig
	}
	if options.Connections == 0 {
		options.Connections = 256
	}
	if options.Streams == 0 {
		options.Streams = 32
	}
	if options.Timeout == 0 {
		options.Timeout = 10 * time.Second
	}
	cfg := config.Clone()
	cfg.MinVersion = tls.VersionTLS13
	cfg.NextProtos = []string{"doq"}
	listener, err := quic.Listen(conn, cfg, &quic.Config{MaxIncomingStreams: options.Streams, MaxIncomingUniStreams: -1})
	if err != nil {
		return err
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	defer func() {
		if e := listener.Close(); e != nil && !errors.Is(e, net.ErrClosed) {
			result = errors.Join(result, e)
		}
	}()
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	slots := make(chan struct{}, options.Connections)
	for {
		c, acceptErr := listener.Accept(run)
		if acceptErr != nil {
			return acceptErr
		}
		select {
		case slots <- struct{}{}:
			wg.Go(func() {
				defer func() { <-slots }()
				options.serve(run, server, c)
			})
		default:
			_ = c.CloseWithError(4, "busy")
		}
	}
}

func (o QUICOptions) serve(ctx context.Context, s *authdns.Server, c *quic.Conn) {
	var streams sync.WaitGroup
	defer streams.Wait()
	defer func() { _ = c.CloseWithError(0, "") }()
	for {
		stream, acceptErr := c.AcceptStream(ctx)
		if acceptErr != nil {
			return
		}
		// A QUIC connection can migrate. Pin the peer for each request.
		peer, err := netip.ParseAddrPort(c.RemoteAddr().String())
		if err != nil {
			return
		}
		streams.Go(func() {
			if err := o.exchange(ctx, s, stream, peer.Addr().Unmap()); err != nil {
				stream.CancelRead(3)
				stream.CancelWrite(3)
				if errors.Is(err, authdns.ErrPacket) {
					_ = c.CloseWithError(2, "invalid DNS stream")
				}
				return
			}
			if err := stream.Close(); err != nil {
				stream.CancelWrite(1)
			}
		})
	}
}

func (o QUICOptions) exchange(parent context.Context, s *authdns.Server, stream *quic.Stream, peer netip.Addr) error {
	ctx, cancel := context.WithTimeout(parent, o.Timeout)
	defer cancel()
	go func() {
		select {
		case <-stream.Context().Done():
			cancel()
		case <-ctx.Done():
		}
	}()
	deadline, _ := ctx.Deadline()
	if err := stream.SetDeadline(deadline); err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(stream, dns.MaxMsgSize+3))
	if err != nil {
		return err
	}
	if len(data) < 14 || int(binary.BigEndian.Uint16(data)) != len(data)-2 || binary.BigEndian.Uint16(data[2:]) != 0 {
		return authdns.ErrPacket
	}
	packet := data[2:]
	var msg dns.Msg
	if msg.Unpack(packet) != nil || len(msg.Question) > 1 || msg.Response {
		return authdns.ErrPacket
	}
	if opt := msg.IsEdns0(); opt != nil {
		for _, item := range opt.Option {
			if item.Option() == dns.EDNS0TCPKEEPALIVE {
				return authdns.ErrPacket
			}
		}
	}
	send := func(reply []byte) error {
		frame := make([]byte, 2, len(reply)+2)
		binary.BigEndian.PutUint16(frame, uint16(len(reply)))
		frame = append(frame, reply...)
		_, writeErr := stream.Write(frame)
		return writeErr
	}
	client := authdns.Client{Address: peer, Transport: authdns.DoQ}
	options := authdns.NetworkOptions{Transfers: o.Transfers, ServiceTimeout: o.Timeout}
	if o.Transfers != nil {
		if handled, serviceErr := s.ServeStreamService(ctx, packet, client, options, send); handled || serviceErr != nil {
			return serviceErr
		}
	}
	if o.Updates != nil {
		options.Updates = o.Updates
	}
	reply, err := s.AppendReplyWithOptions(ctx, nil, packet, client, options)
	if err != nil {
		return err
	}
	return send(reply)
}
