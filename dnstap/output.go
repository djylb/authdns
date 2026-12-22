// Package dnstap sends authoritative response events over Frame Streams.
// Enable explicitly. The stream contains full DNS messages and peer addresses.
package dnstap

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/djylb/authdns"
	tap "github.com/dnstap/golang-dnstap"
	"google.golang.org/protobuf/proto"
)

// Output is a bounded, non-blocking authdns.WireObserver.
type Output struct {
	queue   chan *tap.Dnstap
	dropped atomic.Uint64
}

// New configures queue capacity. Use one Run worker per output.
func New(capacity int) *Output { return &Output{queue: make(chan *tap.Dnstap, max(0, capacity))} }

// Dropped returns the number of responses discarded due to backpressure.
func (o *Output) Dropped() uint64 { return o.dropped.Load() }

// ObserveWire detaches the response before the network buffer is reused.
func (o *Output) ObserveWire(at time.Time, peer netip.Addr, t authdns.Transport, packet []byte) {
	// DOQ is protocol 7 in dnstap.proto, newer than the generated enum.
	protocols := [...]tap.SocketProtocol{tap.SocketProtocol_UDP, tap.SocketProtocol_TCP, tap.SocketProtocol_DOT, tap.SocketProtocol_DOH, 7}
	if int(t) >= len(protocols) {
		o.dropped.Add(1)
		return
	}
	m := &tap.Message{Type: tap.Message_AUTH_RESPONSE.Enum(), SocketProtocol: protocols[t].Enum(), ResponseTimeSec: new(uint64(at.Unix())), ResponseTimeNsec: new(uint32(at.Nanosecond())), ResponseMessage: slices.Clone(packet)}
	if peer.IsValid() {
		peer = peer.Unmap()
		m.QueryAddress = peer.AsSlice()
		m.SocketFamily = tap.SocketFamily_INET.Enum()
		if peer.Is6() {
			m.SocketFamily = tap.SocketFamily_INET6.Enum()
		}
	}
	select {
	case o.queue <- &tap.Dnstap{Type: tap.Dnstap_MESSAGE.Enum(), Message: m}:
	default:
		o.dropped.Add(1)
	}
}

// Run writes protobuf frames to a file or stream. For sockets supply a
// timeout and enable bidirectional negotiation. The caller owns dst.
func (o *Output) Run(ctx context.Context, dst io.Writer, options *tap.WriterOptions) (err error) {
	writer, err := tap.NewWriter(dst, options)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, writer.Close()) }()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case event := <-o.queue:
			if err = write(writer, event); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

func write(writer tap.Writer, event *tap.Dnstap) error {
	frame, err := proto.Marshal(event)
	if err != nil {
		return err
	}
	_, err = writer.WriteFrame(frame)
	return err
}
