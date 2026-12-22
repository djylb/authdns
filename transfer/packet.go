package transfer

import (
	"context"
	"net"
	"net/netip"

	"github.com/djylb/authdns/internal/tsig"
	"github.com/miekg/dns"
)

// NotifyPacket handles one bounded UDP NOTIFY in a caller-owned packet loop.
// It verifies the original wire bytes with the mature TSIG implementation before
// entering the same authorization and callback path as Bind. Authentication errors
// produce protocol replies within the negotiated datagram budget. This method never handles queries, transfers or RFC 2136 UPDATE.
func (h *Handler) NotifyPacket(ctx context.Context, raw []byte, peer netip.Addr) ([]byte, error) {
	return h.packet(ctx, raw, peer, true, false, nil)
}

// IXFRPacket handles one authenticated UDP IXFR and returns the current SOA.
// A secondary with an older serial can then request the full transfer over TCP.
// It also authenticates UDP AXFR requests before refusing them.
// It shares authorization, bounds and TSIG behavior with NotifyPacket.
func (h *Handler) IXFRPacket(ctx context.Context, raw []byte, peer netip.Addr) ([]byte, error) {
	return h.packet(ctx, raw, peer, false, false, nil)
}

// Stream verifies an AXFR or IXFR request and emits each response with a
// chained TSIG. The caller provides framing, deadlines and stream cancellation.
func (h *Handler) Stream(ctx context.Context, raw []byte, peer netip.Addr, send func([]byte) error) error {
	if send == nil {
		return ErrConfig
	}
	_, err := h.packet(ctx, raw, peer, false, false, send)
	return err
}

func (h *Handler) packet(ctx context.Context, raw []byte, peer netip.Addr, notify bool, pad bool, send func([]byte) error) ([]byte, error) {
	if !h.config.Enabled || ctx == nil || !peer.IsValid() || peer.Zone() != "" || len(raw) < 12 || len(raw) > dns.MaxMsgSize {
		return nil, ErrConfig
	}
	request := new(dns.Msg)
	if err := request.Unpack(raw); err != nil {
		return nil, err
	}
	if request.Response || len(request.Question) != 1 {
		return nil, ErrResponse
	}
	if notify && request.Opcode != dns.OpcodeNotify || !notify && (request.Opcode != dns.OpcodeQuery || request.Question[0].Qtype != dns.TypeIXFR && request.Question[0].Qtype != dns.TypeAXFR) {
		return nil, ErrResponse
	}
	sig := request.IsTsig()
	if sig == nil {
		return nil, ErrResponse
	}
	key, failure := tsig.Check(request, raw, nil, h.config.Secrets, h.config.Algorithm, h.config.Clock.Now())
	writer := &packetWriter{peer: net.UDPAddrFromAddrPort(netip.AddrPortFrom(peer.Unmap(), 0)), secret: h.config.Secrets[key], requestMAC: sig.MAC, limit: tsig.Limit(request), pad: pad}
	if send != nil {
		writer.send = send
		writer.limit = h.config.Limits.MessageBytes
		writer.peer = net.TCPAddrFromAddrPort(netip.AddrPortFrom(peer.Unmap(), 0))
	}
	if failure != nil {
		if err := writer.WriteMsg(failure); err != nil {
			return nil, err
		}
	} else {
		h.serve(ctx, &boundWriter{ResponseWriter: writer, handler: h}, request)
	}
	if writer.err != nil {
		return nil, writer.err
	}
	if !writer.sent {
		return nil, ErrResponse
	}
	return writer.data, nil
}

type packetWriter struct {
	limit      int
	peer       net.Addr
	send       func([]byte) error
	secret     string
	requestMAC string
	data       []byte
	err        error
	pad        bool
	sent       bool
	timersOnly bool
}

func (w *packetWriter) LocalAddr() net.Addr  { return &net.UDPAddr{} }
func (w *packetWriter) RemoteAddr() net.Addr { return w.peer }
func (w *packetWriter) TsigStatus() error    { return nil }
func (w *packetWriter) Close() error {
	if w.err == nil {
		w.err = ErrResponse
	}
	return nil
}
func (w *packetWriter) Hijack() {}

func (w *packetWriter) TsigTimersOnly(value bool) { w.timersOnly = value }

func (w *packetWriter) addPadding(message *dns.Msg) {
	sig := message.IsTsig()
	if !w.pad || sig == nil {
		return
	}
	opt := message.IsEdns0()
	if opt == nil {
		if message.Len()+tsig.Size(sig.Algorithm)+11+4 > w.limit {
			return
		}
		opt = &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
		opt.SetUDPSize(1232)
		message.Extra = append(message.Extra[:len(message.Extra)-1], opt, sig)
	}
	n := message.Len() + tsig.Size(sig.Algorithm) + 4
	padding := (468 - n%468) % 468
	if n+padding <= w.limit {
		opt.Option = append(opt.Option, &dns.EDNS0_PADDING{Padding: make([]byte, padding)})
	}
}

func (w *packetWriter) WriteMsg(message *dns.Msg) error {
	if sig := message.IsTsig(); w.send != nil && sig != nil {
		if w.pad && message.Rcode != dns.RcodeSuccess {
			w.addPadding(message)
		}
		if message.Len()+tsig.Size(sig.Algorithm) > w.limit {
			w.err = ErrLimit
			return w.err
		}
	}
	raw, mac, err := tsig.Encode(message, w.secret, w.requestMAC, w.timersOnly, w.limit)
	w.requestMAC = mac
	if err != nil {
		w.err = err
		return err
	}
	_, err = w.Write(raw)
	return err
}

func (w *packetWriter) Write(raw []byte) (int, error) {
	w.sent = true
	if w.send != nil {
		w.err = w.send(raw)
		if w.err != nil {
			return 0, w.err
		}
		return len(raw), nil
	}
	if len(raw) > w.limit {
		w.err = ErrLimit
		return 0, w.err
	}
	w.data = append([]byte(nil), raw...)
	return len(raw), nil
}

// StreamDoQ pads each transfer response before computing its chained TSIG.
func (h *Handler) StreamDoQ(ctx context.Context, raw []byte, peer netip.Addr, send func([]byte) error) error {
	if send == nil {
		return ErrConfig
	}
	_, err := h.packet(ctx, raw, peer, false, true, send)
	return err
}
