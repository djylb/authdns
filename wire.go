package authdns

import (
	"context"
	"encoding/binary"

	"github.com/djylb/authdns/internal/rrcheck"
	"github.com/miekg/dns"
)

// AppendReply appends a DNS response to dst, preserving its prefix. dst and packet may overlap. The returned
// slice owns only caller memory or a newly allocated buffer, never a zone's data.
// Errors indicate that the packet should be dropped. A preallocated buffer can
// make the common unsigned static A/AAAA no-EDNS path allocation-free.
func (s *Server) AppendReply(ctx context.Context, dst, packet []byte, client Client) ([]byte, error) {
	s.stats.queries.Add(1)
	if err := ctx.Err(); err != nil {
		return dst, err
	}
	if client.Transport > DoQ || len(packet) < 12 || len(packet) > dns.MaxMsgSize || packet[2]&0x80 != 0 || binary.BigEndian.Uint16(packet[4:6]) > 1 {
		s.stats.malformed.Add(1)
		return dst, ErrPacket
	}
	now := s.clock.Now()
	start := len(dst)
	view := s.view.Load()
	if !client.Transport.IsStream() && s.budget.enabled.Load() {
		admitted, window := s.budget.admit(client.Address, now, true)
		switch admitted {
		case verdictPass:
			defer func() { s.budget.finish(window, len(dst)-start) }()
		case verdictTruncate:
			view = nil
		case verdictDrop:
			return dst, ErrLimited
		}
	}
	rated := view != nil && !client.Transport.IsStream() && s.rrl.enabled.Load()
	if view != nil && !s.fastOff && client.Transport != DoQ && !rated {
		if out, ok := fastReply(view, dst, packet); ok {
			dst = out
			s.stats.fast.Add(1)
			s.stats.responses.Add(1)
			if s.wire != nil {
				s.reportWire(client, dst[start:])
			}
			if s.metrics != nil {
				s.report(now, client, len(dst)-start, nil)
			}
			return dst, nil
		}
	}
	request := new(dns.Msg)
	valid := rrcheck.ValidSubnetWire(packet)
	if err := request.Unpack(packet); err != nil && valid {
		s.stats.malformed.Add(1)
		return dst, ErrPacket
	}
	response, match := s.answerWire(ctx, view, request, client, now, valid)
	if rated && !s.rrl.allow(now, view, client.Address, response, match) {
		return dst, ErrLimited
	}
	limit := dns.MaxMsgSize
	if !client.Transport.IsStream() {
		limit = dns.MinMsgSize
		if opt := request.IsEdns0(); opt != nil {
			limit = udpLimit(opt)
		}
	}
	if limit < dns.MaxMsgSize && response.Len() > limit {
		dropOptional(response)
		if response.Len() > limit {
			truncate(response)
		}
	}
	packed, err := response.PackBuffer(dst[start:cap(dst)])
	if err != nil {
		return dst, err
	}
	if len(packed) > limit {
		truncate(response)
		packed, err = response.Pack()
		if err != nil || len(packed) > limit {
			return dst, ErrPacket
		}
	}
	// PackBuffer may use the provided backing array or allocate its own. append
	// handles both and is safe even when source and destination overlap.
	dst = append(dst[:start], packed...)
	s.observe(response, match)
	if s.wire != nil {
		s.reportWire(client, dst[start:])
	}
	if s.metrics != nil || s.observer != nil {
		s.report(now, client, len(dst)-start, response)
	}
	return dst, nil
}

func truncate(message *dns.Msg) {
	option := message.IsEdns0()
	message.Truncated = true
	message.Answer, message.Ns, message.Extra = nil, nil, nil
	if option != nil {
		message.Extra = []dns.RR{option}
	}
}

func dropOptional(m *dns.Msg) {
	var cut string
	if !m.Authoritative && len(m.Ns) > 0 && m.Ns[0].Header().Rrtype == dns.TypeNS {
		cut = m.Ns[0].Header().Name
	}
	keep := m.Extra[:0]
	for _, record := range m.Extra {
		if record.Header().Rrtype == dns.TypeOPT || cut != "" && dns.IsSubDomain(cut, record.Header().Name) {
			keep = append(keep, record)
		}
	}
	m.Extra = keep
}
