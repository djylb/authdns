package authdns

import (
	"context"
	"encoding/binary"
	"time"

	"github.com/djylb/authdns/internal/rrcheck"
	"github.com/djylb/authdns/internal/transaction"
	"github.com/miekg/dns"
)

// AppendReply appends a DNS response to dst, preserving its prefix. dst and packet may overlap. The returned
// slice owns only caller memory or a newly allocated buffer, never a zone's data.
// Errors indicate that the packet should be dropped. A preallocated buffer can
// make the common unsigned static A/AAAA no-EDNS path allocation-free.
func (s *Server) AppendReply(ctx context.Context, dst, packet []byte, client Client) ([]byte, error) {
	return s.AppendReplyWithOptions(ctx, dst, packet, client, NetworkOptions{})
}

// AppendReplyWithOptions is AppendReply with the listener's TSIG policies.
// It answers ordinary queries only. Use ServeStreamService for services.
func (s *Server) AppendReplyWithOptions(ctx context.Context, dst, packet []byte, client Client, options NetworkOptions) ([]byte, error) {
	return s.appendReply(ctx, dst, packet, client, options, nil)
}

// A stream listener already decoded the request. Keep the original bytes
// alongside it for TSIG verification and subnet validation.
func (s *Server) appendReply(ctx context.Context, dst, packet []byte, client Client, options NetworkOptions, request *dns.Msg) ([]byte, error) {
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
	var rated *catalog // the view when response limiting applies
	if !client.Transport.IsStream() && s.rrl.enabled.Load() {
		rated = view
	}
	if request == nil && view != nil && !s.fastOff && client.Transport != DoQ && rated == nil {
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
	valid := rrcheck.ValidSubnetWire(packet)
	if request == nil {
		request = new(dns.Msg)
		if err := request.Unpack(packet); err != nil && valid {
			s.stats.malformed.Add(1)
			return dst, ErrPacket
		}
	}
	var response *dns.Msg
	var key transaction.Credential
	match := "tsig"
	sig := request.IsTsig()
	var mac string
	if sig != nil {
		mac = sig.MAC
	}
	if sig != nil && request.Opcode == dns.OpcodeQuery && len(request.Answer) == 0 && len(request.Ns) == 0 {
		key, response = options.checkQuery(request, packet, now)
		if response == nil {
			// Only the OPT record belongs to ordinary query evaluation.
			request.Extra = request.Extra[:len(request.Extra)-1]
		}
	}
	if response == nil {
		response, match = s.answerWire(ctx, view, request, client, now, valid)
		if sig != nil && key.Secret != "" {
			response.SetTsig(sig.Hdr.Name, key.Algorithm, sig.Fudge, now.Unix())
		}
	}
	if rated != nil && !s.rrl.allow(now, rated, client.Address, response, match) {
		return dst, ErrLimited
	}
	limit := dns.MaxMsgSize
	if !client.Transport.IsStream() {
		limit = transaction.Limit(request)
	}
	padReply(request, response, client.Transport)
	var packed []byte
	var err error
	if response.IsTsig() != nil {
		if transaction.WireLen(response) > limit {
			dropOptional(response)
		}
		packed, _, err = transaction.Encode(response, key.Secret, mac, false, limit)
	} else {
		packed, err = packReply(response, dst[start:cap(dst)], limit)
	}
	if err != nil {
		return dst, err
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

func (o NetworkOptions) checkQuery(request *dns.Msg, packet []byte, now time.Time) (transaction.Credential, *dns.Msg) {
	var transfers, updates transaction.Source
	if o.Transfers != nil {
		transfers = o.Transfers.QueryKeys()
	}
	if h, ok := o.Updates.(*UpdateHandler); ok {
		updates = h.policy.Load().keys.Source()
	}
	r := transaction.Request{Msg: request}
	_, key, failure := r.Check(packet, now, transfers, updates)
	return key, failure
}

func packReply(response *dns.Msg, buffer []byte, limit int) ([]byte, error) {
	if limit < dns.MaxMsgSize && response.Len() > limit {
		dropOptional(response)
		if response.Len() > limit {
			truncate(response)
		}
	}
	packed, err := response.PackBuffer(buffer)
	if err != nil || len(packed) <= limit {
		return packed, err
	}
	truncate(response)
	packed, err = response.Pack()
	if err != nil || len(packed) > limit {
		return nil, ErrPacket
	}
	return packed, nil
}

func truncate(message *dns.Msg) {
	option, sig := message.IsEdns0(), message.IsTsig()
	message.Truncated = true
	message.Answer, message.Ns, message.Extra = nil, nil, nil
	if option != nil {
		message.Extra = []dns.RR{option}
	}
	if sig != nil {
		message.Extra = append(message.Extra, sig)
	}
}

func dropOptional(m *dns.Msg) {
	var cut string
	if !m.Authoritative && len(m.Ns) > 0 && m.Ns[0].Header().Rrtype == dns.TypeNS {
		cut = m.Ns[0].Header().Name
	}
	keep := m.Extra[:0]
	for _, record := range m.Extra {
		if record.Header().Rrtype == dns.TypeOPT || record.Header().Rrtype == dns.TypeTSIG || cut != "" && dns.IsSubDomain(cut, record.Header().Name) {
			keep = append(keep, record)
		}
	}
	m.Extra = keep
}
