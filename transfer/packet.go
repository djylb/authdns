package transfer

import (
	"context"
	"net/netip"

	"github.com/djylb/authdns/internal/dnsname"
	"github.com/djylb/authdns/internal/rrcheck"
	"github.com/djylb/authdns/internal/transaction"
	"github.com/miekg/dns"
)

const paddingBlock = 468

// exchange is the state of one request. The credential it pins outlives any
// policy change until the last response message is signed.
type exchange struct {
	handler    *Handler
	request    *dns.Msg
	send       func([]byte) error
	credential transaction.Credential
	mac        string
	peer       netip.Addr
	// target is the size at which image starts another message, and limit is the
	// largest one the transport accepts.
	target     int
	limit      int
	stream     bool
	pad        bool
	timersOnly bool
}

func (h *Handler) serve(ctx context.Context, raw []byte, peer netip.Addr, x exchange) error {
	h.stats.requests.Add(1)
	request := new(dns.Msg)
	if !peer.IsValid() || len(raw) > dns.MaxMsgSize || !Accepts(raw) {
		return ErrResponse
	}
	if err := request.Unpack(raw); err != nil {
		return err
	}
	if len(request.Question) != 1 {
		return ErrResponse
	}
	x.handler, x.request, x.peer = h, request, peer.Unmap()
	x.limit = transaction.Limit(request)
	x.target = x.limit
	if x.stream {
		x.limit, x.target = dns.MaxMsgSize, h.config.Limits.MessageBytes
	}
	policy := h.policy.Load()
	var key string
	if sig := request.IsTsig(); sig != nil {
		var failure *dns.Msg
		x.mac = sig.MAC
		key, x.credential, failure = transaction.Check(request, raw, policy.keys, h.config.Clock.Now())
		if failure != nil {
			return x.reject(failure)
		}
	} else if !rrcheck.ValidSubnetWire(raw) {
		return x.refuse(dns.RcodeFormatError)
	}
	if code := transaction.EDNS(request); code != 0 {
		return x.refuse(code)
	}
	question := request.Question[0]
	origin, err := dnsname.Canonical(question.Name)
	if err != nil || question.Qclass != dns.ClassINET || !policy.authorized(x.peer, key, origin) {
		return x.refuse(dns.RcodeRefused)
	}
	if request.Opcode == dns.OpcodeNotify {
		return h.notify(ctx, &x, origin)
	}
	return h.transfer(ctx, &x, origin)
}

// reply builds a response that write signs if the request was signed.
func (x *exchange) reply(rcode int) *dns.Msg {
	response := transaction.Reply(x.request, rcode)
	if sig := x.request.IsTsig(); sig != nil {
		response.SetTsig(sig.Hdr.Name, x.credential.Algorithm, 300, x.handler.config.Clock.Now().Unix())
	}
	return response
}

func (x *exchange) refuse(rcode int) error { return x.reject(x.reply(rcode)) }

func (x *exchange) reject(response *dns.Msg) error {
	x.handler.stats.refused.Add(1)
	if x.pad {
		x.addPadding(response)
	}
	if err := x.write(response); err != nil {
		x.handler.stats.failed.Add(1)
		return err
	}
	return nil
}

func (x *exchange) write(message *dns.Msg) error {
	if x.stream && message.Len()+x.credential.MACSize() > x.limit {
		return exceeded("message size")
	}
	raw, mac, err := transaction.Encode(message, x.credential.Secret, x.mac, x.timersOnly, x.limit)
	if err != nil {
		return err
	}
	x.mac = mac
	return x.send(raw)
}

// room returns the space for records in a message without a question.
func (x *exchange) room() int {
	size := 12 + x.credential.MACSize()
	if sig := x.reply(dns.RcodeSuccess).IsTsig(); sig != nil {
		size += dns.Len(sig)
	}
	return dns.MaxMsgSize - size
}

// image sends a complete transfer. Every message carries its own TSIG.
func (x *exchange) image(ctx context.Context, plan transferPlan) error {
	config := &x.handler.config
	deadline := config.Clock.Now().Add(config.Limits.Duration)
	macSize := x.credential.MACSize()
	var written int64
	var signedAt uint64
	frame := func() *dns.Msg {
		m := x.reply(dns.RcodeSuccess)
		m.Authoritative = true
		if written != 0 {
			sig := m.IsTsig()
			m.Question, m.Extra = nil, nil
			if sig != nil {
				m.Extra = []dns.RR{sig}
			}
		}
		return m
	}
	response := frame()
	budget := func() int {
		limit := x.target
		if x.pad {
			limit = limit/paddingBlock*paddingBlock - 4
			if response.IsEdns0() == nil {
				limit -= 11
			}
		}
		return limit - response.Len() - macSize
	}
	available := budget()
	chunk := make([]dns.RR, 0, 64)
	chunkBytes := 0
	flush := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		now := config.Clock.Now()
		if !now.Before(deadline) {
			return exceeded("duration")
		}
		response.Answer = chunk
		if sig := response.IsTsig(); sig != nil {
			// RFC 8945 section 5.3.1 requires non-decreasing timestamps
			// even when the system clock steps back during a transfer.
			signedAt = max(signedAt, uint64(now.Unix()))
			sig.TimeSigned = signedAt
		}
		if x.pad {
			x.addPadding(response)
		}
		length := int64(response.Len() + macSize)
		if written+length > config.Limits.Bytes {
			return exceeded("bytes")
		}
		if err := x.write(response); err != nil {
			return err
		}
		written += length
		x.handler.stats.records.Add(uint64(len(chunk)))
		x.timersOnly = true
		chunk = make([]dns.RR, 0, 64)
		chunkBytes = 0
		return nil
	}
	for rr := range plan.each {
		length := dns.Len(rr)
		if len(chunk) != 0 && chunkBytes+length > available {
			if err := flush(); err != nil {
				return err
			}
			response = frame()
			available = budget()
		}
		// A datagram that is too small gets a truncated reply instead.
		if x.stream && length > x.limit-response.Len()-macSize {
			return exceeded("message size")
		}
		chunk = append(chunk, dns.Copy(rr))
		chunkBytes += length
	}
	return flush()
}

func (x *exchange) addPadding(message *dns.Msg) {
	macSize := x.credential.MACSize()
	opt := message.IsEdns0()
	if opt == nil {
		if message.Len()+macSize+11+4 > x.limit {
			return
		}
		opt = &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
		opt.SetUDPSize(1232)
		if sig := message.IsTsig(); sig != nil {
			message.Extra = append(message.Extra[:len(message.Extra)-1], opt, sig)
		} else {
			message.Extra = append(message.Extra, opt)
		}
	}
	n := message.Len() + macSize + 4
	padding := (paddingBlock - n%paddingBlock) % paddingBlock
	if n+padding <= x.limit {
		opt.Option = append(opt.Option, &dns.EDNS0_PADDING{Padding: make([]byte, padding)})
	}
}
