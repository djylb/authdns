package transfer

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/djylb/authdns/internal/dnsname"
	"github.com/djylb/authdns/internal/transaction"
	"github.com/miekg/dns"
)

const paddingBlock = 468

// exchange is the state of one request. The credential it pins outlives any
// policy change until the last response message is signed.
type exchange struct {
	handler    *Handler
	request    transaction.Request
	send       func([]byte) error
	credential transaction.Credential
	mac        string
	peer       netip.Addr
	// target is the target size for each message, and limit is the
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
	x.handler, x.request, x.peer = h, transaction.NewRequest(ctx, request, raw), peer.Unmap()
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
		key, x.credential, failure = x.request.Check(raw, policy.keys, h.config.Clock.Now())
		if failure != nil {
			return x.reject(failure)
		}
	}
	if code := x.request.Code; code != 0 {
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
	response := x.request.Reply(rcode)
	if sig := x.request.IsTsig(); sig != nil {
		response.SetTsig(sig.Hdr.Name, x.credential.Algorithm, 300, x.handler.config.Clock.Now().Unix())
	}
	return response
}

func (x *exchange) refuse(rcode int) error { return x.reject(x.reply(rcode)) }

func (x *exchange) reject(response *dns.Msg) error {
	x.handler.stats.refused.Add(1)
	if x.pad {
		x.addPadding(response, 0)
	}
	if err := x.write(response); err != nil {
		x.handler.stats.failed.Add(1)
		return err
	}
	return nil
}

func (x *exchange) write(message *dns.Msg) error {
	var raw []byte
	var mac string
	var err error
	if x.stream {
		raw, mac, err = transaction.Pack(message, x.credential.Secret, x.mac, x.timersOnly)
		if len(raw) > x.limit {
			return exceeded("message size")
		}
	} else {
		raw, mac, err = transaction.Encode(message, x.credential.Secret, x.mac, x.timersOnly, x.limit)
	}
	if err != nil {
		return err
	}
	x.mac = mac
	return x.send(raw)
}

// choose compares complete DNS messages before sending the first one.
// Prefer the incremental answer on a tie. Either form may exceed a limit.
func (x *exchange) choose(ctx context.Context, plan transferPlan, deadline time.Time) (transferPlan, bool, error) {
	size, fits, err := x.frames(ctx, plan, deadline, false)
	if err != nil || len(plan.deltas) == 0 {
		return plan, fits, err
	}
	full := transferPlan{snapshot: plan.snapshot}
	other, ok, err := x.frames(ctx, full, deadline, false)
	if ok && (!fits || other < size) {
		return full, true, nil
	}
	return plan, fits, err
}

// frames walks the same uncompressed frames for measurement and delivery.
// Only delivery copies records, signs messages and advances the MAC chain.
func (x *exchange) frames(ctx context.Context, plan transferPlan, deadline time.Time, send bool) (int64, bool, error) {
	config := &x.handler.config
	macSize := x.credential.MACSize()
	var total int64
	var signedAt uint64
	var response *dns.Msg
	var available, body, count, records int
	var chunk []dns.RR
	start := func() {
		response = x.reply(dns.RcodeSuccess)
		response.Authoritative = true
		if total != 0 {
			response.Question = nil
			if opt := response.IsEdns0(); opt != nil && len(opt.Option) == 0 {
				response.Extra = response.Extra[1:]
			}
		}
		available = x.target
		if x.pad {
			available = available/paddingBlock*paddingBlock - 4
			if response.IsEdns0() == nil {
				available -= 11
			}
		}
		available -= response.Len() + macSize
		body, count = 0, 0
		chunk = chunk[:0]
	}
	flush := func() (bool, error) {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		now := config.Clock.Now()
		if !now.Before(deadline) {
			return false, exceeded("duration")
		}
		// A transfer that ended after its signatures would hand the peer a
		// complete image that no validator accepts (RFC 4035 section 5.3.1).
		if send && plan.snapshot.Expired(now) {
			return false, fmt.Errorf("%w: signature validity ended during the transfer", ErrSnapshot)
		}
		if x.pad {
			x.addPadding(response, body)
		}
		length := response.Len() + macSize + body
		if x.stream && length > x.limit {
			return false, nil
		}
		if !x.stream && length > x.limit {
			// Datagram IXFR consists of one SOA and can be truncated.
			response.Answer = []dns.RR{plan.snapshot.soa}
			if err := transaction.Fit(response, x.limit); err != nil {
				return false, err
			}
			length = response.Len() + macSize
		}
		if int64(length) > config.Limits.Bytes-total {
			return false, nil
		}
		total += int64(length)
		if !send {
			return true, nil
		}
		if !response.Truncated {
			response.Answer = chunk
		}
		if sig := response.IsTsig(); sig != nil {
			// RFC 8945 section 5.3.1 requires non-decreasing timestamps.
			signedAt = max(signedAt, uint64(now.Unix()))
			sig.TimeSigned = signedAt
		}
		if err := x.write(response); err != nil {
			return false, err
		}
		x.handler.stats.records.Add(uint64(len(response.Answer)))
		x.timersOnly = true
		return true, nil
	}
	start()
	for rr, length := range plan.each {
		records++
		if records > config.Limits.Records {
			return 0, false, nil
		}
		if count != 0 && body+length > available {
			if ok, err := flush(); !ok {
				return 0, false, err
			}
			start()
		}
		if send {
			chunk = append(chunk, dns.Copy(rr))
		}
		count++
		body += length
	}
	ok, err := flush()
	return total, ok, err
}

func (x *exchange) addPadding(message *dns.Msg, body int) {
	macSize := x.credential.MACSize()
	opt := message.IsEdns0()
	if opt == nil {
		if message.Len()+body+macSize+11+4 > x.limit {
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
	n := message.Len() + body + macSize + 4
	padding := (paddingBlock - n%paddingBlock) % paddingBlock
	if n+padding <= x.limit {
		opt.Option = append(opt.Option, &dns.EDNS0_PADDING{Padding: make([]byte, padding)})
	}
}
