package transfer

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/djylb/authdns/internal/dnsname"
	"github.com/djylb/authdns/internal/transaction"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

// Limits bounds one handler's transfers. Zero values choose 2 concurrent stream
// transfers, 1,000,000 records, 64 MiB per transfer, 32768-byte messages and
// 30 seconds for planning and sending. Bytes counts complete DNS messages,
// including signatures and padding, without the transport length prefixes.
// The serving listener must also bound each blocking socket write.
type Limits struct {
	Concurrent int
	Records    int
	Bytes      int64
	// MessageBytes is the target size of a message. A message with a single
	// larger record exceeds it.
	MessageBytes int
	Duration     time.Duration
}

// Notice describes an authorized incoming NOTIFY; the caller decides whether
// and when to retrieve a new snapshot from that primary.
type Notice struct {
	Origin string
	Peer   netip.Addr
	Serial uint32
}

// Config selects the served images and the initial authorization policy.
type Config struct {
	Store *Store
	// Current selects a pinned view for the canonical origin, or nil while the
	// zone cannot be transferred. authdns.Server.TransferView has this form.
	// Set at most one of Store and Current. A handler with neither serves only
	// NOTIFY.
	Current func(string) *View
	Policy  Policy
	Clock   timeshim.Clock
	Limits  Limits
	// OnNotify decides the reply to an authorized NOTIFY. Its context ends with
	// the request, so it must hand longer work to somebody else, as
	// authdns.Secondary.Notify does.
	OnNotify func(context.Context, Notice) error
}

// Stats is an aggregate counter snapshot; no peer IPs, keys or zone names appear.
type Stats struct {
	Requests  uint64
	Refused   uint64
	Completed uint64
	Failed    uint64
	Records   uint64
	Notifies  uint64
}

type counters struct {
	requests  atomic.Uint64
	refused   atomic.Uint64
	completed atomic.Uint64
	failed    atomic.Uint64
	records   atomic.Uint64
	notifies  atomic.Uint64
}

// Handler serves transfers and incoming NOTIFY from complete request packets.
// Install it in authdns.NetworkOptions.Transfers, or call Packet and Stream
// from another transport. The transport owns connection limits and socket
// deadlines. Handler starts no goroutine. Concurrent requests may invoke
// Current and OnNotify concurrently.
type Handler struct {
	policy atomic.Pointer[policy]
	config Config
	slots  chan struct{}
	stats  counters
}

// New validates and copies the configuration. A handler without peers refuses
// every request until SetPolicy installs some.
func New(config Config) (*Handler, error) {
	limits, err := normalizeLimits(config.Limits)
	if err != nil {
		return nil, err
	}
	if config.Store != nil && config.Current != nil {
		return nil, fmt.Errorf("%w: both Store and Current", ErrConfig)
	}
	config.Limits = limits
	config.Clock = timeshim.Or(config.Clock)
	h := &Handler{slots: make(chan struct{}, limits.Concurrent)}
	if err = h.SetPolicy(config.Policy); err != nil {
		return nil, err
	}
	config.Policy = Policy{}
	h.config = config
	return h, nil
}

// SetPolicy atomically replaces all keys and peers. A request keeps the policy
// it started with, including the key that signs the rest of a transfer. An
// invalid policy leaves the current one in place.
func (h *Handler) SetPolicy(input Policy) error {
	next, err := newPolicy(input)
	if err != nil {
		return err
	}
	h.policy.Store(next)
	return nil
}

func normalizeLimits(limits Limits) (Limits, error) {
	common, err := FetchLimits{Concurrent: limits.Concurrent, Records: limits.Records, Bytes: limits.Bytes, Duration: limits.Duration}.normalized()
	if limits.MessageBytes == 0 {
		limits.MessageBytes = 32768
	}
	if err != nil || limits.MessageBytes < 1 || limits.MessageBytes > dns.MaxMsgSize {
		return Limits{}, ErrConfig
	}
	return Limits{Concurrent: common.Concurrent, Records: common.Records, Bytes: common.Bytes, MessageBytes: limits.MessageBytes, Duration: common.Duration}, nil
}

// Stats returns current aggregate operation counts.
func (h *Handler) Stats() Stats {
	return Stats{Requests: h.stats.requests.Load(), Refused: h.stats.refused.Load(), Completed: h.stats.completed.Load(), Failed: h.stats.failed.Load(), Records: h.stats.records.Load(), Notifies: h.stats.notifies.Load()}
}

// Accepts reports whether a packet is a NOTIFY, AXFR or IXFR request, which a
// transport passes to a Handler instead of the query engine.
func Accepts(packet []byte) bool {
	if len(packet) < 12 || packet[2]&0x80 != 0 {
		return false
	}
	switch int(packet[2]>>3) & 15 {
	case dns.OpcodeNotify:
		return true
	case dns.OpcodeQuery:
	default:
		return false
	}
	_, offset, err := dns.UnpackDomainName(packet, 12)
	if err != nil || offset+4 > len(packet) {
		return false
	}
	qtype := binary.BigEndian.Uint16(packet[offset:])
	return qtype == dns.TypeIXFR || qtype == dns.TypeAXFR
}

// Packet answers one datagram: a NOTIFY, or an IXFR with the current SOA, so
// that a secondary with an older serial continues over a stream. It refuses
// AXFR. Protocol errors produce a reply within the negotiated datagram budget.
// A returned error means that the packet deserves no reply.
func (h *Handler) Packet(ctx context.Context, raw []byte, peer netip.Addr) ([]byte, error) {
	var reply []byte
	err := h.serve(ctx, raw, peer, exchange{send: func(packet []byte) error {
		reply = packet
		return nil
	}})
	return reply, err
}

// Stream answers a request on an ordered transport and emits each response
// message with a chained TSIG. The caller provides framing, deadlines and
// stream cancellation, and closes the stream when Stream returns an error.
// One of them is ErrSnapshot, when the signatures of the image leave their
// validity during the transfer: the messages sent so far do not end the
// transfer, and the peer discards them when the stream closes.
func (h *Handler) Stream(ctx context.Context, raw []byte, peer netip.Addr, send func([]byte) error) error {
	if send == nil {
		return ErrConfig
	}
	return h.serve(ctx, raw, peer, exchange{send: send, stream: true})
}

// StreamDoQ is Stream with each message padded before its TSIG is computed.
func (h *Handler) StreamDoQ(ctx context.Context, raw []byte, peer netip.Addr, send func([]byte) error) error {
	if send == nil {
		return ErrConfig
	}
	return h.serve(ctx, raw, peer, exchange{send: send, stream: true, pad: true})
}

func (h *Handler) notify(ctx context.Context, x *exchange, origin string) error {
	request := x.request
	if request.Question[0].Qtype != dns.TypeSOA || len(request.Answer) > 1 || h.config.OnNotify == nil {
		return x.refuse(dns.RcodeRefused)
	}
	notice := Notice{Origin: origin, Peer: x.peer}
	if len(request.Answer) == 1 {
		soa, ok := request.Answer[0].(*dns.SOA)
		if !ok || !sameName(soa.Hdr.Name, origin) || soa.Hdr.Class != dns.ClassINET {
			return x.refuse(dns.RcodeFormatError)
		}
		notice.Serial = soa.Serial
	}
	if err := h.config.OnNotify(ctx, notice); err != nil {
		return x.refuse(dns.RcodeServerFailure)
	}
	response := x.reply(dns.RcodeSuccess)
	response.Authoritative = true
	if x.pad {
		transaction.AddPadding(response, 0, x.limit)
	}
	if err := x.write(response); err != nil {
		h.stats.failed.Add(1)
		return err
	}
	h.stats.notifies.Add(1)
	return nil
}

func (h *Handler) view(origin string) *View {
	if h.config.Current != nil {
		return h.config.Current(origin)
	}
	if h.config.Store != nil {
		return h.config.Store.View()
	}
	return nil
}

func (h *Handler) transfer(ctx context.Context, x *exchange, origin string) error {
	question := x.request.Question[0]
	if len(x.request.Answer) != 0 {
		return x.refuse(dns.RcodeRefused)
	}
	serial, ok := requestSerial(x.request.Msg, origin)
	if !ok {
		return x.refuse(dns.RcodeFormatError)
	}
	view := h.view(origin)
	if view == nil {
		return x.refuse(dns.RcodeServerFailure)
	}
	plan, exists := view.plan(origin, question.Qtype, serial)
	if !exists {
		return x.refuse(dns.RcodeNotAuth)
	}
	if plan.snapshot.Expired(h.config.Clock.Now()) {
		return x.refuse(dns.RcodeServerFailure)
	}
	if !x.stream {
		if question.Qtype != dns.TypeIXFR {
			return x.refuse(dns.RcodeRefused)
		}
		plan.single, plan.deltas = true, nil
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		return x.refuse(dns.RcodeServerFailure)
	}
	deadline := h.config.Clock.Now().Add(h.config.Limits.Duration)
	plan, ok, err := x.choose(ctx, plan, deadline)
	if err == nil && !ok {
		return x.refuse(dns.RcodeServerFailure)
	}
	if err == nil {
		_, _, err = x.frames(ctx, plan, deadline, true)
	}
	if err != nil {
		h.stats.failed.Add(1)
		return err
	}
	h.stats.completed.Add(1)
	return nil
}

func requestSerial(request *dns.Msg, origin string) (uint32, bool) {
	if request.Question[0].Qtype == dns.TypeAXFR {
		return 0, len(request.Ns) == 0
	}
	if len(request.Ns) != 1 {
		return 0, false
	}
	soa, ok := request.Ns[0].(*dns.SOA)
	if !ok || soa.Hdr.Class != dns.ClassINET || !sameName(soa.Hdr.Name, origin) {
		return 0, false
	}
	return soa.Serial, true
}

func sameName(name, canonical string) bool {
	normalized, err := dnsname.Canonical(name)
	return err == nil && normalized == canonical
}
