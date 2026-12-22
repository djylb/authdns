package transfer

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/djylb/authdns/internal/dnsname"
	"github.com/djylb/authdns/internal/tsig"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

// Peer is an explicit authorization binding: source prefix AND TSIG key AND
// requested zone must all match. Use a host prefix for one secondary server.
type Peer struct {
	Prefix  netip.Prefix
	KeyName string
	Zones   []string
}

// Limits bounds one handler's transfers. Zero values choose 2 concurrent TCP
// transfers, 1,000,000 records, 64 MiB per transfer, 32768-byte messages and
// 30 seconds between the first and last write. The serving listener must also
// bound each blocking socket write; a DNS Handler cannot set a socket deadline.
type Limits struct {
	Concurrent   int
	Records      int
	Bytes        int64
	MessageBytes int
	Duration     time.Duration
}

// Notice describes an authenticated incoming NOTIFY; the caller decides whether
// and when to retrieve a new snapshot from that authorized primary.
type Notice struct {
	Origin string
	Peer   netip.Addr
	Serial uint32
}

// Config enables only explicitly authorized operations. Enabled is false by
// default. Secrets maps canonical TSIG key names to base64-encoded secrets.
// Handler.Bind configures the DNS server to verify incoming TSIG and sign
// outgoing messages. The algorithm is pinned at configuration time.
type Config struct {
	// Algorithm defaults to HMAC-SHA256. Set HMAC-SHA1 only for legacy peers.
	Algorithm string
	Enabled   bool
	Store     *Store
	// Current selects a pinned view for the canonical origin. Set exactly one of Store or Current.
	Current  func(string) *View
	Peers    []Peer
	Secrets  map[string]string
	Clock    timeshim.Clock
	Limits   Limits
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

// Handler serves transfers and optional incoming NOTIFY on an existing DNS
// server. Call Bind before accepting requests. The server owns connection limits
// and read/write deadlines. Handler starts no goroutine. Concurrent requests
// may invoke Current and OnNotify concurrently.
type Handler struct {
	config Config
	slots  chan struct{}
	stats  counters
}

type boundWriter struct {
	dns.ResponseWriter
	handler *Handler
	limit   int
}

func (w *boundWriter) WriteMsg(m *dns.Msg) error {
	if w.limit != 0 {
		if err := tsig.Fit(m, w.limit); err != nil {
			return err
		}
	}
	return w.ResponseWriter.WriteMsg(m)
}

// New validates and copies the authorization policy. The zero Config constructs
// a disabled handler that refuses every request.
func New(config Config) (*Handler, error) {
	limits, err := normalizeLimits(config.Limits)
	if err != nil {
		return nil, err
	}
	config.Algorithm, err = tsig.Algorithm(config.Algorithm)
	if err != nil {
		return nil, ErrConfig
	}
	config.Limits = limits
	config.Clock = timeshim.Or(config.Clock)
	config.Secrets, err = copySecrets(config.Secrets)
	if err != nil {
		return nil, err
	}
	config.Peers = slices.Clone(config.Peers)
	for i, peer := range config.Peers {
		peer.KeyName, err = dnsname.Canonical(peer.KeyName)
		peer.Zones = slices.Clone(peer.Zones)
		if err != nil || !peer.Prefix.IsValid() || peer.Prefix != peer.Prefix.Masked() || peer.Prefix.Addr().Is4In6() || len(peer.Zones) == 0 || config.Secrets[peer.KeyName] == "" {
			return nil, fmt.Errorf("%w: peer", ErrConfig)
		}
		for j, zone := range peer.Zones {
			zone, err = dnsname.Canonical(zone)
			if err != nil {
				return nil, fmt.Errorf("%w: peer zone", ErrConfig)
			}
			peer.Zones[j] = zone
		}
		config.Peers[i] = peer
	}
	if config.Enabled && ((config.Store == nil) == (config.Current == nil) || len(config.Peers) == 0) {
		return nil, fmt.Errorf("%w: enabled without store or peers", ErrConfig)
	}
	return &Handler{config: config, slots: make(chan struct{}, limits.Concurrent)}, nil
}

func normalizeLimits(limits Limits) (Limits, error) {
	if limits.Concurrent == 0 {
		limits.Concurrent = 2
	}
	if limits.Records == 0 {
		limits.Records = 1000000
	}
	if limits.Bytes == 0 {
		limits.Bytes = 64 << 20
	}
	if limits.MessageBytes == 0 {
		limits.MessageBytes = 32768
	}
	if limits.Duration == 0 {
		limits.Duration = 30 * time.Second
	}
	if limits.Concurrent < 1 || limits.Records < 2 || limits.Bytes < 1 || limits.MessageBytes < 1 || limits.MessageBytes > dns.MaxMsgSize || limits.Duration <= 0 {
		return Limits{}, ErrConfig
	}
	return limits, nil
}

func copySecrets(input map[string]string) (map[string]string, error) {
	keys, err := tsig.Secrets(input)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfig, err)
	}
	return keys, nil
}

// Secrets returns a copy for dns.Server.TsigSecret. It contains sensitive data;
// never include it in logs or in a published zone image.
func (h *Handler) Secrets() map[string]string { return maps.Clone(h.config.Secrets) }

// Bind installs TSIG verification and a private dispatch wrapper before server
// startup. Ordinary queries go to normal; when normal is nil they are refused.
// Calling ServeDNS directly without this wrapper always refuses, preventing an
// accidentally unconfigured dns.Server from treating TsigStatus()==nil as proof.
// Do not replace the server's TSIG settings or Handler after calling Bind.
func (h *Handler) Bind(ctx context.Context, server *dns.Server, normal dns.Handler) error {
	if ctx == nil || server == nil {
		return ErrConfig
	}
	server.TsigSecret = h.Secrets()
	server.TsigProvider = tsig.Provider(server.TsigSecret)
	server.Handler = dns.HandlerFunc(func(w dns.ResponseWriter, request *dns.Msg) {
		special := request != nil && request.Opcode == dns.OpcodeNotify
		if request != nil && len(request.Question) == 1 {
			qtype := request.Question[0].Qtype
			special = special || qtype == dns.TypeAXFR || qtype == dns.TypeIXFR
		}
		if special {
			bound := &boundWriter{ResponseWriter: w, handler: h}
			if !strings.HasPrefix(w.RemoteAddr().Network(), "tcp") {
				bound.limit = tsig.Limit(request)
			}
			h.serve(ctx, bound, request)
			return
		}
		if normal != nil {
			normal.ServeDNS(w, request)
			return
		}
		if request != nil {
			h.refuse(w, request, dns.RcodeRefused, "")
		}
	})
	return nil
}

// Stats returns current aggregate operation counts.
func (h *Handler) Stats() Stats {
	return Stats{Requests: h.stats.requests.Load(), Refused: h.stats.refused.Load(), Completed: h.stats.completed.Load(), Failed: h.stats.failed.Load(), Records: h.stats.records.Load(), Notifies: h.stats.notifies.Load()}
}

func (h *Handler) authorized(w dns.ResponseWriter, sig *dns.TSIG, origin string) bool {
	bound, ok := w.(*boundWriter)
	if !ok || bound.handler != h {
		return false
	}
	if sig.MAC == "" || w.TsigStatus() != nil || dns.CanonicalName(sig.Algorithm) != h.config.Algorithm || sig.Fudge == 0 || sig.Fudge > 300 {
		return false
	}
	peer, err := netip.ParseAddrPort(w.RemoteAddr().String())
	if err != nil {
		return false
	}
	key, err := dnsname.Canonical(sig.Hdr.Name)
	if err != nil {
		return false
	}
	for _, rule := range h.config.Peers {
		if rule.KeyName == key && rule.Prefix.Contains(peer.Addr().Unmap()) && slices.Contains(rule.Zones, origin) {
			return true
		}
	}
	return false
}

// ServeDNS refuses direct use. Bind installs the authenticated dispatch path;
// this method exists so accidentally assigning Handler directly fails closed.
func (h *Handler) ServeDNS(w dns.ResponseWriter, request *dns.Msg) {
	h.stats.requests.Add(1)
	if request != nil && !request.Response && len(request.Question) == 1 {
		h.refuse(w, request, dns.RcodeRefused, "")
	}
}

func (h *Handler) serve(ctx context.Context, w dns.ResponseWriter, request *dns.Msg) {
	h.stats.requests.Add(1)
	if request == nil || request.Response || len(request.Question) != 1 || !validRecordTypes(request) {
		h.stats.refused.Add(1)
		return
	}
	question := request.Question[0]
	origin, err := dnsname.Canonical(question.Name)
	sig := request.IsTsig()
	if err != nil || !h.config.Enabled || question.Qclass != dns.ClassINET || sig == nil {
		h.refuse(w, request, dns.RcodeRefused, "")
		return
	}
	if _, bad := tsig.Check(request, nil, w.TsigStatus(), h.config.Secrets, h.config.Algorithm, h.config.Clock.Now()); bad != nil {
		h.stats.refused.Add(1)
		if err := w.WriteMsg(bad); err != nil {
			h.stats.failed.Add(1)
		}
		return
	}
	keyName := sig.Hdr.Name
	if code := tsig.EDNS(request); code != 0 {
		h.refuse(w, request, code, keyName)
		return
	}
	if !h.authorized(w, sig, origin) {
		h.refuse(w, request, dns.RcodeRefused, keyName)
		return
	}
	if request.Opcode == dns.OpcodeNotify {
		h.notify(ctx, w, request, origin, keyName)
		return
	}
	if request.Opcode != dns.OpcodeQuery || question.Qtype != dns.TypeAXFR && question.Qtype != dns.TypeIXFR || len(request.Answer) != 0 {
		h.refuse(w, request, dns.RcodeRefused, keyName)
		return
	}
	serial, ok := requestSerial(request, origin)
	if !ok {
		h.refuse(w, request, dns.RcodeFormatError, keyName)
		return
	}
	var view *View
	if h.config.Current != nil {
		view = h.config.Current(origin)
	} else {
		view = h.config.Store.View()
	}
	if view == nil {
		h.refuse(w, request, dns.RcodeServerFailure, keyName)
		return
	}
	plan, exists := view.plan(origin, question.Qtype, serial)
	if !exists {
		h.refuse(w, request, dns.RcodeNotAuth, keyName)
		return
	}
	tcp := strings.HasPrefix(w.RemoteAddr().Network(), "tcp")
	if !tcp {
		if question.Qtype != dns.TypeIXFR {
			h.refuse(w, request, dns.RcodeRefused, keyName)
			return
		}
		plan.single, plan.deltas = true, nil
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		h.refuse(w, request, dns.RcodeServerFailure, keyName)
		return
	}
	if !withinLimits(plan, h.config.Limits) {
		h.refuse(w, request, dns.RcodeServerFailure, keyName)
		return
	}
	if err := h.stream(ctx, w, request, plan, keyName); err != nil {
		h.stats.failed.Add(1)
		if tcp {
			if closeErr := w.Close(); closeErr != nil {
				return
			}
		}
		return
	}
	h.stats.completed.Add(1)
}

func requestSerial(request *dns.Msg, origin string) (uint32, bool) {
	if request.Question[0].Qtype == dns.TypeAXFR {
		return 0, len(request.Ns) == 0
	}
	if len(request.Ns) != 1 {
		return 0, false
	}
	soa, ok := request.Ns[0].(*dns.SOA)
	if !ok || soa == nil || soa.Hdr.Rrtype != dns.TypeSOA || soa.Hdr.Class != dns.ClassINET || !sameName(soa.Hdr.Name, origin) {
		return 0, false
	}
	return soa.Serial, true
}

func withinLimits(plan transferPlan, limits Limits) bool {
	count, bytes := 0, int64(0)
	for rr := range plan.each {
		count++
		length := dns.Len(rr)
		bytes += int64(length)
		if count > limits.Records || bytes > limits.Bytes || length > limits.MessageBytes {
			return false
		}
	}
	return true
}

func (h *Handler) stream(ctx context.Context, w dns.ResponseWriter, request *dns.Msg, plan transferPlan, keyName string) error {
	deadline := h.config.Clock.Now().Add(h.config.Limits.Duration)
	chunk := make([]dns.RR, 0, 64)
	chunkBytes := 0
	written := int64(0)
	var signedAt uint64
	frame := func() *dns.Msg {
		m := h.reply(request, dns.RcodeSuccess, keyName)
		m.Authoritative = true
		if written != 0 {
			m.Extra = []dns.RR{m.IsTsig()}
			m.Question = nil
		}
		return m
	}
	macSize := tsig.Size(h.config.Algorithm)
	response := frame()
	var padded *packetWriter
	if bound, ok := w.(*boundWriter); ok {
		if packet, ok := bound.ResponseWriter.(*packetWriter); ok && packet.pad {
			padded = packet
		}
	}
	budget := func() int {
		limit := h.config.Limits.MessageBytes
		if padded != nil {
			limit = limit/468*468 - 4
			if response.IsEdns0() == nil {
				limit -= 11
			}
		}
		return limit - response.Len() - macSize
	}
	available := budget()
	flush := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !h.config.Clock.Now().Before(deadline) {
			return ErrLimit
		}
		response.Answer = chunk
		// RFC 8945 section 5.3.1 requires non-decreasing timestamps
		// even when the system clock steps back during a transfer.
		signedAt = max(signedAt, uint64(h.config.Clock.Now().Unix()))
		response.IsTsig().TimeSigned = signedAt
		if padded != nil {
			padded.addPadding(response)
		}
		length := int64(response.Len() + macSize)
		if written+length > h.config.Limits.Bytes {
			return ErrLimit
		}
		if err := w.WriteMsg(response); err != nil {
			return err
		}
		written += length
		h.stats.records.Add(uint64(len(chunk)))
		w.TsigTimersOnly(true)
		chunk = make([]dns.RR, 0, 64)
		chunkBytes = 0
		return nil
	}
	w.TsigTimersOnly(false)
	for rr := range plan.each {
		length := dns.Len(rr)
		if len(chunk) != 0 && chunkBytes+length > available {
			if err := flush(); err != nil {
				return err
			}
			response = frame()
			available = budget()
		}
		if length > h.config.Limits.MessageBytes-response.Len()-macSize {
			return ErrLimit
		}
		chunk = append(chunk, dns.Copy(rr))
		chunkBytes += length
	}
	if len(chunk) != 0 {
		return flush()
	}
	return nil
}

func (h *Handler) reply(request *dns.Msg, rcode int, keyName string) *dns.Msg {
	response := tsig.Reply(request, rcode)
	if keyName != "" {
		response.SetTsig(keyName, h.config.Algorithm, 300, h.config.Clock.Now().Unix())
	}
	return response
}

func (h *Handler) refuse(w dns.ResponseWriter, request *dns.Msg, rcode int, keyName string) {
	h.stats.refused.Add(1)
	if err := w.WriteMsg(h.reply(request, rcode, keyName)); err != nil {
		h.stats.failed.Add(1)
	}
}

func (h *Handler) notify(parent context.Context, w dns.ResponseWriter, request *dns.Msg, origin, keyName string) {
	if request.Question[0].Qtype != dns.TypeSOA || len(request.Ns) != 0 || len(request.Answer) > 1 || h.config.OnNotify == nil {
		h.refuse(w, request, dns.RcodeRefused, keyName)
		return
	}
	peer, err := netip.ParseAddrPort(w.RemoteAddr().String())
	if err != nil {
		h.refuse(w, request, dns.RcodeFormatError, keyName)
		return
	}
	notice := Notice{Origin: origin, Peer: peer.Addr().Unmap()}
	if len(request.Answer) == 1 {
		soa, ok := request.Answer[0].(*dns.SOA)
		if !ok || soa == nil || soa.Hdr.Rrtype != dns.TypeSOA || !sameName(soa.Hdr.Name, origin) || soa.Hdr.Class != dns.ClassINET {
			h.refuse(w, request, dns.RcodeFormatError, keyName)
			return
		}
		notice.Serial = soa.Serial
	}
	if err := h.config.OnNotify(parent, notice); err != nil {
		h.refuse(w, request, dns.RcodeServerFailure, keyName)
		return
	}
	response := h.reply(request, dns.RcodeSuccess, keyName)
	response.Authoritative = true
	if err := w.WriteMsg(response); err != nil {
		h.stats.failed.Add(1)
		return
	}
	h.stats.notifies.Add(1)
}
