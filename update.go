package authdns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/djylb/authdns/internal/canonical"
	"github.com/djylb/authdns/internal/rrcheck"
	"github.com/djylb/authdns/internal/tsig"
	"github.com/djylb/authdns/transfer"
	"github.com/miekg/dns"
)

// UpdateRule permits an authenticated key from a source prefix to change one zone.
// Empty Owner and Types mean all names and all editable types respectively.
// Only a rule without type restrictions allows deletion of an entire name.
type UpdateRule struct {
	Prefix  netip.Prefix
	KeyName string
	Origin  string
	Owner   string
	Types   []uint16
}

// UpdateHandler authenticates RFC 2136 requests for a transactional server.
// The last accepted addition sets the TTL of the entire RRset. Concurrent
// updates reevaluate their prerequisites if another local publication wins.
type UpdateHandler struct {
	server    *Server
	response  *SIG0Key
	algorithm string
	public    map[string]*dns.KEY
	secrets   map[string]string
	rules     []UpdateRule
}

// UpdateOptions pins TSIG and SIG(0) credentials. Key names must be disjoint.
// Algorithm defaults to HMAC-SHA256. ResponseKey signs authenticated SIG(0) replies.
type UpdateOptions struct {
	Secrets     map[string]string
	Algorithm   string
	PublicKeys  []dns.KEY
	ResponseKey *SIG0Key
	Rules       []UpdateRule
}

// NewUpdateHandler validates an UPDATE policy for NetworkOptions.Updates.
func (s *Server) NewUpdateHandler(auth UpdateOptions) (*UpdateHandler, error) {
	rules := auth.Rules
	algorithm, err := tsig.Algorithm(auth.Algorithm)
	if err != nil {
		return nil, fmt.Errorf("%w: algorithm: %w", ErrConfig, err)
	}
	keys, err := tsig.Secrets(auth.Secrets)
	if err != nil || s.db == nil || len(rules) == 0 {
		return nil, ErrConfig
	}
	h := &UpdateHandler{server: s, secrets: keys, algorithm: algorithm, public: make(map[string]*dns.KEY)}
	if auth.ResponseKey != nil {
		k := *auth.ResponseKey
		if len(auth.PublicKeys) == 0 || !k.valid() {
			return nil, fmt.Errorf("%w: response key", ErrConfig)
		}
		h.response = &k
	}
	for _, k := range auth.PublicKeys {
		name, e := Name(k.Hdr.Name)
		if e != nil || keys[name] != "" || h.public[name] != nil || k.Hdr.Rrtype != dns.TypeKEY || k.Hdr.Class != dns.ClassINET || k.Protocol != 3 || k.PublicKey == "" {
			return nil, ErrConfig
		}
		switch k.Algorithm {
		case dns.RSASHA256, dns.RSASHA512, dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.ED25519:
		default:
			return nil, ErrConfig
		}
		k.Hdr.Name = name
		h.public[name] = &k
	}
	for _, r := range rules {
		r.KeyName, err = Name(r.KeyName)
		if err != nil || (keys[r.KeyName] == "" && h.public[r.KeyName] == nil) || !r.Prefix.IsValid() || r.Prefix != r.Prefix.Masked() || r.Prefix.Addr().Is4In6() {
			return nil, ErrConfig
		}
		r.Origin, err = Name(r.Origin)
		if err != nil {
			return nil, fmt.Errorf("%w: update origin: %w", ErrConfig, err)
		}
		if r.Owner != "" {
			r.Owner, err = Name(r.Owner)
			if err != nil || !dns.IsSubDomain(r.Origin, r.Owner) {
				return nil, fmt.Errorf("%w: update owner: %w", ErrConfig, ErrName)
			}
		}
		r.Types = slices.Clone(r.Types)
		if slices.Contains(r.Types, dns.TypeANY) {
			return nil, ErrConfig
		}
		h.rules = append(h.rules, r)
	}
	return h, nil
}

func (h *UpdateHandler) bind(ctx context.Context, srv *dns.Server, onError func(error)) error {
	if srv.TsigSecret == nil {
		srv.TsigSecret = make(map[string]string)
	}
	for k, v := range h.secrets {
		if current := srv.TsigSecret[k]; current != "" && current != v {
			return ErrConfig
		}
		srv.TsigSecret[k] = v
	}
	srv.MsgAcceptFunc = func(header dns.Header) dns.MsgAcceptAction {
		if header.Bits&0x8000 == 0 && header.Bits>>11&15 == dns.OpcodeUpdate && header.Qdcount == 1 && header.Arcount <= 2 {
			return dns.MsgAccept
		}
		return dns.DefaultMsgAcceptFunc(header)
	}
	next := srv.Handler
	srv.Handler = dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		if m.Opcode != dns.OpcodeUpdate {
			next.ServeDNS(w, m)
			return
		}
		addr, ok := w.RemoteAddr().(*updateAddr)
		if !ok {
			return
		}
		b, err := h.packet(ctx, addr.packet, peerAddress(addr.Addr), true)
		if err == nil {
			_, err = w.Write(b)
		}
		if err != nil && onError != nil {
			onError(err)
		}
	})
	return nil
}

// Packet verifies a complete UDP UPDATE and encodes the transaction response.
func (h *UpdateHandler) Packet(ctx context.Context, raw []byte, peer netip.Addr) ([]byte, error) {
	return h.packet(ctx, raw, peer, false)
}

func (h *UpdateHandler) packet(ctx context.Context, raw []byte, peer netip.Addr, stream bool) ([]byte, error) {
	m := new(dns.Msg)
	if len(raw) > dns.MaxMsgSize || m.Unpack(raw) != nil || m.Response || m.Opcode != dns.OpcodeUpdate {
		return nil, ErrPacket
	}
	limit := tsig.Limit(m)
	if stream {
		limit = dns.MaxMsgSize
	}
	sig := m.IsTsig()
	if sig == nil {
		reply := h.sigReply(ctx, m, raw, peer)
		if reply == nil {
			return nil, ErrPacket
		}
		if h.response != nil {
			return h.response.sign(raw, reply, limit, h.server.clock.Now())
		}
		return reply.Pack()
	}
	now := h.server.clock.Now()
	key, reply := tsig.Check(m, raw, nil, h.secrets, h.algorithm, now)
	if reply == nil {
		reply = tsig.Reply(m, h.process(ctx, m, peer.Unmap(), key))
		reply.SetTsig(sig.Hdr.Name, h.algorithm, sig.Fudge, now.Unix())
	}
	packet, _, err := tsig.Encode(reply, h.secrets[key], sig.MAC, false, limit)
	return packet, err
}

func (h *UpdateHandler) process(ctx context.Context, m *dns.Msg, peer netip.Addr, key string) int {
	if code := tsig.EDNS(m); code != 0 {
		return code
	}
	if len(m.Question) != 1 || m.Question[0].Qtype != dns.TypeSOA || m.Question[0].Qclass != dns.ClassINET || len(m.Extra) > 2 || len(m.Extra) == 2 && m.Extra[0].Header().Rrtype != dns.TypeOPT {
		return dns.RcodeFormatError
	}
	origin, err := Name(m.Question[0].Name)
	if err != nil {
		return dns.RcodeFormatError
	}
	allowed := func(name string, kind uint16) bool {
		for _, r := range h.rules {
			if r.KeyName == key && r.Origin == origin && r.Prefix.Contains(peer) && (name == "" || (r.Owner == "" || name == r.Owner) && (len(r.Types) == 0 || slices.Contains(r.Types, kind))) {
				return true
			}
		}
		return false
	}
	if !allowed("", 0) {
		return dns.RcodeRefused
	}
	for i, section := range [][]dns.RR{m.Answer, m.Ns} {
		for _, rr := range section {
			hdr := rr.Header()
			hdr.Name, err = Name(hdr.Name)
			if err != nil {
				return dns.RcodeFormatError
			}
			if !dns.IsSubDomain(origin, hdr.Name) {
				return dns.RcodeNotZone
			}
			if !allowed(hdr.Name, hdr.Rrtype) {
				return dns.RcodeRefused
			}
			if hdr.Rrtype != dns.TypeANY && !rrcheck.Publishable(hdr.Rrtype) {
				return dns.RcodeFormatError
			}
			switch hdr.Rrtype {
			case dns.TypeDNSKEY, dns.TypeNSEC, dns.TypeNSEC3, dns.TypeNSEC3PARAM, dns.TypeRRSIG:
				return dns.RcodeRefused
			default:
			}
			if (i == 0 || hdr.Class != dns.ClassINET) && hdr.Ttl != 0 {
				return dns.RcodeFormatError
			}
			switch hdr.Class {
			case dns.ClassANY, dns.ClassNONE:
				if i == 0 || hdr.Class == dns.ClassANY {
					if hdr.Rdlength != 0 {
						return dns.RcodeFormatError
					}
					continue
				}
			case dns.ClassINET:
			default:
				return dns.RcodeFormatError
			}
			if hdr.Rrtype == dns.TypeANY || normalizeRecord(rr) != nil || !rrcheck.AddressValid(rr) || hdr.Rrtype == typeWKS && len(recordData(rr)) < 5 {
				return dns.RcodeFormatError
			}
		}
	}
	s := h.server
	for {
		view := s.view.Load()
		zone := view.zones[origin]
		if zone == nil {
			return dns.RcodeNotAuth
		}
		if !zone.validUntil.IsZero() && !s.clock.Now().Before(zone.validUntil) {
			return dns.RcodeServerFailure
		}
		records := zone.editable()
		if code := prerequisites(records, m.Answer); code != dns.RcodeSuccess {
			return code
		}
		records, changed := applyEdits(records, origin, m.Ns)
		if !changed {
			return dns.RcodeSuccess
		}
		for _, record := range records {
			if soa, ok := record.(*dns.SOA); ok {
				if soa.Serial == zone.Serial() {
					soa.Serial = transfer.NextSerial(soa.Serial)
				}
				break
			}
		}
		if err = s.commit(ctx, view.revision, key, ZoneConfig{Origin: origin, Records: records, MaxAliasHops: zone.maxHops, ValidUntil: zone.lease}); err != nil {
			if errors.Is(err, ErrRevision) && s.view.Load() != view && ctx.Err() == nil {
				continue
			}
			return dns.RcodeServerFailure
		}
		return dns.RcodeSuccess
	}
}

const typeWKS = 11

func recordData(rr dns.RR) string {
	switch v := rr.(type) {
	case *dns.A:
		return string(v.A.To4())
	case *dns.AAAA:
		return string(v.AAAA.To16())
	}
	r, err := canonical.Pack(rr)
	if err != nil {
		return ""
	}
	return string(r.Data)
}

func prerequisites(records, checks []dns.RR) int {
	if len(checks) == 0 {
		return dns.RcodeSuccess
	}
	sets := make(map[rrkey]map[string]bool)
	names := make(map[string]bool)
	for _, rr := range records {
		h := rr.Header()
		id := rrkey{name: h.Name, typeID: h.Rrtype}
		if sets[id] == nil {
			sets[id] = make(map[string]bool)
		}
		sets[id][recordData(rr)] = true
		names[h.Name] = true
	}
	want := make(map[rrkey]map[string]bool)
	for _, rr := range checks {
		h := rr.Header()
		id := rrkey{name: h.Name, typeID: h.Rrtype}
		exists := len(sets[id]) > 0
		if h.Rrtype == dns.TypeANY {
			exists = names[h.Name]
		}
		switch h.Class {
		case dns.ClassANY:
			if !exists {
				if h.Rrtype == dns.TypeANY {
					return dns.RcodeNameError
				}
				return dns.RcodeNXRrset
			}
		case dns.ClassNONE:
			if exists {
				if h.Rrtype == dns.TypeANY {
					return dns.RcodeYXDomain
				}
				return dns.RcodeYXRrset
			}
		case dns.ClassINET:
			data := recordData(rr)
			if !sets[id][data] {
				return dns.RcodeNXRrset
			}
			if want[id] == nil {
				want[id] = make(map[string]bool)
			}
			want[id][data] = true
		default:
			return dns.RcodeFormatError
		}
	}
	for id, values := range want {
		if len(sets[id]) != len(values) {
			return dns.RcodeNXRrset
		}
	}
	return 0
}

type editSet struct {
	ttl       uint32
	positions map[string]int
}

// RFC 2136 gives WKS a five-byte replacement key. Deletion by value and
// prerequisites still compare the complete RDATA.
func editKey(rr dns.RR) string {
	switch rr.Header().Rrtype {
	case dns.TypeCNAME, dns.TypeSOA:
		return ""
	case typeWKS:
		data := recordData(rr)
		return data[:min(len(data), 5)]
	}
	return recordData(rr)
}

func applyEdits(records []dns.RR, origin string, ops []dns.RR) ([]dns.RR, bool) {
	if len(ops) == 0 {
		return records, false
	}
	names := make(map[string]map[uint16]*editSet)
	insert := func(rr dns.RR, i int) {
		h := rr.Header()
		if names[h.Name] == nil {
			names[h.Name] = make(map[uint16]*editSet)
		}
		sets := names[h.Name]
		if sets[h.Rrtype] == nil {
			sets[h.Rrtype] = &editSet{ttl: h.Ttl, positions: make(map[string]int)}
		}
		sets[h.Rrtype].positions[editKey(rr)] = i
	}
	for i, rr := range records {
		insert(rr, i)
	}
	changed, retime := false, false
	for _, input := range ops {
		op := dns.Copy(input)
		h := op.Header()
		name, kind, class := h.Name, h.Rrtype, h.Class
		h.Class = dns.ClassINET
		sets := names[name]
		set := sets[kind]
		if class != dns.ClassINET {
			remove := func(k uint16, s *editSet) {
				if s == nil || name == origin && (k == dns.TypeSOA || k == dns.TypeNS && (class == dns.ClassANY || len(s.positions) == 1)) {
					return
				}
				if class == dns.ClassNONE {
					key := editKey(op)
					i, found := s.positions[key]
					if !found || recordData(records[i]) != recordData(op) {
						return
					}
					records[i] = nil
					delete(s.positions, key)
				} else {
					for _, i := range s.positions {
						records[i] = nil
					}
					clear(s.positions)
				}
				changed = true
				if len(s.positions) == 0 {
					delete(sets, k)
				}
			}
			if kind == dns.TypeANY {
				for k, s := range sets {
					remove(k, s)
				}
			} else {
				remove(kind, set)
			}
			continue
		}
		if kind == dns.TypeSOA && name != origin || set == nil && (sets[dns.TypeCNAME] != nil || kind == dns.TypeCNAME && len(sets) > 0) {
			continue
		}
		if set != nil {
			if i, ok := set.positions[editKey(op)]; ok {
				if kind == dns.TypeSOA && !transfer.SerialAfter(op.(*dns.SOA).Serial, records[i].(*dns.SOA).Serial) {
					continue
				}
				if h.Ttl == set.ttl && recordData(records[i]) == recordData(op) {
					continue
				}
				if set.ttl != h.Ttl {
					set.ttl, retime = h.Ttl, true
				}
				records[i] = op
				changed = true
				continue
			}
			if set.ttl != h.Ttl {
				set.ttl, retime = h.Ttl, true
			}
		}
		insert(op, len(records))
		records = append(records, op)
		changed = true
	}
	records = slices.DeleteFunc(records, func(rr dns.RR) bool { return rr == nil })
	// Apply the last accepted addition's TTL once per surviving record
	// (RFC 2136 sections 3.4.2.2 and 7.12, RFC 2181 section 5.2).
	if retime {
		for _, rr := range records {
			h := rr.Header()
			h.Ttl = names[h.Name][h.Rrtype].ttl
		}
	}
	return records, changed
}
