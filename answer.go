package authdns

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/djylb/authdns/internal/rrcheck"
	"github.com/miekg/dns"
)

// Explanation reports how the same query engine obtained a result. It contains
// no mutable references to the published zone.
type Explanation struct {
	Generation uint64
	Match      string
	Response   *dns.Msg
}

// Answer evaluates one message without transport accounting or source limiting.
// It is useful for a trusted preview or an embedding transport. Public listeners
// should use AppendReply or the bounded Serve helper.
func (s *Server) Answer(ctx context.Context, request *dns.Msg, client Client) *dns.Msg {
	return s.Explain(ctx, request, client).Response
}

// Explain uses exactly the query path used by AppendReply and captures one
// catalog generation and one clock reading.
func (s *Server) Explain(ctx context.Context, request *dns.Msg, client Client) Explanation {
	view := s.view.Load()
	response, match := s.answer(ctx, view, request, client, s.clock.Now())
	return Explanation{Generation: view.generation, Match: match, Response: response}
}

func (s *Server) answer(ctx context.Context, view *catalog, request *dns.Msg, client Client, now time.Time) (*dns.Msg, string) {
	return s.answerWire(ctx, view, request, client, now, true)
}

// answerWire evaluates request against view. Without a view it only validates
// the request and returns a truncated answer that asks for a retry over TCP.
func (s *Server) answerWire(ctx context.Context, view *catalog, request *dns.Msg, client Client, now time.Time, valid bool) (*dns.Msg, string) {
	response := new(dns.Msg)
	if request == nil {
		response.Response, response.Rcode = true, dns.RcodeFormatError
		return response, "invalid"
	}
	response.SetReply(request)
	response.Compress = true
	response.AuthenticatedData, response.RecursionAvailable = false, false
	if client.Transport > DoQ || request.Response || len(request.Question) > 1 || len(request.Answer) != 0 || len(request.Ns) != 0 {
		response.Rcode = dns.RcodeFormatError
		return response, "invalid"
	}
	if !valid {
		response.Rcode = dns.RcodeFormatError
		response.SetEdns0(1232, false)
		return response, "invalid-edns"
	}
	ext, code := parseExtensions(request)
	state := evaluation{server: s, view: view}
	defer func() {
		ext.attach(response, state.scope)
		if client.Transport == DoQ && response.IsEdns0() == nil {
			response.SetEdns0(1232, false)
		}
		if oversized(response) {
			dropOptional(response)
			if response.Len() > dns.MaxMsgSize {
				response.Answer, response.Ns = nil, nil
				dropOptional(response)
				response.Rcode = dns.RcodeServerFailure
				response.Authoritative = false
				if opt := response.IsEdns0(); opt != nil {
					opt.Option = append(opt.Option, &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeOther, ExtraText: "response exceeds DNS message size"})
				}
			}
		}
		if (client.Transport == DoQ || ext.padding && client.Transport.IsEncrypted()) && response.IsEdns0() != nil {
			opt := response.IsEdns0()
			n := response.Len() + 4
			size := (468 - n%468) % 468
			if n+size <= dns.MaxMsgSize {
				opt.Option = append(opt.Option, &dns.EDNS0_PADDING{Padding: make([]byte, size)})
			}
		}
	}()
	cookieOnly := len(request.Question) == 0 && request.Opcode == dns.OpcodeQuery && ext.cookie != nil
	if code == dns.RcodeSuccess && s.cookies != nil {
		code = ext.cookieReply(s.cookies, client, now)
	} else {
		ext.cookie = nil
	}
	if code != dns.RcodeSuccess {
		response.Rcode = code
		return response, "edns"
	}
	if len(request.Question) == 0 {
		if cookieOnly {
			return response, "cookie"
		}
		response.Rcode = dns.RcodeFormatError
		return response, "invalid-question"
	}
	question := request.Question[0]
	if request.Opcode != dns.OpcodeQuery {
		response.Rcode = dns.RcodeNotImplemented
		ext.errorCode = dns.ExtendedErrorCodeNotSupported
		return response, "opcode"
	}
	if question.Qclass != dns.ClassINET || question.Qtype == dns.TypeAXFR || question.Qtype == dns.TypeIXFR {
		response.Rcode = dns.RcodeRefused
		return response, "refused"
	}
	name, err := Name(question.Name)
	if err != nil || question.Qtype == 0 {
		response.Rcode = dns.RcodeFormatError
		return response, "invalid-name"
	}
	if view == nil {
		response.Truncated = true
		return response, "limited"
	}
	zone := view.find(name, question.Qtype)
	if zone == nil || zone.refused {
		response.Rcode = dns.RcodeRefused
		ext.errorCode = dns.ExtendedErrorCodeNotAuthoritative
		if zone != nil {
			return response, "refused"
		}
		return response, "outside-authority"
	}
	if zone.expired(now) {
		response.Rcode = dns.RcodeServerFailure
		ext.errorCode = dns.ExtendedErrorCodeNotReady
		return response, "publication-expired"
	}
	query := Query{Name: name, Origin: zone.origin, Type: question.Qtype, Source: client.Address, Subnet: ext.prefix, Now: now}
	state.until = zone.validUntil
	do := ext.option != nil && ext.option.Do()
	match, err := state.respond(ctx, zone, response, query, question.Name, do)
	if err != nil {
		response.Rcode = dns.RcodeServerFailure
		ext.errorCode = dns.ExtendedErrorCodeNotReady
		response.Answer, response.Ns, response.Extra = nil, nil, nil
		response.Authoritative = false
		state.scope = 0
		return response, "unavailable"
	}
	if !state.until.IsZero() {
		remaining := ttlRemaining(now, state.until)
		for _, section := range [][]dns.RR{response.Answer, response.Ns, response.Extra} {
			for _, record := range section {
				record.Header().Ttl = min(record.Header().Ttl, remaining)
			}
		}
	}
	return response, match
}

// Most replies fit without compression. Only build a compression map near the limit.
func oversized(m *dns.Msg) bool {
	plain := *m
	plain.Compress = false
	return plain.Len() > dns.MaxMsgSize && m.Len() > dns.MaxMsgSize
}

// evaluation holds what one query accumulates while it follows aliases across
// the zones of a single catalog generation.
type evaluation struct {
	server   *Server
	view     *catalog
	until    time.Time
	data     any
	scope    uint8
	captured bool
}

// resolve returns the validated records of one dynamic RRset of z, with TTLs no
// longer than limit, and widens the ECS scope of the response accordingly.
// Without records the asker has none, which may be kept no longer than the
// returned TTL.
func (e *evaluation) resolve(ctx context.Context, z *Zone, resolver Resolver, query Query, limit uint32) ([]dns.RR, uint32, error) {
	if !e.captured && e.server.capture != nil {
		data, err := e.server.capture(ctx, query)
		if err != nil {
			return nil, 0, err
		}
		e.data, e.captured = data, true
	}
	query.Data = e.data
	answer, err := resolver.Resolve(ctx, query)
	if err != nil {
		return nil, 0, err
	}
	if answer.NoData != (len(answer.Records) == 0) ||
		len(answer.Records) > e.server.maxDynamic || query.Subnet.IsValid() && int(answer.Scope) > query.Subnet.Addr().BitLen() {
		return nil, 0, ErrUnavailable
	}
	if !answer.ValidUntil.IsZero() {
		if !query.Now.Before(answer.ValidUntil) {
			return nil, 0, ErrUnavailable
		}
		limit = min(limit, ttlRemaining(query.Now, answer.ValidUntil))
	}
	records, err := dynamicRecords(answer.Records, query, limit)
	if err != nil {
		return nil, 0, err
	}
	e.scope = max(e.scope, answer.Scope)
	return records, limit, nil
}

// respond answers from z and continues in the authoritative zone of each alias
// target until it reaches a terminal answer.
func (e *evaluation) respond(ctx context.Context, z *Zone, response *dns.Msg, query Query, display string, do bool) (string, error) {
	firstMatch := ""
	// The terminal lookup does not consume an alias hop.
	for hop, limit := 0, z.maxHops; hop <= limit; hop++ {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if hop > 0 {
			next := e.view.find(query.Name, query.Type)
			if next == nil || next.refused || next != z && query.Subnet.IsValid() {
				return firstMatch, nil
			}
			if next.expired(query.Now) {
				return "", ErrUnavailable
			}
			e.until = earliest(e.until, next.validUntil)
			z = next
			query.Origin = z.origin
		}
		cut := z.cut(query.Name)
		if cut != "" && (query.Name != cut || query.Type != dns.TypeDS) {
			if len(response.Answer) != 0 {
				return firstMatch, nil
			}
			return "delegation", z.referral(response, cut, do)
		}
		response.Authoritative = true
		if dname, found := z.dname(query.Name); found {
			copyDNAME := *dname
			if err := z.appendSigned(&response.Answer, []dns.RR{&copyDNAME}, dname.Hdr.Name, do); err != nil {
				return "", err
			}
			target, valid := dnameTarget(query.Name, dname)
			if !valid {
				response.Rcode = dns.RcodeYXDomain
				return "dname-overflow", nil
			}
			response.Answer = append(response.Answer, &dns.CNAME{Hdr: dns.RR_Header{Name: display, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: dname.Hdr.Ttl}, Target: target})
			if firstMatch == "" {
				firstMatch = "dname"
			}
			if query.Type == dns.TypeCNAME || query.Type == dns.TypeANY {
				return firstMatch, nil
			}
			query.Name, display = target, target
			continue
		}
		sets, matched := z.lookup(query.Name)
		if sets == nil {
			response.Rcode = dns.RcodeNameError
			return "nxdomain", z.negative(response, query, do)
		}
		if firstMatch == "" {
			firstMatch = "exact"
			if matched != query.Name {
				firstMatch = "wildcard"
			}
		}
		if matched != query.Name && do && z.proofs != nil {
			if err := z.appendProofRecords(response, z.proofs.ProofWildcard(query.Name, matched)); err != nil {
				return "", err
			}
		}
		if z.proofs != nil && query.Type == dns.TypeRRSIG && len(sets) > 0 {
			return firstMatch, e.signatures(ctx, z, response, query, display, matched, sets)
		}
		if z.proofs != nil && query.Type == dns.TypeNSEC && len(sets[dns.TypeNSEC]) != 0 {
			set := cloneRecords(sets[dns.TypeNSEC])
			for _, record := range set {
				record.Header().Name = display
			}
			return firstMatch, z.appendSigned(&response.Answer, set, matched, do)
		}
		if aliasSet := sets[dns.TypeCNAME]; len(aliasSet) != 0 {
			alias, ok := aliasSet[0].(*dns.CNAME)
			if !ok {
				return "", ErrZone
			}
			copySet := cloneRecords(aliasSet)
			copySet[0].Header().Name = display
			if err := z.appendSigned(&response.Answer, copySet, matched, do); err != nil {
				return "", err
			}
			if query.Type == dns.TypeCNAME || query.Type == dns.TypeANY {
				return firstMatch, nil
			}
			query.Name, display = alias.Target, alias.Target
			continue
		}
		set, ttl, err := e.terminal(ctx, z, query, matched, sets)
		if err != nil {
			return "", err
		}
		if len(set) == 0 {
			if err = z.negative(response, query, do); err != nil {
				return "", err
			}
			for _, record := range response.Ns {
				record.Header().Ttl = min(record.Header().Ttl, ttl)
			}
			return "nodata", nil
		}
		for _, record := range set {
			record.Header().Name = display
		}
		if err := z.appendSigned(&response.Answer, set, matched, do); err != nil {
			return "", err
		}
		if !query.Subnet.IsValid() {
			z.additional(response, set, do, e.view)
		}
		return firstMatch, nil
	}
	return "", ErrUnavailable
}

// terminal returns the RRset that answers query at matched. Without records
// there is no data, which may be kept no longer than the returned TTL. ANY takes
// the first type that has records for this asker.
func (e *evaluation) terminal(ctx context.Context, z *Zone, query Query, matched string, sets rrsets) ([]dns.RR, uint32, error) {
	typeID, all := query.Type, query.Type == dns.TypeANY
	if all {
		typeID = nextType(sets, 0)
	}
	ttl := uint32(math.MaxUint32)
	for len(sets[typeID]) != 0 {
		resolver := z.dynamic[rrkey{name: matched, typeID: typeID}]
		if resolver == nil {
			return cloneRecords(sets[typeID]), 0, nil
		}
		query.Owner, query.Type = matched, typeID
		set, limit, err := e.resolve(ctx, z, resolver, query, sets[typeID][0].Header().Ttl)
		if err != nil || len(set) != 0 {
			return set, 0, err
		}
		ttl = min(ttl, limit)
		if !all {
			break
		}
		typeID = nextType(sets, typeID)
	}
	return nil, ttl, nil
}

func dnameTarget(name string, dname *dns.DNAME) (string, bool) {
	target, err := Name(strings.TrimSuffix(name, dname.Hdr.Name) + strings.TrimPrefix(dname.Target, "."))
	return target, err == nil
}

// nextType returns the lowest type above after that has records, or zero.
func nextType(sets rrsets, after uint16) uint16 {
	var chosen uint16
	for typeID, set := range sets {
		if len(set) != 0 && typeID > after && (chosen == 0 || typeID < chosen) {
			chosen = typeID
		}
	}
	return chosen
}

func dynamicRecords(records []dns.RR, query Query, limit uint32) ([]dns.RR, error) {
	if len(records) > dns.MaxMsgSize/11 {
		return nil, ErrUnavailable
	}
	var buffer []byte
	result := make([]dns.RR, 0, len(records))
	var ttl uint32
	for i, record := range records {
		if !rrcheck.TypeMatches(record) || !rrcheck.AddressValid(record) || record.Header().Rrtype != query.Type || record.Header().Class != dns.ClassINET {
			return nil, ErrUnavailable
		}
		copyRecord := dns.Copy(record)
		if err := normalizeRecord(copyRecord); err != nil {
			return nil, err
		}
		if query.Type != dns.TypeA && query.Type != dns.TypeAAAA {
			n := dns.Len(copyRecord)
			if n > dns.MaxMsgSize {
				return nil, ErrUnavailable
			}
			if cap(buffer) < n {
				buffer = make([]byte, n)
			}
			end, err := dns.PackRR(copyRecord, buffer[:n], 0, nil, false)
			if err != nil {
				return nil, ErrUnavailable
			}
			if _, _, err = dns.UnpackRR(buffer[:end], 0); err != nil {
				return nil, ErrUnavailable
			}
		}
		if copyRecord.Header().Name != query.Owner && copyRecord.Header().Name != query.Name {
			return nil, ErrUnavailable
		}
		if i == 0 {
			ttl = min(copyRecord.Header().Ttl, limit)
		} else if min(copyRecord.Header().Ttl, limit) != ttl {
			return nil, fmt.Errorf("%w: dynamic RRset has mixed TTL", ErrUnavailable)
		}
		copyRecord.Header().Ttl = ttl
		result = append(result, copyRecord)
	}
	return result, nil
}

func ttlRemaining(now, until time.Time) uint32 {
	seconds := int64(until.Sub(now) / time.Second)
	if seconds <= 0 {
		return 0
	}
	if seconds >= math.MaxInt32 {
		return math.MaxInt32
	}
	return uint32(seconds)
}

func (z *Zone) dname(name string) (*dns.DNAME, bool) {
	for ancestor := parent(name); ancestor != "" && dns.IsSubDomain(z.origin, ancestor); ancestor = parent(ancestor) {
		if set := z.nodes[ancestor][dns.TypeDNAME]; len(set) != 0 {
			record, ok := set[0].(*dns.DNAME)
			return record, ok
		}
	}
	return nil, false
}

func (z *Zone) negative(response *dns.Msg, query Query, do bool) error {
	soa := *z.soa
	if do && z.proofs != nil && response.Ns == nil {
		// SOA and two denial records with one signature each cover a common NXDOMAIN.
		response.Ns = make([]dns.RR, 0, 6)
	}
	start := len(response.Ns)
	if err := z.appendSigned(&response.Ns, []dns.RR{&soa}, z.origin, do); err != nil {
		return err
	}
	for _, rr := range response.Ns[start:] {
		rr.Header().Ttl = min(soa.Hdr.Ttl, soa.Minttl)
	}
	if do && z.proofs != nil {
		return z.appendProofs(response, query.Name, query.Type)
	}
	return nil
}

func (z *Zone) appendProofs(response *dns.Msg, name string, typeID uint16) error {
	// A declared type is denied only to an asker who has no records of it.
	proofs, made := z.proofs.DenialWithout(name, typeID)
	if made == nil {
		return z.appendProofRecords(response, z.proofs.Denial(name, typeID))
	}
	if err := z.appendProofRecords(response, proofs); err != nil {
		return err
	}
	signatures, err := z.signer.SignAtOwner([]dns.RR{made}, made.Header().Name)
	if err != nil {
		return err
	}
	// The expansion of a wildcard may have added the published record already.
	response.Ns = slices.DeleteFunc(response.Ns, func(rr dns.RR) bool {
		kind := rr.Header().Rrtype
		if signature, ok := rr.(*dns.RRSIG); ok {
			kind = signature.TypeCovered
		}
		return kind == made.Header().Rrtype && strings.EqualFold(rr.Header().Name, made.Header().Name)
	})
	response.Ns = append(append(response.Ns, made), signatures...)
	return nil
}

func (z *Zone) appendProofRecords(response *dns.Msg, proofs []dns.RR) error {
	for _, proof := range proofs {
		duplicate := false
		for _, existing := range response.Ns {
			if dns.IsDuplicate(existing, proof) {
				duplicate = true
				break
			}
		}
		if !duplicate {
			if err := z.appendSigned(&response.Ns, []dns.RR{proof}, proof.Header().Name, true); err != nil {
				return err
			}
		}
	}
	return nil
}

// signatures answers an RRSIG query with the signatures of every RRset at the name.
func (e *evaluation) signatures(ctx context.Context, z *Zone, response *dns.Msg, query Query, display, matched string, sets rrsets) error {
	for typeID, records := range sets {
		set := cloneRecords(records)
		if resolver := z.dynamic[rrkey{name: matched, typeID: typeID}]; resolver != nil {
			query.Owner, query.Type = matched, typeID
			var err error
			set, _, err = e.resolve(ctx, z, resolver, query, records[0].Header().Ttl)
			if err != nil {
				return err
			}
			if len(set) == 0 {
				continue
			}
		}
		for _, record := range set {
			record.Header().Name = display
		}
		signatures, err := z.signatures(set, matched)
		if err != nil {
			return err
		}
		response.Answer = append(response.Answer, signatures...)
	}
	return nil
}

func (z *Zone) appendSigned(section *[]dns.RR, records []dns.RR, originalOwner string, do bool) error {
	*section = append(*section, records...)
	if !do || z.proofs == nil || len(records) == 0 {
		return nil
	}
	end := len(*section)
	signatures, err := z.signatures((*section)[end-len(records):end:end], originalOwner)
	if err != nil {
		return err
	}
	*section = append(*section, signatures...)
	return nil
}

func (z *Zone) referral(response *dns.Msg, cut string, do bool) error {
	response.Authoritative = false
	response.Ns = cloneRecords(z.nodes[cut][dns.TypeNS])
	z.additional(response, response.Ns, do, nil)
	if do && z.proofs != nil {
		if ds := z.nodes[cut][dns.TypeDS]; len(ds) != 0 {
			return z.appendSigned(&response.Ns, cloneRecords(ds), cut, true)
		}
		return z.appendProofs(response, cut, dns.TypeDS)
	}
	return nil
}

// additional adds the addresses that z holds for the targets of records. An
// answer passes its catalog to leave out delegated and refused names. A
// referral passes nil and includes glue.
func (z *Zone) additional(response *dns.Msg, records []dns.RR, do bool, view *catalog) {
	var seen map[string]bool
	for _, rr := range records {
		var target string
		switch v := rr.(type) {
		case *dns.NS:
			target = v.Ns
		case *dns.MX:
			target = v.Mx
		case *dns.SVCB:
			if v.Priority == 0 && v.Target == "." {
				continue
			}
			target = v.Target
		case *dns.HTTPS:
			if v.Priority == 0 && v.Target == "." {
				continue
			}
			target = v.Target
		default:
			continue
		}
		if target == "." {
			switch rr.(type) {
			case *dns.SVCB, *dns.HTTPS:
				target = rr.Header().Name
			default:
				continue
			}
		}
		name, err := Name(target)
		if err != nil || !dns.IsSubDomain(z.origin, name) || seen[name] {
			continue
		}
		cut := z.cut(name)
		if view != nil && (cut != "" || view.refuses(name)) {
			continue
		}
		if seen == nil {
			seen = make(map[string]bool)
		}
		seen[name] = true
		for _, kind := range []uint16{dns.TypeA, dns.TypeAAAA} {
			set := z.nodes[name][kind]
			if len(set) == 0 || z.dynamic[rrkey{name: name, typeID: kind}] != nil {
				continue
			}
			start := len(response.Extra)
			if err := z.appendSigned(&response.Extra, cloneRecords(set), name, do && cut == ""); err != nil {
				response.Extra = response.Extra[:start]
			}
		}
	}
}
