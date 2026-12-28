package authdns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync/atomic"

	"github.com/djylb/authdns/internal/canonical"
	"github.com/djylb/authdns/internal/rrcheck"
	"github.com/djylb/authdns/internal/transaction"
	"github.com/djylb/authdns/transfer"
	"github.com/djylb/authdns/tsig"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

// UpdateError is an error that selects the DNS response code of an update.
// UpdateConfig callbacks return it, possibly wrapped, to report a specific
// outcome.
type UpdateError int

// Error returns the mnemonic of the response code.
func (c UpdateError) Error() string { return "authdns: update answered " + dns.RcodeToString[int(c)] }

// UpdateRequest is one authenticated and well-formed RFC 2136 message. Names
// are canonical and lie within Origin. Callbacks must not modify the records.
type UpdateRequest struct {
	// KeyName is the canonical name of the key that signed the message.
	KeyName string
	Origin  string
	// Prerequisites and Changes are the message sections in wire form: the
	// class of each record selects its operation.
	Prerequisites []dns.RR
	Changes       []dns.RR
	Client        Client
}

// Check evaluates the prerequisites against the complete published records of
// the zone, including generated records. Use the editable input for Apply.
// A failed prerequisite is reported as an UpdateError.
func (r UpdateRequest) Check(records []dns.RR) error {
	records, err := normalizedRecords(records)
	if err != nil {
		return err
	}
	return r.check(records)
}

func (r UpdateRequest) check(records []dns.RR) error {
	if code := prerequisites(records, r.Prerequisites); code != dns.RcodeSuccess {
		return UpdateError(code)
	}
	return nil
}

// Apply returns the records after all changes, without evaluating the
// prerequisites, and whether anything changed. The input is not modified. The
// last accepted addition sets the TTL of its entire RRset. If the records
// include the SOA and the changes do not already advance it, Apply does. An SOA
// whose serial does not follow both the current one and the one before the
// request is ignored (RFC 2136 section 3.4.2.2, RFC 1982 section 3.2). Changes
// that together leave every RRset and TTL as it was change nothing.
func (r UpdateRequest) Apply(records []dns.RR) ([]dns.RR, bool, error) {
	records, err := normalizedRecords(records)
	if err != nil {
		return nil, false, err
	}
	result, changed := r.apply(records)
	return result, changed, nil
}

// apply consumes records.
func (r UpdateRequest) apply(records []dns.RR) ([]dns.RR, bool) {
	soaIndex := func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeSOA }
	var before uint32
	if i := slices.IndexFunc(records, soaIndex); i >= 0 {
		before = records[i].(*dns.SOA).Serial
	}
	records, changed := applyEdits(records, r.Origin, r.Changes)
	if !changed {
		return records, false
	}
	if i := slices.IndexFunc(records, soaIndex); i >= 0 {
		if soa := records[i].(*dns.SOA); soa.Serial == before {
			soa.Serial = transfer.NextSerial(before)
		}
	}
	return records, true
}

func normalizedRecords(records []dns.RR) ([]dns.RR, error) {
	result := make([]dns.RR, len(records))
	for i, rr := range records {
		if !rrcheck.TypeMatches(rr) {
			return nil, ErrZone
		}
		result[i] = dns.Copy(rr)
		if err := normalizeRecord(result[i]); err != nil {
			return nil, err
		}
	}
	return result, nil
}

// UpdateRule permits a key from a source prefix to change one zone. Empty
// Owner and Types mean all names and all editable types respectively. Only a
// rule without type restrictions allows deletion of an entire name.
type UpdateRule struct {
	Prefix  netip.Prefix
	KeyName string
	Origin  string
	Owner   string
	// Below extends the rule from Owner to every name below it.
	Below bool
	Types []uint16
}

func (r UpdateRule) covers(name string, kind uint16) bool {
	owned := r.Owner == "" || name == r.Owner || r.Below && dns.IsSubDomain(r.Owner, name)
	return owned && (len(r.Types) == 0 || slices.Contains(r.Types, kind))
}

// AuthorizeRules returns an UpdatePolicy.Authorize function that accepts a
// request when the rules for its key, source and zone cover the owner and type
// of every prerequisite and change.
func AuthorizeRules(rules ...UpdateRule) (func(context.Context, UpdateRequest) error, error) {
	rules = slices.Clone(rules)
	for i := range rules {
		r := &rules[i]
		var err error
		if r.KeyName, err = Name(r.KeyName); err != nil {
			return nil, fmt.Errorf("%w: update key: %w", ErrConfig, err)
		}
		if !r.Prefix.IsValid() || r.Prefix != r.Prefix.Masked() || r.Prefix.Addr().Is4In6() {
			return nil, fmt.Errorf("%w: update source", ErrConfig)
		}
		if r.Origin, err = Name(r.Origin); err != nil {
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
			return nil, fmt.Errorf("%w: update type ANY", ErrConfig)
		}
	}
	return func(_ context.Context, request UpdateRequest) error {
		matching := make([]UpdateRule, 0, 1)
		for _, r := range rules {
			if r.KeyName == request.KeyName && r.Origin == request.Origin && r.Prefix.Contains(request.Client.Address) {
				matching = append(matching, r)
			}
		}
		if len(matching) == 0 {
			return UpdateError(dns.RcodeRefused)
		}
		for _, section := range [][]dns.RR{request.Prerequisites, request.Changes} {
			for _, rr := range section {
				h := rr.Header()
				if !slices.ContainsFunc(matching, func(r UpdateRule) bool { return r.covers(h.Name, h.Rrtype) }) {
					return UpdateError(dns.RcodeRefused)
				}
			}
		}
		return nil
	}, nil
}

// UpdatePolicy holds the credentials and permissions of an UpdateHandler. Key
// names must be unique across TSIG and SIG(0). The zero value refuses every
// request.
type UpdatePolicy struct {
	Keys       []tsig.Key
	PublicKeys []dns.KEY
	// ResponseKey signs replies to authenticated SIG(0) requests.
	ResponseKey *SIG0Key
	// Authorize decides whether an authenticated request may proceed. An error
	// refuses it. Use AuthorizeRules for a static list. Nil refuses all.
	Authorize func(context.Context, UpdateRequest) error
}

// UpdateConfig connects an UpdateHandler to the owner of the zone data.
type UpdateConfig struct {
	Policy UpdatePolicy
	// Commit checks the prerequisites and stores the changes in one atomic
	// operation. An error other than an UpdateError is answered with SERVFAIL.
	// Use Server.CommitUpdate for a server created with Open.
	Commit func(context.Context, UpdateRequest) error
	Clock  timeshim.Clock
}

// UpdateService answers complete UPDATE packets for a listener. UpdateHandler
// implements it. Another implementation can relay the packet to a primary and
// return its signed reply unchanged. A listener calls it in one of the slots of
// Limits.Services, beside its query workers, with a context that ends after
// NetworkOptions.ServiceTimeout and must be honored. The packet is valid only
// during the call. An error means that the packet gets no reply.
//
// Such a relay cannot check signatures. Client.Verified tells whether the source
// address is genuine, so that it can restrict the others. A client that sends
// updates over UDP without a cookie, as nsupdate does, then needs a stream
// (nsupdate -v), because it does not accept an unsigned refusal.
type UpdateService interface {
	ServeUpdate(ctx context.Context, packet []byte, client Client) ([]byte, error)
}

// UpdateHandler authenticates RFC 2136 requests, asks the policy for
// permission and passes them to the commit callback. Requests may run
// concurrently. It holds no lock while calling back.
type UpdateHandler struct {
	policy atomic.Pointer[updatePolicy]
	commit func(context.Context, UpdateRequest) error
	clock  timeshim.Clock
}

// updatePolicy is the validated immutable form that one request pins.
type updatePolicy struct {
	keys      transaction.Keyring
	public    map[string]*dns.KEY
	response  *SIG0Key
	authorize func(context.Context, UpdateRequest) error
}

// NewUpdateHandler validates the configuration for NetworkOptions.Updates.
func NewUpdateHandler(config UpdateConfig) (*UpdateHandler, error) {
	if config.Commit == nil {
		return nil, fmt.Errorf("%w: missing update commit", ErrConfig)
	}
	h := &UpdateHandler{commit: config.Commit, clock: timeshim.Or(config.Clock)}
	if err := h.SetPolicy(config.Policy); err != nil {
		return nil, err
	}
	return h, nil
}

// SetPolicy atomically replaces all credentials and permissions. A request
// keeps the policy it started with. An invalid policy leaves the current one
// in place.
func (h *UpdateHandler) SetPolicy(input UpdatePolicy) error {
	keys, err := transaction.NewKeyring(input.Keys)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConfig, err)
	}
	p := &updatePolicy{keys: keys, public: make(map[string]*dns.KEY, len(input.PublicKeys)), authorize: input.Authorize}
	if input.ResponseKey != nil {
		k := *input.ResponseKey
		if !k.valid() {
			return fmt.Errorf("%w: response key", ErrConfig)
		}
		p.response = &k
	}
	for _, k := range input.PublicKeys {
		name, nameErr := Name(k.Hdr.Name)
		_, shared := keys[name]
		if nameErr != nil || shared || p.public[name] != nil || k.PublicKey == "" || !validSIG0(k) {
			return fmt.Errorf("%w: public key", ErrConfig)
		}
		k.Hdr.Name = name
		p.public[name] = &k
	}
	h.policy.Store(p)
	return nil
}

// ServeUpdate verifies a complete UPDATE packet and encodes the transaction
// response. Client.Transport selects the datagram or stream size budget.
func (h *UpdateHandler) ServeUpdate(ctx context.Context, packet []byte, client Client) ([]byte, error) {
	m := new(dns.Msg)
	if len(packet) > dns.MaxMsgSize || m.Unpack(packet) != nil || m.Response || m.Opcode != dns.OpcodeUpdate {
		return nil, ErrPacket
	}
	policy := h.policy.Load()
	client.Address = client.Address.Unmap()
	limit := transaction.Limit(m)
	if client.Transport.IsStream() {
		limit = dns.MaxMsgSize
	}
	request := transaction.NewRequest(ctx, m, packet)
	sig := m.IsTsig()
	if sig == nil {
		key := policy.verifySIG0(m, packet, h.clock.Now())
		if key == "" {
			return nil, ErrPacket
		}
		reply := request.Reply(h.process(ctx, policy, request, client, key))
		if policy.response != nil {
			return policy.response.sign(packet, reply, limit, h.clock.Now())
		}
		return reply.Pack()
	}
	now := h.clock.Now()
	key, credential, reply := request.Check(packet, now, policy.keys.Source())
	if reply == nil {
		reply = request.Reply(h.process(ctx, policy, request, client, key))
		reply.SetTsig(sig.Hdr.Name, credential.Algorithm, sig.Fudge, now.Unix())
	}
	encoded, _, err := transaction.Encode(reply, credential.Secret, sig.MAC, false, limit)
	return encoded, err
}

func (h *UpdateHandler) process(ctx context.Context, policy *updatePolicy, m transaction.Request, client Client, key string) int {
	if m.Code != 0 {
		return m.Code
	}
	request, code := parseUpdate(m.Msg)
	if code != dns.RcodeSuccess {
		return code
	}
	request.KeyName, request.Client = key, client
	if policy.authorize == nil {
		return dns.RcodeRefused
	}
	if err := policy.authorize(ctx, request); err != nil {
		return updateCode(err, dns.RcodeRefused)
	}
	return updateCode(h.commit(ctx, request), dns.RcodeServerFailure)
}

func updateCode(err error, fallback int) int {
	if err == nil {
		return dns.RcodeSuccess
	}
	// A callback error can never turn into a success reply.
	if code, ok := errors.AsType[UpdateError](err); ok && code != dns.RcodeSuccess {
		return int(code)
	}
	return fallback
}

// parseUpdate validates the sections of an authenticated message and
// canonicalizes its records in place.
func parseUpdate(m *dns.Msg) (UpdateRequest, int) {
	var request UpdateRequest
	if len(m.Question) != 1 || m.Question[0].Qtype != dns.TypeSOA || m.Question[0].Qclass != dns.ClassINET {
		return request, dns.RcodeFormatError
	}
	origin, err := Name(m.Question[0].Name)
	if err != nil {
		return request, dns.RcodeFormatError
	}
	for i, section := range [][]dns.RR{m.Answer, m.Ns} {
		for _, rr := range section {
			if code := parseUpdateRecord(origin, rr, i == 0); code != dns.RcodeSuccess {
				return request, code
			}
		}
	}
	request.Origin, request.Prerequisites, request.Changes = origin, m.Answer, m.Ns
	return request, dns.RcodeSuccess
}

// updateType excludes message metadata from both zone data sections. An
// empty SIG prerequisite names the RRset, not a transaction signature.
func updateType(rr dns.RR) bool {
	h := rr.Header()
	if h.Rrtype == dns.TypeANY {
		return h.Class != dns.ClassINET
	}
	if sig, ok := rr.(*dns.SIG); ok && sig.TypeCovered == 0 && (h.Class == dns.ClassINET || h.Rdlength != 0) {
		return false
	}
	return rrcheck.Publishable(h.Rrtype)
}

func parseUpdateRecord(origin string, rr dns.RR, prerequisite bool) int {
	hdr := rr.Header()
	var err error
	hdr.Name, err = Name(hdr.Name)
	if err != nil {
		return dns.RcodeFormatError
	}
	if !dns.IsSubDomain(origin, hdr.Name) {
		return dns.RcodeNotZone
	}
	if !updateType(rr) {
		return dns.RcodeFormatError
	}
	if !prerequisite {
		switch hdr.Rrtype {
		case dns.TypeDNSKEY, dns.TypeNSEC, dns.TypeNSEC3, dns.TypeNSEC3PARAM, dns.TypeRRSIG:
			return dns.RcodeRefused
		default:
		}
	}
	if (prerequisite || hdr.Class != dns.ClassINET) && hdr.Ttl != 0 {
		return dns.RcodeFormatError
	}
	switch hdr.Class {
	case dns.ClassANY, dns.ClassNONE:
		if prerequisite || hdr.Class == dns.ClassANY {
			if hdr.Rdlength != 0 {
				return dns.RcodeFormatError
			}
			return dns.RcodeSuccess
		}
	case dns.ClassINET:
	default:
		return dns.RcodeFormatError
	}
	if hdr.Rrtype == dns.TypeANY || normalizeRecord(rr) != nil || !rrcheck.AddressValid(rr) || hdr.Rrtype == typeWKS && len(recordData(rr)) < 5 {
		return dns.RcodeFormatError
	}
	return dns.RcodeSuccess
}

// CommitUpdate is the UpdateConfig.Commit callback of a server created with
// Open. It evaluates the prerequisites again if another local publication
// wins. It returns ErrSignalInput, which is answered with SERVFAIL, while the
// stored input of a signed zone holds apex CDS or CDNSKEY records, unless the
// update deletes them.
func (s *Server) CommitUpdate(ctx context.Context, request UpdateRequest) error {
	if s.db == nil {
		return ErrZone
	}
	for {
		view := s.view.Load()
		zone := view.zones[request.Origin]
		if zone == nil || zone.refused {
			return UpdateError(dns.RcodeNotAuth)
		}
		if zone.expired(s.clock.Now()) {
			return ErrUnavailable
		}
		// Pin both views to this revision. The journal includes generated
		// records, signatures and denial proofs that the editor must omit.
		if len(request.Prerequisites) != 0 {
			image, ok := view.journal.Load(request.Origin)
			if !ok {
				return ErrUnavailable
			}
			if err := request.check(image.Records()); err != nil {
				return err
			}
		}
		input := zone.editable()
		if zone.generates(input, request.Changes) {
			return UpdateError(dns.RcodeRefused)
		}
		records, changed := request.apply(input)
		if !changed {
			return nil
		}
		err := s.commit(ctx, view.revision, request.KeyName, ZoneConfig{Origin: request.Origin, Records: records, MaxAliasHops: zone.maxHops, ValidUntil: zone.lease})
		if errors.Is(err, ErrRevision) && s.view.Load() != view && ctx.Err() == nil {
			continue
		}
		// The stored input has what only the signer may supply, and the
		// request did not remove it.
		if err = zone.stored(err, input); errors.Is(err, ErrSignalInput) {
			return err
		}
		// The policy generates an RRset that the request adds.
		if errors.Is(err, errGenerated) {
			return UpdateError(dns.RcodeRefused)
		}
		return err
	}
}

// generates reports whether a change names an apex CDS, CDNSKEY or ZONEMD
// RRset that is published without being part of the editable input. The
// publication policy owns it (RFC 7344 section 4.1, RFC 8976 section 2), so
// that no update can store a hidden record which a later policy would publish.
func (z *Zone) generates(input, changes []dns.RR) bool {
	for _, change := range changes {
		h := change.Header()
		if h.Name != z.origin || h.Rrtype != dns.TypeZONEMD && !isSignal(change) {
			continue
		}
		editable := slices.ContainsFunc(input, func(rr dns.RR) bool {
			return rr.Header().Rrtype == h.Rrtype && rr.Header().Name == z.origin
		})
		if !editable && len(z.nodes[z.origin][h.Rrtype]) != 0 {
			return true
		}
	}
	return false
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
		if !updateType(rr) {
			return dns.RcodeFormatError
		}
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
			// RFC 2136 section 3.2.5 compares the collected RRsets only
			// after every other prerequisite.
			data := recordData(rr)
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
		for data := range values {
			if !sets[id][data] {
				return dns.RcodeNXRrset
			}
		}
	}
	return 0
}

type editSet struct {
	ttl       uint32
	positions map[string]int
	// original holds the data before the first change of the RRset, and touched
	// is set from then on.
	original    map[string]bool
	originalTTL uint32
	touched     bool
}

// touch remembers the state before the first change.
func (s *editSet) touch(records []dns.RR) {
	if s.touched {
		return
	}
	s.touched, s.originalTTL = true, s.ttl
	s.original = make(map[string]bool, len(s.positions))
	for _, i := range s.positions {
		s.original[recordData(records[i])] = true
	}
}

// changed compares the net result, ignoring the order of records.
func (s *editSet) changed(records []dns.RR) bool {
	if len(s.positions) == 0 && len(s.original) == 0 {
		return false
	}
	if s.ttl != s.originalTTL || len(s.positions) != len(s.original) {
		return true
	}
	for _, i := range s.positions {
		if !s.original[recordData(records[i])] {
			return true
		}
	}
	return false
}

// editKey identifies a record within its RRset: an addition replaces the
// record with the same key.
func editKey(rr dns.RR) string {
	switch rr.Header().Rrtype {
	case dns.TypeCNAME, dns.TypeSOA:
		return ""
	}
	return recordData(rr)
}

// wksKey is the address and protocol of a WKS record. RFC 2136 section
// 3.4.2.2 has an addition replace the records that match in both. A zone may
// hold several of them, so they are not one position of the index. Deletion
// by value and prerequisites compare the complete RDATA.
func wksKey(data string) string { return data[:min(len(data), 5)] }

// applyEdits returns the records after ops in order, and whether their net result
// differs. It returns the records themselves if it does not.
func applyEdits(records []dns.RR, origin string, ops []dns.RR) ([]dns.RR, bool) {
	if len(ops) == 0 {
		return records, false
	}
	edited := slices.Clone(records)
	// A set without positions does not exist, but keeps its original data.
	names := make(map[string]map[uint16]*editSet)
	at := func(name string, kind uint16) *editSet {
		if names[name] == nil {
			names[name] = make(map[uint16]*editSet)
		}
		set := names[name][kind]
		if set == nil {
			set = &editSet{positions: make(map[string]int)}
			names[name][kind] = set
		}
		return set
	}
	var start uint32
	for i, rr := range edited {
		h := rr.Header()
		set := at(h.Name, h.Rrtype)
		set.ttl = h.Ttl
		set.positions[editKey(rr)] = i
		if soa, ok := rr.(*dns.SOA); ok {
			start = soa.Serial
		}
	}
	exists := func(name string, only func(uint16) bool) bool {
		for kind, set := range names[name] {
			if len(set.positions) != 0 && only(kind) {
				return true
			}
		}
		return false
	}
	for _, input := range ops {
		op := dns.Copy(input)
		h := op.Header()
		name, kind, class := h.Name, h.Rrtype, h.Class
		h.Class = dns.ClassINET
		if class != dns.ClassINET {
			remove := func(k uint16, s *editSet) {
				if len(s.positions) == 0 || name == origin && (k == dns.TypeSOA || k == dns.TypeNS && (class == dns.ClassANY || len(s.positions) == 1)) {
					return
				}
				if class == dns.ClassANY {
					s.touch(edited)
					for _, i := range s.positions {
						edited[i] = nil
					}
					clear(s.positions)
					return
				}
				key := editKey(op)
				if i, found := s.positions[key]; found && recordData(edited[i]) == recordData(op) {
					s.touch(edited)
					edited[i] = nil
					delete(s.positions, key)
				}
			}
			if kind != dns.TypeANY {
				remove(kind, at(name, kind))
				continue
			}
			for k, s := range names[name] {
				remove(k, s)
			}
			continue
		}
		set := at(name, kind)
		if kind == dns.TypeSOA && name != origin || len(set.positions) == 0 && exists(name, func(other uint16) bool { return other == dns.TypeCNAME || kind == dns.TypeCNAME }) {
			continue
		}
		position, replaces := set.positions[editKey(op)]
		// Each step must also follow the serial before the request: steps
		// that are ordered one by one can add up to half the serial space,
		// where RFC 1982 section 3.2 defines no order.
		if soa, ok := op.(*dns.SOA); ok && replaces &&
			(!transfer.SerialAfter(soa.Serial, edited[position].(*dns.SOA).Serial) || !transfer.SerialAfter(soa.Serial, start)) {
			continue
		}
		set.touch(edited)
		set.ttl = h.Ttl
		if kind == typeWKS {
			data := recordData(op)
			for key, i := range set.positions {
				if key != data && wksKey(key) == wksKey(data) {
					edited[i] = nil
					delete(set.positions, key)
				}
			}
		}
		if replaces {
			edited[position] = op
			continue
		}
		set.positions[editKey(op)] = len(edited)
		edited = append(edited, op)
	}
	// Even a net no-op can leave intermediate TTLs in edited when
	// another RRset changes (RFC 2136 §7.12, RFC 2181 §5.2). Visit every
	// survivor, including records sharing a WKS replacement key.
	for _, rr := range edited {
		if rr != nil {
			h := rr.Header()
			if set := names[h.Name][h.Rrtype]; set.touched {
				h.Ttl = set.ttl
			}
		}
	}
	for _, sets := range names {
		for _, set := range sets {
			if set.touched && set.changed(edited) {
				return slices.DeleteFunc(edited, func(rr dns.RR) bool { return rr == nil }), true
			}
		}
	}
	return records, false
}
