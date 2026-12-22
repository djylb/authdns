package dnssec

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/djylb/authdns/internal/rrcheck"
	"github.com/miekg/dns"
)

// Clock supplies all signature and lifecycle time. Tests can use a fake clock.
type Clock interface {
	Now() time.Time
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

// Config controls an immutable key configuration and a bounded signature cache.
// Zero values select 24-hour signatures, 1-hour refresh margin, 5-minute clock
// skew, maximum TTL 86400 and 4096 cached RRsets. Negative CacheEntries disables
// caching. MaxTTL is a declared upper bound for the TTL of every signed RRset.
type Config struct {
	Clock Clock
	// NextChange is when this configuration should be replaced, for example
	// Wait.Until of a key change. It bounds RefreshAt. Zero means unknown.
	NextChange time.Time
	Keys       []Key
	// Signals holds the CDS and CDNSKEY RRsets to publish with the keys. See
	// ChildSignals, DeleteSignals and State.Signals.
	Signals []dns.RR
	// SignedKeys is the output of SignKeySet, made where the key-signing key is
	// held. It supplies the complete DNSKEY RRset, any CDS and CDNSKEY RRsets
	// and their signatures. Keys then holds only zone-signing keys from that
	// set, and Signals must be empty. A set is accepted outside its validity, so
	// that a server can start before its clock is right. KeyLifetime reports
	// the interval during which the entire zone may be served.
	SignedKeys    []dns.RR
	Validity      time.Duration
	RefreshBefore time.Duration
	Skew          time.Duration
	CacheEntries  int
	MaxTTL        uint32
}

type cached struct {
	signatures []dns.RR
	notBefore  time.Time
	refreshAt  time.Time
}

// Stats is a point-in-time snapshot of signature cache activity.
type Stats struct {
	Hits    uint64
	Misses  uint64
	Entries int
}

// Signer signs complete RRsets. It is safe for concurrent use and never keeps
// the caller's RR slices. Key changes create a new Signer for atomic publication
// together with the corresponding zone snapshot; there is no global key store.
type Signer struct {
	origin string
	// published is the DNSKEY RRset followed by any CDS and CDNSKEY RRsets.
	published []dns.RR
	// anchors are the published keys that sign the DNSKEY RRset.
	anchors []dns.DNSKEY
	// external holds the key records that were signed elsewhere, by type.
	external      map[uint16]externalSet
	externalFrom  time.Time
	externalUntil time.Time
	cfg           Config
	mu            sync.Mutex
	cache         map[[32]byte]cached
	order         [][32]byte
	next          int
	hits          uint64
	miss          uint64
}

type externalSet struct {
	signatures []dns.RR
	id         [32]byte
}

// New validates keys, their private/public pairing and algorithm coverage.
func New(config Config) (*Signer, error) { return newSigner(config, true) }

// SignKeySet signs the DNSKEY RRset and Signals where the key-signing key is
// held. Config.Keys lists every published key. Zone-signing keys need no
// private handle here. Pass the records to Config.SignedKeys of each server
// and renew them by RefreshAt. Validity limits how long a server can answer
// without a renewal: when the set expires, a zone compiled with it answers
// nothing any more. It also limits how long a stolen zone-signing key stays
// usable after its removal.
func SignKeySet(config Config) (SignedSnapshot, error) {
	if len(config.SignedKeys) != 0 {
		return SignedSnapshot{}, ErrConfig
	}
	s, err := newSigner(config, false)
	if err != nil {
		return SignedSnapshot{}, err
	}
	records := s.KeyRecords()
	for _, set := range splitKeyRecords(s.published) {
		signatures, signErr := s.Sign(set)
		if signErr != nil {
			return SignedSnapshot{}, signErr
		}
		records = append(records, signatures...)
	}
	deadline, err := s.RefreshAt(records)
	if err != nil {
		return SignedSnapshot{}, err
	}
	return SignedSnapshot{Records: records, RefreshAt: deadline}, nil
}

func newSigner(config Config, data bool) (*Signer, error) {
	cfg := defaults(config)
	const maximumInterval = 1 << 31 * time.Second
	if len(cfg.Keys) == 0 || cfg.Validity < time.Second || cfg.RefreshBefore < 0 || cfg.Skew < 0 ||
		cfg.RefreshBefore >= cfg.Validity || cfg.Validity >= maximumInterval ||
		cfg.Skew >= maximumInterval || cfg.Validity >= maximumInterval-cfg.Skew {
		return nil, ErrConfig
	}
	keys, origin, err := normalizeKeys(cfg.Keys)
	if err != nil {
		return nil, err
	}
	if keys[0].DNSKEY.Hdr.Ttl > cfg.MaxTTL {
		return nil, fmt.Errorf("%w: excessive DNSKEY TTL", ErrKey)
	}
	for _, key := range keys {
		if key.Private != nil {
			if err = validatePair(key); err != nil {
				return nil, err
			}
		} else if key.Role != Standby && (data || key.Role != ZoneSigning) {
			return nil, fmt.Errorf("%w: missing private handle", ErrKey)
		}
	}
	cfg.Keys = keys
	s := &Signer{cfg: cfg, origin: origin, cache: make(map[[32]byte]cached)}
	if len(cfg.SignedKeys) != 0 {
		err = s.importKeys()
	} else {
		err = s.publishKeys()
	}
	if err != nil {
		return nil, err
	}
	if err = validateCoverage(s.published, keys, data, s.external == nil); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Signer) publishKeys() error {
	for i := range s.cfg.Keys {
		public := s.cfg.Keys[i].DNSKEY
		s.published = append(s.published, &public)
		if s.cfg.Keys[i].Role.signsKeys() {
			s.anchors = append(s.anchors, public)
		}
	}
	for _, input := range s.cfg.Signals {
		rr, err := s.keyRecord(input)
		if err != nil {
			return err
		}
		if kind := rr.Header().Rrtype; kind != dns.TypeCDS && kind != dns.TypeCDNSKEY {
			return fmt.Errorf("%w: signal type", ErrKey)
		}
		s.published = append(s.published, rr)
	}
	for _, set := range splitKeyRecords(s.published) {
		if _, err := s.validateRRset(set, s.origin); err != nil {
			return err
		}
	}
	return nil
}

func (s *Signer) keyRecord(input dns.RR) (dns.RR, error) {
	if !rrcheck.TypeMatches(input) || input.Header().Class != dns.ClassINET {
		return nil, ErrKey
	}
	name, err := canonicalName(input.Header().Name)
	if err != nil || name != s.origin {
		return nil, fmt.Errorf("%w: key record outside apex", ErrKey)
	}
	rr := dns.Copy(input)
	rr.Header().Name = name
	return rr, nil
}

// splitKeyRecords groups key records by type, DNSKEY first.
func splitKeyRecords(records []dns.RR) [][]dns.RR {
	var sets [][]dns.RR
	for _, kind := range []uint16{dns.TypeDNSKEY, dns.TypeCDS, dns.TypeCDNSKEY} {
		var set []dns.RR
		for _, rr := range records {
			if rr.Header().Rrtype == kind {
				set = append(set, rr)
			}
		}
		if len(set) != 0 {
			sets = append(sets, set)
		}
	}
	return sets
}

// importKeys verifies the externally signed key records against the DNSKEY
// RRset they carry. The parent DS remains the anchor of that set.
func (s *Signer) importKeys() error {
	if len(s.cfg.Signals) != 0 {
		return fmt.Errorf("%w: signals belong to the signed key set", ErrConfig)
	}
	signatures := make(map[uint16][]*dns.RRSIG)
	for _, input := range s.cfg.SignedKeys {
		rr, err := s.keyRecord(input)
		if err != nil {
			return err
		}
		if sig, ok := rr.(*dns.RRSIG); ok {
			signatures[sig.TypeCovered] = append(signatures[sig.TypeCovered], sig)
			continue
		}
		if !isKeyRecord(rr.Header().Rrtype) {
			return fmt.Errorf("%w: unexpected record in signed key set", ErrKey)
		}
		s.published = append(s.published, rr)
	}
	sets := splitKeyRecords(s.published)
	if len(sets) == 0 || sets[0][0].Header().Rrtype != dns.TypeDNSKEY || len(signatures) != len(sets) {
		return fmt.Errorf("%w: incomplete signed key set", ErrKey)
	}
	for _, rr := range sets[0] {
		if err := validatePublic(rr.(*dns.DNSKEY)); err != nil {
			return err
		}
	}
	for i := range s.cfg.Keys {
		key := &s.cfg.Keys[i]
		if key.Role.signsKeys() {
			return fmt.Errorf("%w: key-signing key beside a signed key set", ErrConfig)
		}
		if !slices.ContainsFunc(sets[0], func(rr dns.RR) bool {
			return samePublicKey(rr.(*dns.DNSKEY), &key.DNSKEY) && rr.Header().Ttl == key.DNSKEY.Hdr.Ttl
		}) {
			return fmt.Errorf("%w: key missing from the signed key set", ErrKey)
		}
	}
	s.external = make(map[uint16]externalSet, len(sets))
	var window rrcheck.SignatureWindow
	for _, set := range sets {
		if err := s.importSet(set, sets[0], signatures[set[0].Header().Rrtype], &window); err != nil {
			return err
		}
	}
	s.externalFrom, s.externalUntil = window.Bounds(s.Now())
	return nil
}

func (s *Signer) importSet(set, public []dns.RR, signatures []*dns.RRSIG, window *rrcheck.SignatureWindow) error {
	kind := set[0].Header().Rrtype
	records, err := s.validateRRset(set, s.origin)
	if err != nil {
		return err
	}
	id, err := cacheIdentity(records)
	if err != nil {
		return err
	}
	imported := externalSet{id: id}
	signedBy := make(map[uint8]bool)
	for _, sig := range signatures {
		if !window.Include(sig) || sig.Hdr.Ttl != set[0].Header().Ttl || sig.OrigTtl != sig.Hdr.Ttl {
			return fmt.Errorf("%w: key record signature validity", ErrRRset)
		}
		i := slices.IndexFunc(public, func(rr dns.RR) bool {
			key := rr.(*dns.DNSKEY)
			return key.KeyTag() == sig.KeyTag && Verify(sig, key, set) == nil
		})
		if i < 0 {
			return fmt.Errorf("%w: key record signature", ErrRRset)
		}
		key := public[i].(*dns.DNSKEY)
		signedBy[key.Algorithm] = true
		if kind == dns.TypeDNSKEY {
			s.anchors = append(s.anchors, *key)
		}
		imported.signatures = append(imported.signatures, sig)
	}
	for _, rr := range public {
		if !signedBy[rr.(*dns.DNSKEY).Algorithm] {
			return fmt.Errorf("%w: key records lack a signature algorithm", ErrRRset)
		}
	}
	s.external[kind] = imported
	return nil
}

func defaults(cfg Config) Config {
	if cfg.Clock == nil {
		cfg.Clock = realClock{}
	}
	if cfg.Validity == 0 {
		cfg.Validity = defaultValidity
	}
	if cfg.RefreshBefore == 0 {
		cfg.RefreshBefore = time.Hour
	}
	if cfg.Skew == 0 {
		cfg.Skew = 5 * time.Minute
	}
	if cfg.CacheEntries == 0 {
		cfg.CacheEntries = 4096
	}
	if cfg.MaxTTL == 0 {
		cfg.MaxTTL = defaultMaxTTL
	}
	return cfg
}

// KeyRecords returns detached copies of the immutable DNSKEY RRset, including
// standby keys, and any CDS and CDNSKEY RRsets. Changing them requires a new
// Signer, published atomically with the zone.
func (s *Signer) KeyRecords() []dns.RR {
	if s == nil {
		return nil
	}
	records := make([]dns.RR, len(s.published))
	for i, rr := range s.published {
		records[i] = dns.Copy(rr)
	}
	return records
}

// Now returns the current signing time.
func (s *Signer) Now() time.Time { return s.cfg.Clock.Now() }

type fixedClock struct{ instant time.Time }

func (c fixedClock) Now() time.Time { return c.instant }

// At returns a publisher with an independent cache and a fixed signing time.
// Use it only for offline preparation. Serving must use the live clock.
func (s *Signer) At(instant time.Time) Publisher {
	cfg := s.cfg
	cfg.Clock = fixedClock{instant}
	return &Signer{
		cfg: cfg, origin: s.origin, published: s.published, anchors: s.anchors,
		external: s.external, externalFrom: s.externalFrom, externalUntil: s.externalUntil,
		cache: make(map[[32]byte]cached),
	}
}

// KeyLifetime returns the replacement deadline and the common serving
// interval of the external key records. Zero times mean no bound.
func (s *Signer) KeyLifetime() (refreshAt, validFrom, validUntil time.Time) {
	refreshAt = s.cfg.NextChange
	if s.external != nil {
		if at := s.externalUntil.Add(-s.cfg.RefreshBefore); refreshAt.IsZero() || at.Before(refreshAt) {
			refreshAt = at
		}
	}
	return refreshAt, s.externalFrom, s.externalUntil
}

// MaximumTTL returns the declared record-TTL bound used to validate RRsets. A
// zone compiler can reject unsupported TTLs before it publishes the zone,
// rather than discovering them during a query.
func (s *Signer) MaximumTTL() uint32 { return s.cfg.MaxTTL }

// DS returns SHA-256 or SHA-384 DS records for the published keys that sign
// the DNSKEY RRset, here or elsewhere. A zero digest selects SHA-256. During a
// key change State.ParentDS tells which of them the parent should hold.
func (s *Signer) DS(digest uint8) ([]*dns.DS, error) { return delegationSigners(s.anchors, digest) }

func delegationSigners(keys []dns.DNSKEY, digest uint8) ([]*dns.DS, error) {
	if digest == 0 {
		digest = dns.SHA256
	}
	if digest != dns.SHA256 && digest != dns.SHA384 {
		return nil, fmt.Errorf("%w: unsupported DS digest", ErrConfig)
	}
	result := make([]*dns.DS, len(keys))
	for i := range keys {
		if result[i] = keys[i].ToDS(digest); result[i] == nil {
			return nil, ErrKey
		}
	}
	return result, nil
}

// Sign returns RRSIGs for a complete, non-empty, homogeneous RRset. It rejects
// RRsets whose owner is outside the configured zone or whose TTL exceeds the
// declared MaxTTL. Outside the external key set's validity it returns
// ErrInactive. Returned records are owned by the caller.
func (s *Signer) Sign(rrset []dns.RR) ([]dns.RR, error) {
	if len(rrset) == 0 || rrcheck.IsNil(rrset[0]) {
		return nil, ErrRRset
	}
	return s.SignAtOwner(rrset, rrset[0].Header().Name)
}

// SignAtOwner signs a wildcard-expanded RRset using its original wildcard
// owner. The RRSIG's owner is the expanded name and Labels retains the wildcard
// semantics. For ordinary RRsets originalOwner must match the response owner.
// A synthesized CNAME from a DNAME is not signed; sign the DNAME RRset instead.
func (s *Signer) SignAtOwner(rrset []dns.RR, originalOwner string) ([]dns.RR, error) {
	records, err := s.validateRRset(rrset, originalOwner)
	if err != nil {
		return nil, err
	}
	id, err := cacheIdentity(records)
	if err != nil {
		return nil, err
	}
	return s.sign(records, id, rrset[0].Header().Name)
}

// PreparedSet pins a detached static RRset and its order-independent wire identity.
type PreparedSet struct {
	signer  *Signer
	records []dns.RR
	id      [32]byte
}

// PrepareSet validates an immutable publication once for repeated online signing.
func (s *Signer) PrepareSet(set []dns.RR) (*PreparedSet, error) {
	if len(set) == 0 || rrcheck.IsNil(set[0]) {
		return nil, ErrRRset
	}
	records, err := s.validateRRset(set, set[0].Header().Name)
	if err != nil {
		return nil, err
	}
	id, err := cacheIdentity(records)
	if err != nil {
		return nil, err
	}
	kind := records[0].Header().Rrtype
	if external, ok := s.external[kind]; ok {
		if external.id != id {
			return nil, fmt.Errorf("%w: differs from the signed key set", ErrRRset)
		}
	} else if !slices.ContainsFunc(s.cfg.Keys, func(key Key) bool { return key.signs(kind) }) {
		return nil, ErrInactive
	}
	return &PreparedSet{signer: s, records: records, id: id}, nil
}

// Sign returns independent signatures, preserving display case and wildcard expansion.
func (p *PreparedSet) Sign(owner string) ([]dns.RR, error) {
	if p == nil || len(p.records) == 0 {
		return nil, ErrRRset
	}
	origin := p.records[0].Header().Name
	if owner != origin {
		name, err := canonicalName(owner)
		if err != nil || name != origin && (!strings.HasPrefix(origin, "*.") || !dns.IsSubDomain(parentName(origin), name) || parentName(origin) == name) {
			return nil, ErrRRset
		}
	}
	return p.signer.sign(p.records, p.id, owner)
}

func (s *Signer) sign(records []dns.RR, id [32]byte, owner string) ([]dns.RR, error) {
	now := s.Now()
	if !rrcheck.ValidAt(now, s.externalFrom, s.externalUntil) {
		return nil, ErrInactive
	}
	kind := records[0].Header().Rrtype
	if external, ok := s.external[kind]; ok {
		if external.id != id {
			return nil, fmt.Errorf("%w: differs from the signed key set", ErrRRset)
		}
		return cloneSignatures(external.signatures, owner), nil
	}
	if signatures := s.load(id, now); signatures != nil {
		return cloneSignatures(signatures, owner), nil
	}
	records, err := normalizeEscapedRecords(records)
	if err != nil {
		return nil, err
	}
	result := make([]dns.RR, 0, len(s.cfg.Keys))
	for _, key := range s.cfg.Keys {
		if !key.signs(kind) {
			continue
		}
		sig := &dns.RRSIG{
			Hdr: dns.RR_Header{Name: records[0].Header().Name, Rrtype: dns.TypeRRSIG,
				Class: dns.ClassINET, Ttl: records[0].Header().Ttl},
			Algorithm: key.DNSKEY.Algorithm, KeyTag: key.DNSKEY.KeyTag(),
			SignerName: key.DNSKEY.Hdr.Name,
			Inception:  dnsTime(now.Add(-s.cfg.Skew)), Expiration: dnsTime(now.Add(s.cfg.Validity)),
		}
		if err := signRR(sig, key.Private, records); err != nil {
			return nil, err
		}
		result = append(result, sig)
	}
	if len(result) == 0 {
		return nil, ErrInactive
	}
	// All keys use the same pair of wire timestamps.
	var window rrcheck.SignatureWindow
	if !window.Include(result[0].(*dns.RRSIG)) {
		return nil, ErrConfig
	}
	from, until := window.Bounds(now)
	finished := s.Now()
	if !rrcheck.ValidAt(finished, from, until) || !rrcheck.ValidAt(finished, s.externalFrom, s.externalUntil) {
		return nil, ErrInactive
	}
	s.save(id, cached{signatures: result, notBefore: from, refreshAt: until.Add(-s.cfg.RefreshBefore)})
	return cloneSignatures(result, owner), nil
}

func (s *Signer) validateRRset(rrset []dns.RR, originalOwner string) ([]dns.RR, error) {
	if len(rrset) == 0 || rrcheck.IsNil(rrset[0]) {
		return nil, ErrRRset
	}
	origin, err := canonicalName(originalOwner)
	if err != nil {
		return nil, err
	}
	first := rrset[0].Header()
	if !dns.IsSubDomain(s.origin, origin) || first.Class != dns.ClassINET ||
		first.Rrtype == dns.TypeRRSIG || first.Rrtype == dns.TypeOPT || first.Rrtype == dns.TypeTSIG ||
		first.Ttl > s.cfg.MaxTTL {
		return nil, ErrRRset
	}
	responseOwner, err := canonicalName(first.Name)
	if err != nil {
		return nil, err
	}
	if origin != responseOwner {
		if !strings.HasPrefix(origin, "*.") || !dns.IsSubDomain(origin[2:], responseOwner) ||
			responseOwner == origin[2:] {
			return nil, fmt.Errorf("%w: invalid wildcard owner", ErrRRset)
		}
	}
	result := make([]dns.RR, 0, len(rrset))
	for _, rr := range rrset {
		if rrcheck.IsNil(rr) {
			return nil, ErrRRset
		}
		header := rr.Header()
		headerName, nameErr := canonicalName(header.Name)
		if nameErr != nil || headerName != responseOwner || header.Class != first.Class ||
			header.Rrtype != first.Rrtype || header.Ttl != first.Ttl {
			return nil, ErrRRset
		}
		copyRR := dns.Copy(rr)
		copyRR.Header().Name = origin
		// An ordinary label beginning with '*' is not a wildcard. Use its
		// equivalent escaped presentation so the upstream signer does not
		// treat an ordinary label as the one-label wildcard owner.
		if strings.HasPrefix(origin, "*") && !strings.HasPrefix(origin, "*.") {
			copyRR.Header().Name = "\\042" + origin[1:]
		}
		result = append(result, copyRR)
	}
	return result, nil
}

func dnsTime(t time.Time) uint32 {
	// RFC 4034 signature times use seconds modulo 2^32. Validity spans are
	// restricted below half the serial space, including the backdating window.
	return uint32(t.Unix() & 0xffffffff)
}

func normalizeEscapedRecords(records []dns.RR) ([]dns.RR, error) {
	escaped := false
	for _, rr := range records {
		escaped = escaped || strings.Contains(rr.String(), "\\")
	}
	if !escaped {
		return records, nil
	}
	// Decode equivalent presentation escapes before canonical RDATA signing.
	// This cold path uses the mature wire codec; ordinary answers do not pay
	// its allocations, and no alternative canonical DNSSEC encoder is kept.
	message := &dns.Msg{Answer: records}
	wire, err := message.Pack()
	if err != nil {
		return nil, err
	}
	var decoded dns.Msg
	if err := decoded.Unpack(wire); err != nil {
		return nil, err
	}
	for _, rr := range decoded.Answer {
		name := rr.Header().Name
		if strings.HasPrefix(name, "*") && !strings.HasPrefix(name, "*.") {
			rr.Header().Name = "\\042" + name[1:]
		}
	}
	return decoded.Answer, nil
}

func cacheIdentity(records []dns.RR) ([32]byte, error) {
	var stack [4][32]byte
	parts := stack[:0]
	var scratch [512]byte
	for _, rr := range records {
		buf := scratch[:]
		if n := dns.Len(rr); n > len(buf) {
			buf = make([]byte, n)
		}
		end, err := dns.PackRR(rr, buf, 0, nil, false)
		if err != nil {
			return [32]byte{}, err
		}
		parts = append(parts, sha256.Sum256(buf[:end]))
	}
	if len(parts) == 1 {
		return parts[0], nil
	}
	slices.SortFunc(parts, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	h := sha256.New()
	for i := range parts {
		h.Write(parts[i][:])
	}
	var id [32]byte
	h.Sum(id[:0])
	return id, nil
}

func cloneSignatures(records []dns.RR, owner string) []dns.RR {
	result := make([]dns.RR, 0, len(records))
	for _, rr := range records {
		copyRR := dns.Copy(rr)
		copyRR.Header().Name = owner
		result = append(result, copyRR)
	}
	return result
}

func (s *Signer) load(identity [32]byte, now time.Time) []dns.RR {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, exists := s.cache[identity]
	if exists && rrcheck.ValidAt(now, entry.notBefore, entry.refreshAt) {
		s.hits++
		return entry.signatures
	}
	s.miss++
	return nil
}

func (s *Signer) save(identity [32]byte, entry cached) {
	if s.cfg.CacheEntries < 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.cache[identity]; exists {
		s.cache[identity] = entry
		return
	}
	if len(s.order) < s.cfg.CacheEntries {
		s.order = append(s.order, identity)
	} else {
		delete(s.cache, s.order[s.next])
		s.order[s.next] = identity
		s.next = (s.next + 1) % len(s.order)
	}
	s.cache[identity] = entry
}

// Stats returns counters without exposing records, query names or client data.
func (s *Signer) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Stats{Hits: s.hits, Misses: s.miss, Entries: len(s.cache)}
}
