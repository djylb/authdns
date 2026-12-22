package dnssec

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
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
// caching. MaxTTL is a declared upper bound used for safe key retirement.
type Config struct {
	Clock         Clock
	Keys          []Key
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
	transition time.Time
	cfg        Config
	mu         sync.Mutex
	cache      map[[32]byte]cached
	order      [][32]byte
	next       int
	hits       uint64
	miss       uint64
}

// New validates keys, their private/public pairing and the lifecycle schedule.
func New(config Config) (*Signer, error) {
	cfg := defaults(config)
	const maximumInterval = 1 << 31 * time.Second
	if len(cfg.Keys) == 0 || cfg.Validity < time.Second || cfg.RefreshBefore < 0 || cfg.Skew < 0 ||
		cfg.RefreshBefore >= cfg.Validity || cfg.Validity >= maximumInterval ||
		cfg.Skew >= maximumInterval || cfg.Validity >= maximumInterval-cfg.Skew {
		return nil, ErrConfig
	}
	cfg.Keys = slices.Clone(cfg.Keys)
	origin, err := canonicalName(cfg.Keys[0].DNSKEY.Hdr.Name)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(cfg.Keys))
	now := cfg.Clock.Now()
	retained := make([]Key, 0, len(cfg.Keys))
	ttl := cfg.Keys[0].DNSKEY.Hdr.Ttl
	for i := range cfg.Keys {
		key := &cfg.Keys[i]
		var nameErr error
		key.DNSKEY.Hdr.Name, nameErr = canonicalName(key.DNSKEY.Hdr.Name)
		if nameErr != nil {
			return nil, nameErr
		}
		if key.DNSKEY.Hdr.Name != origin {
			return nil, fmt.Errorf("%w: mixed zones", ErrKey)
		}
		if key.DNSKEY.Hdr.Ttl != ttl || ttl > cfg.MaxTTL {
			return nil, fmt.Errorf("%w: inconsistent or excessive DNSKEY TTL", ErrKey)
		}
		if !key.PublishAt.IsZero() && now.Before(key.PublishAt) {
			return nil, fmt.Errorf("%w: future publication requires a new snapshot", ErrKey)
		}
		if _, exists := seen[key.DNSKEY.PublicKey]; exists {
			return nil, fmt.Errorf("%w: duplicate key", ErrKey)
		}
		seen[key.DNSKEY.PublicKey] = struct{}{}
		if err := validateKey(*key, cfg); err != nil {
			return nil, err
		}
		if key.RemoveAt.IsZero() || now.Before(key.RemoveAt) {
			retained = append(retained, *key)
		}
	}
	if len(retained) == 0 {
		return nil, ErrInactive
	}
	cfg.Keys = retained
	hasDataKey, hasDNSKEY := false, false
	for _, key := range retained {
		hasDataKey = hasDataKey || key.active(now, dns.TypeA)
		hasDNSKEY = hasDNSKEY || key.active(now, dns.TypeDNSKEY)
	}
	if !hasDataKey || !hasDNSKEY {
		return nil, ErrInactive
	}
	if err := validateCoverage(retained, now); err != nil {
		return nil, err
	}
	return &Signer{cfg: cfg, cache: make(map[[32]byte]cached)}, nil
}

func validateCoverage(keys []Key, now time.Time) error {
	events := make([]time.Time, 0, 2*len(keys))
	for _, key := range keys {
		for _, event := range []time.Time{key.ActivateAt, key.RetireAt} {
			if event.After(now) {
				events = append(events, event)
			}
		}
	}
	for _, event := range append(events, now) {
		coverage := make(map[uint8]uint8)
		for _, key := range keys {
			alg := key.DNSKEY.Algorithm
			mask := coverage[alg]
			if key.active(event, dns.TypeA) {
				mask |= 1
			}
			if key.active(event, dns.TypeDNSKEY) {
				mask |= 2
			}
			coverage[alg] = mask
		}
		for _, mask := range coverage {
			if mask != 3 {
				return fmt.Errorf("%w: algorithm signing gap", ErrConfig)
			}
		}
	}
	return nil
}

func defaults(cfg Config) Config {
	if cfg.Clock == nil {
		cfg.Clock = realClock{}
	}
	if cfg.Validity == 0 {
		cfg.Validity = 24 * time.Hour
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
		cfg.MaxTTL = 86400
	}
	return cfg
}

// DNSKEYs returns detached copies of the immutable published key set, including
// keys which are prepublished or retained after retirement. Publication and
// removal require constructing a new Signer and atomically publishing the new
// DNSKEY RRset and zone together; a running snapshot never changes its key set.
func (s *Signer) DNSKEYs() []dns.RR {
	if s == nil {
		return nil
	}
	keys := make([]dns.RR, 0, len(s.cfg.Keys))
	for _, key := range s.cfg.Keys {
		public := key.DNSKEY
		keys = append(keys, &public)
	}
	return keys
}

// MaximumTTL returns the declared record-TTL bound used to validate RRsets and
// retention intervals. A zone compiler can reject unsupported TTLs before it
// publishes the zone, rather than discovering them during a query.
func (s *Signer) MaximumTTL() uint32 { return s.cfg.MaxTTL }

// DS returns SHA-256 or SHA-384 DS records for currently published keys that
// sign DNSKEY. A zero digest selects SHA-256. The caller chooses which DS to
// publish at the parent and records the registrar's confirmed state separately.
func (s *Signer) DS(digest uint8) ([]*dns.DS, error) {
	if digest == 0 {
		digest = dns.SHA256
	}
	if digest != dns.SHA256 && digest != dns.SHA384 {
		return nil, fmt.Errorf("%w: unsupported DS digest", ErrConfig)
	}
	result := make([]*dns.DS, 0, len(s.cfg.Keys))
	for _, key := range s.cfg.Keys {
		if key.Role != ZoneSigning {
			if record := key.DNSKEY.ToDS(digest); record != nil {
				result = append(result, record)
			}
		}
	}
	if len(result) == 0 {
		return nil, ErrInactive
	}
	return result, nil
}

// Sign returns RRSIGs for a complete, non-empty, homogeneous RRset. It rejects
// RRsets whose owner is outside the configured zone or whose TTL exceeds the
// declared MaxTTL. Returned records are owned by the caller.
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
	now := s.cfg.Clock.Now()
	kind := records[0].Header().Rrtype
	// The cache is private to this immutable key configuration. Encode the
	// active indices so lifecycle transitions never reuse the wrong signatures.
	var scratch [64]byte
	active := append(scratch[:0], id[:]...)
	for i := range s.cfg.Keys {
		if s.cfg.Keys[i].active(now, kind) {
			active = binary.BigEndian.AppendUint64(active, uint64(i))
		}
	}
	if len(active) == len(id) {
		return nil, ErrInactive
	}
	identity := sha256.Sum256(active)
	if signatures := s.load(identity, now); signatures != nil {
		return cloneSignatures(signatures, owner), nil
	}
	records, err := normalizeEscapedRecords(records)
	if err != nil {
		return nil, err
	}
	result := make([]dns.RR, 0, len(s.cfg.Keys))
	refreshAt := now.Add(s.cfg.Validity).Truncate(time.Second).Add(-s.cfg.RefreshBefore)
	for _, key := range s.cfg.Keys {
		if !key.active(now, kind) {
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
		if !key.RetireAt.IsZero() && key.RetireAt.Before(refreshAt) {
			refreshAt = key.RetireAt
		}
	}
	s.save(identity, cached{signatures: result, notBefore: now.Add(-s.cfg.Skew).Truncate(time.Second), refreshAt: refreshAt})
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
	zone := s.cfg.Keys[0].DNSKEY.Hdr.Name
	first := rrset[0].Header()
	if !dns.IsSubDomain(zone, origin) || first.Class != dns.ClassINET ||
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
	if exists && !now.Before(entry.notBefore) && now.Before(entry.refreshAt) {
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
