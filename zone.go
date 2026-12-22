package authdns

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/djylb/authdns/dnssec"
	"github.com/djylb/authdns/internal/digest"
	"github.com/djylb/authdns/internal/rrcheck"
	"github.com/djylb/authdns/transfer"
	"github.com/miekg/dns"
)

const maxAliasHops = 16

type rrkey struct {
	name   string
	typeID uint16
}

type rrsets map[uint16][]dns.RR

// ZoneConfig supplies all default records, including exactly one apex SOA and
// at least one apex NS. Signer manages DNSKEY, RRSIG and the denial chain when
// non-nil. It is then the only source of apex CDS and CDNSKEY: Records that
// contain them are refused.
// ValidUntil is an optional hard lease deadline for the entire publication.
// Externally signed key records also limit when the zone can be served.
type ZoneConfig struct {
	ValidUntil time.Time
	Signer     dnssec.ZoneSigner
	Origin     string
	// MaxAliasHops bounds alias expansion. Zero selects 16.
	MaxAliasHops int
	Records      []dns.RR
	Dynamic      []DynamicRRSet
	Denial       dnssec.DenialMode
	// Transfer offers the default image to transfer.Handler and Server.Notify
	// after Publish, Replace or Reload. The zone is then signed once completely
	// during Compile, and a changed image must advance the SOA serial. A server
	// created with Open always offers its zones.
	Transfer bool
	// Refused declares that the server answers REFUSED for Origin and every name
	// below it. Only Origin may be set with it. The declaration takes priority
	// over an enclosing zone, its wildcards and its delegations, but a zone with
	// a more specific origin still answers. Records of an enclosing zone below
	// Origin stay part of that zone's transfers and denial chain.
	//
	// If the enclosing zone is signed, keep a delegation (NS) for Origin in it.
	// Otherwise its denial records or wildcards also cover Origin, and a resolver
	// that uses them for other names (RFC 8198) can answer without asking here.
	Refused bool
}

func (c *ZoneConfig) refusedOnly() bool {
	return len(c.Records)+len(c.Dynamic) == 0 && c.Signer == nil && c.ValidUntil.IsZero() &&
		c.MaxAliasHops == 0 && c.Denial == dnssec.NSEC && !c.Transfer
}

// Zone is immutable and safe for concurrent queries. Construct it with Compile.
type Zone struct {
	publishedAt time.Time
	lease       time.Time
	refresh     time.Time
	validFrom   time.Time
	validUntil  time.Time
	exportClock dnssec.Clock
	signer      dnssec.ZoneSigner
	prepared    map[rrkey]*dnssec.PreparedSet
	proofs      *dnssec.Zone
	signed      map[rrkey][]dns.RR
	soa         *dns.SOA
	origin      string
	maxHops     int
	nodes       map[string]rrsets
	dynamic     map[rrkey]Resolver
	fast        map[rrkey][]byte
	records     []dns.RR
	input       []dns.RR
	// image is the exported default publication of a zone with Transfer set.
	image *transfer.Snapshot
	// refused marks a declaration made by ZoneConfig.Refused.
	refused bool
}

// Compile copies, validates and indexes one complete default publication.
func Compile(config ZoneConfig) (*Zone, error) {
	var keys []dns.RR
	if config.Signer != nil {
		keys = config.Signer.KeyRecords()
		if len(keys) == 0 {
			return nil, dnssec.ErrKey
		}
	}
	z, err := compileZone(config, keys, nil)
	if err != nil {
		return nil, err
	}
	if len(z.nodes[z.origin][dns.TypeZONEMD]) > 0 && (z.signer != nil || digest.Validate(z.origin, z.records, nil) != nil) {
		return nil, ErrZone
	}
	if z.signer != nil {
		var until time.Time
		z.refresh, z.validFrom, until = z.signer.KeyLifetime()
		z.validUntil = earliest(z.validUntil, until)
	}
	if config.Transfer {
		if err = z.exportImage(); err != nil {
			return nil, err
		}
	}
	return z, nil
}

// exportImage signs and stores the transfer image, so that publication needs
// no signing callback.
func (z *Zone) exportImage() error {
	export, err := z.snapshot(true)
	if err != nil {
		return err
	}
	z.image, err = transfer.NewSnapshot(z.origin, export.Records)
	if z.signer != nil {
		z.refresh = export.RefreshAt
	}
	return err
}

func compileZone(config ZoneConfig, keys, denial []dns.RR) (*Zone, error) {
	origin, err := Name(config.Origin)
	if err != nil {
		return nil, err
	}
	if config.Refused {
		if !config.refusedOnly() || len(keys) != 0 {
			return nil, fmt.Errorf("%w: refused name with content", ErrZone)
		}
		return &Zone{origin: origin, refused: true}, nil
	}
	if len(keys) == 0 && config.Denial != dnssec.NSEC {
		return nil, ErrZone
	}
	z := &Zone{
		origin: origin, validUntil: config.ValidUntil, signer: config.Signer,
		nodes: make(map[string]rrsets), dynamic: make(map[rrkey]Resolver),
	}
	z.maxHops = config.MaxAliasHops
	if z.maxHops < 0 {
		return nil, ErrConfig
	}
	if z.maxHops == 0 {
		z.maxHops = maxAliasHops
	}
	seen := make(map[rrkey]map[string]struct{})
	for i, record := range config.Records {
		// RFC 7344 section 4.1 wants CDS and CDNSKEY to agree with the keys
		// in use, so a signer is their only source.
		if config.Signer != nil && !rrcheck.IsNil(record) && isSignal(record) && dns.CanonicalName(record.Header().Name) == origin {
			return nil, fmt.Errorf("record %d: %w: %w", i, ErrZone, errGenerated)
		}
		if err = z.add(record, false, seen); err != nil {
			return nil, fmt.Errorf("record %d: %w", i, err)
		}
	}
	if len(keys) > 0 {
		for _, record := range keys {
			if !rrcheck.TypeMatches(record) || record.Header().Rrtype != dns.TypeDNSKEY && !isSignal(record) || dns.CanonicalName(record.Header().Name) != origin {
				return nil, ErrZone
			}
			if err = z.add(record, true, seen); err != nil {
				return nil, err
			}
		}
	}
	if err = z.validate(); err != nil {
		return nil, err
	}
	for _, declaration := range config.Dynamic {
		name, nameErr := owner(origin, declaration.Name)
		if nameErr != nil {
			return nil, nameErr
		}
		key := rrkey{name: name, typeID: declaration.Type}
		if declaration.Resolver == nil || len(z.nodes[name][declaration.Type]) == 0 || z.dynamic[key] != nil || z.cut(name) != "" {
			return nil, fmt.Errorf("%w: dynamic RRset %s/%d needs one default and resolver", ErrZone, name, declaration.Type)
		}
		switch declaration.Type {
		case dns.TypeZONEMD, dns.TypeSOA, dns.TypeNS, dns.TypeDS, dns.TypeCNAME, dns.TypeDNAME, dns.TypeDNSKEY, dns.TypeCDS, dns.TypeCDNSKEY:
			return nil, fmt.Errorf("%w: topology and key RRsets cannot be dynamic", ErrZone)
		}
		z.dynamic[key] = declaration.Resolver
	}
	if len(keys) > 0 {
		if denial != nil {
			z.proofs, err = dnssec.ImportDenial(origin, z.records, denial)
		} else {
			z.proofs, err = dnssec.Prepare(origin, z.records, config.Denial)
		}
		if err != nil {
			return nil, err
		}
		z.installProofs()
		if signer, ok := z.signer.(*dnssec.Signer); ok {
			z.prepared = make(map[rrkey]*dnssec.PreparedSet)
			for name, sets := range z.nodes {
				for kind, set := range sets {
					id := rrkey{name: name, typeID: kind}
					if z.dynamic[id] != nil {
						continue
					}
					prepared, prepareErr := signer.PrepareSet(set)
					if prepareErr != nil {
						return nil, prepareErr
					}
					z.prepared[id] = prepared
				}
			}
		}
	}
	if err = z.compileFast(); err != nil {
		return nil, err
	}
	return z, nil
}

// errGenerated marks input that names an apex RRset which the publication
// policy generates: CDS and CDNSKEY beside a signer, ZONEMD beside
// SigningPolicy.ZoneMD.
var errGenerated = errors.New("record type is generated")

func isSignal(record dns.RR) bool {
	kind := record.Header().Rrtype
	return kind == dns.TypeCDS || kind == dns.TypeCDNSKEY
}

// signals reports whether input holds apex CDS or CDNSKEY records.
func (z *Zone) signals(input []dns.RR) bool {
	return slices.ContainsFunc(input, func(rr dns.RR) bool { return isSignal(rr) && rr.Header().Name == z.origin })
}

// stored turns the refusal of a generated record type into ErrSignalInput
// if input, which is what the zone has stored, already holds apex CDS or
// CDNSKEY records: then no request added them.
func (z *Zone) stored(err error, input []dns.RR) error {
	if errors.Is(err, errGenerated) && z.signals(input) {
		return fmt.Errorf("%w: zone %s", ErrSignalInput, z.origin)
	}
	return err
}

func (z *Zone) add(record dns.RR, generated bool, seen map[rrkey]map[string]struct{}) error {
	if rrcheck.IsNil(record) {
		return fmt.Errorf("%w: nil record", ErrZone)
	}
	if !rrcheck.TypeMatches(record) || !rrcheck.AddressValid(record) {
		return fmt.Errorf("%w: record representation differs from header", ErrZone)
	}
	rr := dns.Copy(record)
	if err := normalizeRecord(rr); err != nil {
		return err
	}
	length := dns.Len(rr)
	if length > dns.MaxMsgSize {
		return fmt.Errorf("%w: record exceeds response budget", ErrZone)
	}
	encoded := make([]byte, length)
	end, err := dns.PackRR(rr, encoded, 0, nil, false)
	if err != nil {
		return fmt.Errorf("%w: invalid record encoding: %w", ErrZone, err)
	}
	if _, _, err = dns.UnpackRR(encoded[:end], 0); err != nil {
		return fmt.Errorf("%w: invalid record data: %w", ErrZone, err)
	}
	header := rr.Header()
	if header.Class != dns.ClassINET || header.Ttl > math.MaxInt32 || !dns.IsSubDomain(z.origin, header.Name) {
		return fmt.Errorf("%w: class, TTL or owner outside origin", ErrZone)
	}
	if !rrcheck.Publishable(header.Rrtype) {
		return ErrZone
	}
	switch header.Rrtype {
	case dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3, dns.TypeNSEC3PARAM:
		return fmt.Errorf("%w: pseudo or generated record type %d", ErrZone, header.Rrtype)
	case dns.TypeDNSKEY:
		if !generated {
			return fmt.Errorf("%w: DNSKEY must come from Signer", ErrZone)
		}
	}
	if soa, ok := rr.(*dns.SOA); ok {
		if header.Name != z.origin || z.soa != nil {
			return fmt.Errorf("%w: SOA must occur once at apex", ErrZone)
		}
		z.soa = soa
	}
	for ancestor := header.Name; ancestor != ""; ancestor = parent(ancestor) {
		if z.nodes[ancestor] == nil {
			z.nodes[ancestor] = make(rrsets)
		}
		if ancestor == z.origin {
			break
		}
	}
	sets := z.nodes[header.Name]
	previous := sets[header.Rrtype]
	if len(previous) != 0 && previous[0].Header().Ttl != header.Ttl {
		return fmt.Errorf("%w: mixed RRset TTL at %s", ErrZone, header.Name)
	}
	if len(previous) > 0 {
		id := rrkey{name: header.Name, typeID: header.Rrtype}
		if seen[id] == nil {
			seen[id] = map[string]struct{}{recordData(previous[0]): {}}
		}
		data := recordData(rr)
		if _, duplicate := seen[id][data]; duplicate {
			return fmt.Errorf("%w: duplicate record at %s", ErrZone, header.Name)
		}
		seen[id][data] = struct{}{}
	}
	sets[header.Rrtype] = append(previous, rr)
	z.records = append(z.records, rr)
	return nil
}

func (z *Zone) validate() error {
	if z.soa == nil || len(z.nodes[z.origin][dns.TypeNS]) == 0 {
		return fmt.Errorf("%w: missing apex SOA or NS", ErrZone)
	}
	if z.soa.Minttl > math.MaxInt32 || (z.signer != nil && min(z.soa.Hdr.Ttl, z.soa.Minttl) > z.signer.MaximumTTL()) {
		return fmt.Errorf("%w: negative TTL exceeds publication policy", ErrZone)
	}
	for name, sets := range z.nodes {
		if len(sets[dns.TypeDNAME]) != 0 && (strings.HasPrefix(name, "*.") || (name != z.origin && len(sets[dns.TypeNS]) != 0)) {
			return fmt.Errorf("%w: wildcard DNAME or DNAME at delegation", ErrZone)
		}
		if _, redirected := z.dname(name); redirected && len(sets) != 0 {
			return fmt.Errorf("%w: record below DNAME at %s", ErrZone, name)
		}
		if aliases := sets[dns.TypeCNAME]; len(aliases) != 0 && (name == z.origin || len(aliases) != 1 || len(sets) != 1) {
			return fmt.Errorf("%w: CNAME conflicts at %s", ErrZone, name)
		}
		if len(sets[dns.TypeDNAME]) > 1 {
			return fmt.Errorf("%w: multiple DNAME targets at %s", ErrZone, name)
		}
		if aliases := sets[dns.TypeDNAME]; len(aliases) != 0 {
			alias, ok := aliases[0].(*dns.DNAME)
			if !ok || dns.IsSubDomain(name, alias.Target) {
				return fmt.Errorf("%w: invalid or self-descending DNAME at %s", ErrZone, name)
			}
		}
		if len(sets[dns.TypeDS]) != 0 && (name == z.origin || len(sets[dns.TypeNS]) == 0) {
			return fmt.Errorf("%w: DS without a child delegation at %s", ErrZone, name)
		}
		for _, set := range sets {
			size := 0
			for _, record := range set {
				if z.signer != nil && record.Header().Ttl > z.signer.MaximumTTL() {
					return fmt.Errorf("%w: TTL exceeds signer policy", ErrZone)
				}
				size += dns.Len(record)
			}
			if size+12+255+4 > dns.MaxMsgSize && oversized(&dns.Msg{Compress: true, Question: []dns.Question{{Name: name, Qclass: dns.ClassINET, Qtype: set[0].Header().Rrtype}}, Answer: set}) {
				return fmt.Errorf("%w: RRset exceeds TCP response budget", ErrZone)
			}
		}
		for _, record := range sets[dns.TypeMX] {
			mx := record.(*dns.MX)
			if z.cut(mx.Mx) == "" && len(z.nodes[mx.Mx][dns.TypeCNAME]) > 0 {
				return fmt.Errorf("%w: aliased MX %s", ErrZone, mx.Mx)
			}
		}
		for _, record := range sets[dns.TypeNS] {
			ns, ok := record.(*dns.NS)
			if !ok {
				return fmt.Errorf("%w: invalid NS representation", ErrZone)
			}
			target := z.nodes[ns.Ns]
			cut := z.cut(ns.Ns)
			if dns.IsSubDomain(z.origin, ns.Ns) && (cut == "" || cut == name) && (len(target[dns.TypeCNAME]) != 0 || len(target[dns.TypeA])+len(target[dns.TypeAAAA]) == 0) {
				return fmt.Errorf("%w: missing address or aliased NS %s", ErrZone, ns.Ns)
			}
		}
		if err := z.validateAliases(name); err != nil {
			return err
		}
	}
	return nil
}

func (z *Zone) validateAliases(name string) error {
	for depth, current := 0, name; ; depth++ {
		set := z.nodes[current][dns.TypeCNAME]
		if len(set) == 0 {
			return nil
		}
		if depth >= z.maxHops {
			return fmt.Errorf("%w: CNAME cycle or chain exceeds limit at %s", ErrZone, name)
		}
		alias, ok := set[0].(*dns.CNAME)
		if !ok {
			return fmt.Errorf("%w: invalid CNAME representation", ErrZone)
		}
		current = alias.Target
	}
}

func (z *Zone) cut(name string) string {
	cut := ""
	for ancestor := name; ancestor != "" && ancestor != z.origin; ancestor = parent(ancestor) {
		if len(z.nodes[ancestor][dns.TypeNS]) != 0 {
			cut = ancestor
		}
	}
	return cut
}

func (z *Zone) lookup(name string) (rrsets, string) {
	// RFC 5155 section 7.2.8 excludes NSEC3-only owners from lookup.
	if sets := z.nodes[name]; sets != nil && (z.proofs == nil || sets[dns.TypeNSEC3] == nil) {
		return sets, name
	}
	for ancestor := parent(name); ancestor != ""; ancestor = parent(ancestor) {
		if sets := z.nodes[ancestor]; sets != nil && (z.proofs == nil || sets[dns.TypeNSEC3] == nil) {
			wildcard := "*." + ancestor
			if ancestor == "." {
				wildcard = "*."
			}
			return z.nodes[wildcard], wildcard
		}
	}
	return nil, ""
}

// Origin returns the canonical absolute origin.
func (z *Zone) Origin() string { return z.origin }

// Serial returns the publication's SOA serial, or zero for a refused name.
func (z *Zone) Serial() uint32 {
	if z.refused {
		return 0
	}
	return z.soa.Serial
}

func (z *Zone) expired(now time.Time) bool {
	return !rrcheck.ValidAt(now, z.validFrom, z.validUntil)
}

// Records returns a mutable copy of the default records, including the signer's
// DNSKEY, CDS and CDNSKEY records. It never evaluates geography, health, flattening or dynamic callbacks.
func (z *Zone) Records() []dns.RR { return cloneRecords(z.records) }

// ExportRecords returns a complete default snapshot suitable for a zone file or
// authorized transfer. Signed zones include fresh signatures and the denial chain.
// Publish a higher SOA serial whenever defaults or transferred signatures change.
// Inactive external keys or pre-signed images cause dnssec.ErrInactive.
func (z *Zone) ExportRecords() ([]dns.RR, error) {
	if z.signer != nil {
		return z.proofs.Export(z.signer)
	}
	image, err := z.ExportSnapshot()
	if err != nil {
		return nil, err
	}
	return image.Records, nil
}

// ExportSnapshot returns the default image and its next signature refresh time.
// An unsigned zone has a zero signature RefreshAt. The application must combine
// it with its own publication lease and flatten-cache deadlines, advance the SOA
// serial for changed exports, then publish and notify authorized secondaries.
func (z *Zone) ExportSnapshot() (dnssec.SignedSnapshot, error) {
	return z.snapshot(false)
}

func (z *Zone) snapshot(offline bool) (dnssec.SignedSnapshot, error) {
	if z.refused {
		return dnssec.SignedSnapshot{}, ErrZone
	}
	if z.signer != nil {
		publisher, ok := z.signer.(dnssec.Publisher)
		if !ok {
			return dnssec.SignedSnapshot{}, fmt.Errorf("%w: missing refresh schedule", dnssec.ErrConfig)
		}
		if offline {
			// Sign inside the external key window even during an offline
			// load. The transfer snapshot checks the live clock on use.
			_, from, until := publisher.KeyLifetime()
			now := publisher.Now()
			if !from.IsZero() && now.Before(from) {
				publisher = publisher.At(from)
			} else if !until.IsZero() && !now.Before(until) {
				publisher = publisher.At(until.Add(-time.Second))
			}
		}
		return z.proofs.ExportSnapshot(publisher)
	}
	if z.signed != nil {
		if !offline && z.expired(z.exportClock.Now()) {
			return dnssec.SignedSnapshot{}, dnssec.ErrInactive
		}
		records := append(z.Records(), z.proofs.DenialRecords()...)
		for _, set := range z.signed {
			records = append(records, cloneRecords(set)...)
		}
		return dnssec.SignedSnapshot{Records: sortedRecords(records), RefreshAt: z.validUntil}, nil
	}
	return dnssec.SignedSnapshot{Records: z.Records()}, nil
}

func cloneRecords(records []dns.RR) []dns.RR {
	result := make([]dns.RR, len(records))
	for i, record := range records {
		result[i] = dns.Copy(record)
	}
	return result
}

func sortedRecords(records []dns.RR) []dns.RR {
	result := cloneRecords(records)
	slices.SortFunc(result, func(a, b dns.RR) int { return strings.Compare(a.String(), b.String()) })
	return result
}

func (z *Zone) installProofs() {
	for _, rr := range z.proofs.DenialRecords() {
		h := rr.Header()
		if z.nodes[h.Name] == nil {
			z.nodes[h.Name] = make(rrsets)
		}
		z.nodes[h.Name][h.Rrtype] = []dns.RR{rr}
	}
}
