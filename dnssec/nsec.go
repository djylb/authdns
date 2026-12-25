package dnssec

import (
	"bytes"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/djylb/authdns/internal/dnsname"
	"github.com/djylb/authdns/internal/rrcheck"
	"github.com/miekg/dns"
)

type nameData struct {
	name   string
	labels wireName
	types  []uint16
	nsec   *dns.NSEC
}

// Zone is an immutable denial chain for a single authoritative zone.
// Empty nonterminals participate in closest-encloser lookup. They own no
// NSEC. Locally generated NSEC3 chains include them even with Opt-Out.
// Dynamic owners and types must be present in the declared default records.
// An unavailable dynamic target is a server failure, never authenticated
// nonexistence. Prepare does not resolve names or create synthetic NSEC names.
type Zone struct {
	ttl     uint32
	origin  string
	records []dns.RR
	names   []nameData
	index   map[string]int
	cuts    map[string]struct{}
	hashed  []hashedName
	param   *dns.NSEC3PARAM
	empty   map[string]bool
}

// Prepare builds the selected denial chain from detached default records.
// Include the complete published DNSKEY RRset. The zero mode selects NSEC.
// Existing signatures and denial records are rejected.
func Prepare(origin string, records []dns.RR, mode DenialMode) (*Zone, error) {
	if mode > NSEC3OptOut {
		return nil, ErrConfig
	}
	z, err := prepareNames(origin, records, mode)
	if err != nil {
		return nil, err
	}
	if mode != NSEC {
		if err = z.buildHashes(mode); err != nil {
			return nil, err
		}
	}
	return z, nil
}

func prepareNames(origin string, records []dns.RR, mode DenialMode) (*Zone, error) {
	apex, err := canonicalName(origin)
	if err != nil {
		return nil, err
	}
	z := &Zone{origin: apex, index: make(map[string]int), cuts: make(map[string]struct{})}
	types := make(map[string]map[uint16]struct{})
	dnames := make(map[string]struct{})
	var soa *dns.SOA
	for _, rr := range records {
		if !rrcheck.TypeMatches(rr) {
			return nil, ErrZone
		}
		name, nameErr := canonicalName(rr.Header().Name)
		if nameErr != nil || !dns.IsSubDomain(apex, name) || rr.Header().Class != dns.ClassINET {
			return nil, fmt.Errorf("%w: record outside zone or wrong class", ErrZone)
		}
		switch rr.Header().Rrtype {
		case dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3, dns.TypeNSEC3PARAM, dns.TypeOPT, dns.TypeTSIG:
			return nil, fmt.Errorf("%w: generated or pseudo record in source", ErrZone)
		case dns.TypeNS:
			if name != apex {
				z.cuts[name] = struct{}{}
			}
		case dns.TypeSOA:
			value, ok := rr.(*dns.SOA)
			if !ok || name != apex || soa != nil {
				return nil, fmt.Errorf("%w: SOA", ErrZone)
			}
			copySOA := *value
			soa = &copySOA
		case dns.TypeDNAME:
			if strings.HasPrefix(name, "*.") {
				return nil, fmt.Errorf("%w: wildcard DNAME is unsupported", ErrZone)
			}
			dnames[name] = struct{}{}
		default:
		}
		copyRR := dns.Copy(rr)
		copyRR.Header().Name = name
		z.records = append(z.records, copyRR)
	}
	if soa == nil {
		return nil, fmt.Errorf("%w: missing SOA", ErrZone)
	}
	for _, rr := range z.records {
		name := rr.Header().Name
		for ancestor := parentName(name); ancestor != "" && dns.IsSubDomain(apex, ancestor); ancestor = parentName(ancestor) {
			if _, exists := dnames[ancestor]; exists {
				return nil, fmt.Errorf("%w: record below DNAME", ErrZone)
			}
		}
		cut := z.cutFor(name)
		if _, exists := dnames[name]; exists && cut == name {
			return nil, fmt.Errorf("%w: DNAME at delegation", ErrZone)
		}
		if cut != "" && name != cut {
			continue
		}
		kind := rr.Header().Rrtype
		if cut == name && kind != dns.TypeNS && kind != dns.TypeDS {
			continue
		}
		if types[name] == nil {
			types[name] = make(map[uint16]struct{})
		}
		types[name][kind] = struct{}{}
		for parent := parentName(name); parent != "" && dns.IsSubDomain(apex, parent); parent = parentName(parent) {
			if types[parent] == nil {
				types[parent] = make(map[uint16]struct{})
			}
			if parent == apex {
				break
			}
		}
	}
	z.ttl = min(soa.Hdr.Ttl, soa.Minttl)
	z.empty = make(map[string]bool)
	z.names = make([]nameData, 0, len(types))
	for name, kinds := range types {
		if len(kinds) == 0 && mode == NSEC {
			z.empty[name] = true
			continue
		}
		if mode == NSEC {
			kinds[dns.TypeNSEC] = struct{}{}
			kinds[dns.TypeRRSIG] = struct{}{}
		}
		list := make([]uint16, 0, len(kinds))
		for kind := range kinds {
			list = append(list, kind)
		}
		slices.Sort(list)
		if mode != NSEC {
			z.index[name] = len(z.names)
			z.names = append(z.names, nameData{name: name, types: list})
			continue
		}
		labels, labelErr := wireLabels(name, nil, nil)
		if labelErr != nil {
			return nil, labelErr
		}
		z.names = append(z.names, nameData{name: name, labels: labels, types: list})
	}
	if mode != NSEC {
		return z, nil
	}
	slices.SortFunc(z.names, func(a, b nameData) int { return compareLabels(a.labels, b.labels) })
	for i := range z.names {
		entry := &z.names[i]
		entry.nsec = &dns.NSEC{
			Hdr:        dns.RR_Header{Name: entry.name, Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: z.ttl},
			NextDomain: z.names[(i+1)%len(z.names)].name, TypeBitMap: entry.types,
		}
		z.index[entry.name] = i
	}
	return z, nil
}

func parentName(name string) string { return dnsname.Parent(name) }

// Each label starts within a 255-octet wire name. Byte offsets allow a
// lookup to borrow stack storage without retaining pointers to each label.
type wireName struct {
	wire, offsets []byte
}

func wireLabels(name string, wire, offsets []byte) (wireName, error) {
	if wire == nil {
		wire = make([]byte, min(256, len(name)+1))
		offsets = make([]byte, 0, dns.CountLabel(name))
	}
	end, err := dns.PackDomainName(name, wire, 0, nil, false)
	if err != nil {
		return wireName{}, err
	}
	for off := 0; off < end && wire[off] != 0; off += 1 + int(wire[off]) {
		offsets = append(offsets, byte(off))
	}
	return wireName{wire: wire[:end], offsets: offsets}, nil
}

func (n wireName) label(i int) []byte {
	off := int(n.offsets[i])
	return n.wire[off+1 : off+1+int(n.wire[off])]
}

func compareLabels(a, b wireName) int {
	for ai, bi := len(a.offsets)-1, len(b.offsets)-1; ai >= 0 && bi >= 0; ai, bi = ai-1, bi-1 {
		if comparison := bytes.Compare(a.label(ai), b.label(bi)); comparison != 0 {
			return comparison
		}
	}
	return len(a.offsets) - len(b.offsets)
}

func (z *Zone) cutFor(name string) string {
	cut := ""
	for candidate := name; candidate != "" && candidate != z.origin; candidate = parentName(candidate) {
		if _, ok := z.cuts[candidate]; ok {
			cut = candidate
		}
	}
	return cut
}

func (z *Zone) proofName(name string, wildcard bool) []dns.RR {
	if _, exists := z.index[name]; exists || !dns.IsSubDomain(z.origin, name) ||
		z.cutFor(name) != "" || z.dnameAbove(name) {
		return nil
	}
	if len(z.hashed) > 0 {
		return z.hashedAbsence(name, wildcard)
	}
	var wire [256]byte
	var inline [127]byte
	labels, err := wireLabels(name, wire[:], inline[:0])
	if err != nil {
		return nil
	}
	i := sort.Search(len(z.names), func(i int) bool {
		return compareLabels(z.names[i].labels, labels) >= 0
	})
	i--
	if i < 0 {
		i = len(z.names) - 1
	}
	return []dns.RR{dns.Copy(z.names[i].nsec)}
}

func (z *Zone) dnameAbove(name string) bool {
	for ancestor := parentName(name); ancestor != "" && dns.IsSubDomain(z.origin, ancestor); ancestor = parentName(ancestor) {
		if index, exists := z.index[ancestor]; exists && slices.Contains(z.names[index].types, dns.TypeDNAME) {
			return true
		}
	}
	return false
}

// ProofName proves that a name is absent using NSEC or NSEC3.
// It returns no proof for an existing name, a name outside the zone, or any
// name at/below a delegation. Use ProofNoData for DS absence at a cut.
func (z *Zone) ProofName(name string) []dns.RR {
	canonical, err := canonicalName(name)
	if err != nil {
		return nil
	}
	if z.empty[canonical] {
		return nil
	}
	return z.proofName(canonical, false)
}

// ProofNoData proves an existing owner's RRset absent, including an empty
// nonterminal and a delegation's absent DS. CNAME means the answer is an alias,
// not NODATA, except that a CNAME query can itself be absent.
func (z *Zone) ProofNoData(name string, kind uint16) []dns.RR {
	canonical, err := canonicalName(name)
	if err != nil {
		return nil
	}
	if len(z.hashed) == 0 && z.empty[canonical] {
		return z.proofName(canonical, false)
	}
	i, exists := z.index[canonical]
	if !exists || slices.Contains(z.names[i].types, kind) {
		return nil
	}
	if cut := z.cutFor(canonical); cut != "" && (cut != canonical || kind != dns.TypeDS) {
		return nil
	}
	if kind != dns.TypeCNAME && slices.Contains(z.names[i].types, dns.TypeCNAME) {
		return nil
	}
	if len(z.hashed) > 0 {
		rr, exact := z.hashRecord(canonical)
		if exact {
			return []dns.RR{rr}
		}
		return z.hashedAbsence(canonical, false)
	}
	return []dns.RR{dns.Copy(z.names[i].nsec)}
}

// ProofWildcard returns the absence proof required when a wildcard synthesizes
// a positive answer. wildcard must be the actual closest-encloser wildcard;
// the query engine is responsible for selecting that wildcard.
func (z *Zone) ProofWildcard(name, wildcard string) []dns.RR {
	canonical, err := canonicalName(name)
	if err != nil {
		return nil
	}
	wild, err := canonicalName(wildcard)
	if err != nil || !strings.HasPrefix(wild, "*.") {
		return nil
	}
	if _, exists := z.index[wild]; !exists || z.closest(canonical) != parentName(wild) {
		return nil
	}
	if z.empty[canonical] {
		return nil
	}
	return z.proofName(canonical, true)
}

func (z *Zone) closest(name string) string {
	for parent := parentName(name); parent != "" && dns.IsSubDomain(z.origin, parent); parent = parentName(parent) {
		if _, exists := z.index[parent]; exists || z.empty[parent] {
			return parent
		}
		if parent == z.origin {
			break
		}
	}
	return z.origin
}

// Denial returns the required NSEC or NSEC3 RRsets for an ordinary NXDOMAIN or
// NODATA answer. For wildcard NODATA it includes the wildcard owner's bitmap
// and the queried-name absence proof. It returns nil for positive answers,
// aliases, outside-zone names and referrals (except DS denial at a cut).
func (z *Zone) Denial(name string, kind uint16) []dns.RR {
	canonical, err := canonicalName(name)
	if err != nil || !dns.IsSubDomain(z.origin, canonical) || z.dnameAbove(canonical) {
		return nil
	}
	if _, exists := z.index[canonical]; exists || z.empty[canonical] {
		return z.ProofNoData(canonical, kind)
	}
	if z.cutFor(canonical) != "" {
		return nil
	}
	encloser := z.closest(canonical)
	wildcard := "*." + strings.TrimPrefix(encloser, ".")
	proof := z.proofName(canonical, false)
	if _, exists := z.index[wildcard]; exists || z.empty[wildcard] {
		absent := z.ProofNoData(wildcard, kind)
		if len(absent) == 0 {
			return nil
		}
		return mergeProofs(proof, absent)
	}
	if len(z.hashed) > 0 {
		// An imported Opt-Out chain may omit an empty nonterminal.
		// Cover the wildcard at the same provable encloser as the
		// next-closer proof (RFC 5155 sections 7.2.1 and 7.2.2).
		for z.empty[encloser] {
			encloser = parentName(encloser)
		}
		cover, _ := z.hashRecord("*." + strings.TrimPrefix(encloser, "."))
		return mergeProofs(proof, []dns.RR{cover})
	}
	return mergeProofs(proof, z.proofName(wildcard, false))
}

// DenialWithout denies a declared type to one asker who has no records of it.
// The bitmap in made lacks the type, so made is not in the published chain and
// has to be signed for this answer. It replaces the record of the same owner in
// proof, which is what Denial would add for the name itself. Without such a
// declaration made is nil.
func (z *Zone) DenialWithout(name string, kind uint16) (proof []dns.RR, made dns.RR) {
	canonical, err := canonicalName(name)
	if err != nil || z.empty[canonical] {
		return nil, nil
	}
	owner := canonical
	if _, exists := z.index[canonical]; !exists {
		owner = "*." + strings.TrimPrefix(z.closest(canonical), ".")
		proof = z.proofName(canonical, false)
	}
	i, exists := z.index[owner]
	if !exists || !slices.Contains(z.names[i].types, kind) {
		return nil, nil
	}
	without := func(types []uint16) []uint16 {
		return slices.DeleteFunc(slices.Clone(types), func(t uint16) bool { return t == kind })
	}
	if len(z.hashed) == 0 {
		record := *z.names[i].nsec
		record.TypeBitMap = without(record.TypeBitMap)
		made = &record
	} else if found, exact := z.hashRecord(owner); exact {
		if record, ok := found.(*dns.NSEC3); ok {
			record.TypeBitMap = without(record.TypeBitMap)
			made = record
		}
	}
	if made == nil {
		return nil, nil
	}
	return slices.DeleteFunc(proof, func(rr dns.RR) bool { return rr.Header().Name == made.Header().Name }), made
}

func mergeProofs(a, b []dns.RR) []dns.RR {
	for _, rr := range b {
		duplicate := false
		for _, existing := range a {
			if existing.Header().Name == rr.Header().Name {
				duplicate = true
				break
			}
		}
		if !duplicate {
			a = append(a, rr)
		}
	}
	return a
}

func (z *Zone) nsecs() []dns.RR {
	records := make([]dns.RR, 0, len(z.names))
	for _, name := range z.names {
		records = append(records, dns.Copy(name.nsec))
	}
	return records
}

type rrsetID struct {
	name string
	kind uint16
}

// SignedSnapshot contains signed default data and the next required publication
// deadline. The publisher must regenerate the snapshot, advance its SOA serial
// and notify secondaries no later than RefreshAt. It must not wait for a record
// edit: online signature refresh at the primary does not refresh secondaries.
type SignedSnapshot struct {
	Records   []dns.RR
	RefreshAt time.Time
}

// ExportSnapshot exports signed data and computes the earliest signature-refresh
// or key-lifecycle deadline. Network propagation and retries need an additional
// caller-defined margin; if the deadline is already now, republish promptly.
func (z *Zone) ExportSnapshot(signer Publisher) (SignedSnapshot, error) {
	records, err := z.Export(signer)
	if err != nil {
		return SignedSnapshot{}, err
	}
	deadline, err := signer.RefreshAt(records)
	if err != nil {
		return SignedSnapshot{}, err
	}
	return SignedSnapshot{Records: records, RefreshAt: deadline}, nil
}

// RRSigner signs one RRset at its original owner, including wildcard expansions.
// Implementations must be concurrency-safe and return detached signatures.
type RRSigner interface {
	SignAtOwner(set []dns.RR, originalOwner string) ([]dns.RR, error)
}

// ZoneSigner supplies the key material and TTL policy for an online zone.
type ZoneSigner interface {
	RRSigner
	Clock
	// KeyRecords returns the complete DNSKEY RRset and any CDS and CDNSKEY
	// RRsets that belong to it.
	KeyRecords() []dns.RR
	MaximumTTL() uint32
	// KeyLifetime reports the replacement deadline and the serving
	// interval of externally signed key records. Zero means unbounded.
	KeyLifetime() (refreshAt, validFrom, validUntil time.Time)
}

// Publisher schedules refresh of complete signed snapshots.
type Publisher interface {
	ZoneSigner
	// At pins the signing time for offline preparation of a transfer image.
	At(instant time.Time) Publisher
	RefreshAt(records []dns.RR) (time.Time, error)
}

// RefreshAt returns the earliest required re-signing or key change, including
// the renewal of externally signed key records. Due deadlines retain their
// original time. Inactive signatures cannot be scheduled for publication.
func (s *Signer) RefreshAt(records []dns.RR) (time.Time, error) {
	now := s.Now()
	change, until, err := signatureDeadlines(s, records, now)
	if err != nil {
		return time.Time{}, err
	}
	deadline := now.Add(s.cfg.Validity).Truncate(time.Second)
	if !until.IsZero() && until.Before(deadline) {
		deadline = until
	}
	deadline = deadline.Add(-s.cfg.RefreshBefore)
	if !change.IsZero() && change.Before(deadline) {
		deadline = change
	}
	return deadline, nil
}

// signatureDeadlines checks the final image as a whole, including signatures produced
// by a caller-supplied signer or before a clock change during the export.
func signatureDeadlines(signer ZoneSigner, records []dns.RR, now time.Time) (change, expiration time.Time, err error) {
	change, from, until := signer.KeyLifetime()
	var window rrcheck.SignatureWindow
	for _, rr := range records {
		if sig, ok := rr.(*dns.RRSIG); ok && !window.Include(sig) {
			return time.Time{}, time.Time{}, ErrRRset
		}
	}
	if !rrcheck.ValidAt(now, from, until) || !window.Contains(now) {
		return time.Time{}, time.Time{}, ErrInactive
	}
	_, expiration = window.Bounds(now)
	return change, expiration, nil
}

// Export produces a signed default snapshot. It includes unchanged unsigned
// delegation NS/glue, signs DS and all authoritative RRsets, and adds the real
// denial chain. The key records in the zone must match signer.KeyRecords.
// Dynamic selection does not change this default transfer view.
func (z *Zone) Export(signer ZoneSigner) ([]dns.RR, error) {
	if signer == nil {
		return nil, ErrKey
	}
	published := signer.KeyRecords()
	if len(published) == 0 {
		return nil, ErrKey
	}
	expected := make([]string, 0, len(published))
	actual := make([]string, 0, len(published))
	kinds := make(map[uint16]bool)
	for _, rr := range published {
		expected = append(expected, rr.String())
		kinds[rr.Header().Rrtype] = true
	}
	for _, rr := range z.records {
		if kinds[rr.Header().Rrtype] && rr.Header().Name == z.origin {
			actual = append(actual, rr.String())
		}
	}
	slices.Sort(expected)
	slices.Sort(actual)
	if !slices.Equal(expected, actual) {
		return nil, fmt.Errorf("%w: published key records differ from snapshot", ErrKey)
	}
	sets := make(map[rrsetID][]dns.RR)
	order := make([]rrsetID, 0)
	result := make([]dns.RR, 0, len(z.records)+len(z.names)*2)
	all := slices.Clone(z.records)
	if len(z.hashed) > 0 {
		for _, entry := range z.hashed {
			all = append(all, entry.record)
		}
	} else {
		for _, entry := range z.names {
			all = append(all, entry.nsec)
		}
	}
	for _, rr := range all {
		copyRR := dns.Copy(rr)
		result = append(result, copyRR)
		name, kind := rr.Header().Name, rr.Header().Rrtype
		if cut := z.cutFor(name); cut != "" && (name != cut || kind == dns.TypeNS || (kind != dns.TypeDS && kind != dns.TypeNSEC)) {
			continue
		}
		id := rrsetID{name: name, kind: kind}
		if _, exists := sets[id]; !exists {
			order = append(order, id)
		}
		sets[id] = append(sets[id], rr)
	}
	for _, id := range order {
		signatures, err := signer.SignAtOwner(sets[id], id.name)
		if err != nil {
			return nil, err
		}
		result = append(result, signatures...)
	}
	if _, _, err := signatureDeadlines(signer, result, signer.Now()); err != nil {
		return nil, err
	}
	return result, nil
}
