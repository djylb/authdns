// Package transfer serves and retrieves AXFR and IXFR images, exchanges NOTIFY
// messages between explicitly authorized peers and sends dynamic updates. Only
// a caller-supplied default snapshot is exported; geographic or
// request-specific answers never enter the transfer store implicitly.
package transfer

import (
	"fmt"
	"maps"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/djylb/authdns/internal/canonical"
	"github.com/djylb/authdns/internal/configerr"
	"github.com/djylb/authdns/internal/digest"
	"github.com/djylb/authdns/internal/dnsname"
	"github.com/djylb/authdns/internal/rrcheck"
	"github.com/miekg/dns"
)

type transferError string

func (e transferError) Error() string { return string(e) }

// Is groups configuration failures under authdns.ErrConfig and unusable responses
// under ErrResponse.
func (e transferError) Is(target error) bool {
	return e == ErrConfig && target == configerr.ErrInvalid || (e == ErrBase || e == ErrAuthentication) && target == ErrResponse
}

// RcodeError is a request that the peer refused with a DNS response code. It
// matches ErrResponse.
type RcodeError int

// Error names the response code.
func (e RcodeError) Error() string { return "transfer: peer answered " + dns.RcodeToString[int(e)] }

// Is groups refusals under ErrResponse.
func (e RcodeError) Is(target error) bool { return target == ErrResponse }

func exceeded(limit string) error { return fmt.Errorf("%w: %s", ErrLimit, limit) }

// Errors returned by configuration, publication and protocol operations.
const (
	ErrConfig   transferError = "transfer: invalid configuration"
	ErrSnapshot transferError = "transfer: invalid snapshot"
	ErrSerial   transferError = "transfer: serial did not advance"
	ErrLimit    transferError = "transfer: resource limit"
	ErrResponse transferError = "transfer: invalid response"
	// ErrBase means that an incremental response does not fit the base image.
	ErrBase transferError = "transfer: response differs from the base image"
	// ErrAuthentication means that a response is not signed as required.
	ErrAuthentication transferError = "transfer: response not authenticated"
)

// Snapshot is an immutable default zone image, including all DNSSEC records when
// the zone is signed. Its constructor copies records; accessors return copies.
type Snapshot struct {
	origin  string
	soa     *dns.SOA
	body    []dns.RR
	keys    []string
	soaWire string
	bytes   int64
	window  rrcheck.SignatureWindow
}

type rrsetKey struct {
	name     string
	typeCode uint16
}

// NewSnapshot validates a complete IN-class image with exactly one apex SOA and
// at least one apex NS. It does not generate records, signatures or serials.
func NewSnapshot(origin string, records []dns.RR) (*Snapshot, error) {
	var err error
	origin, err = dnsname.Canonical(origin)
	if err != nil {
		return nil, ErrSnapshot
	}
	s := &Snapshot{origin: origin, body: make([]dns.RR, 0, len(records)), keys: make([]string, 0, len(records))}
	sets := make(map[rrsetKey]uint32, len(records))
	seen := make(map[string]struct{}, len(records))
	hasNS := false
	for _, input := range records {
		if !rrcheck.TypeMatches(input) || !rrcheck.AddressValid(input) {
			return nil, fmt.Errorf("%w: missing record or inconsistent type", ErrSnapshot)
		}
		rr := dns.Copy(input)
		rrcheck.NormalizeOpaque(rr)
		header := rr.Header()
		if canonical.Normalize(rr) != nil || !dns.IsSubDomain(origin, header.Name) || header.Class != dns.ClassINET {
			return nil, fmt.Errorf("%w: owner or class", ErrSnapshot)
		}
		if !rrcheck.Publishable(header.Rrtype) {
			return nil, ErrSnapshot
		}
		switch header.Rrtype {
		case dns.TypeSOA:
			soa, ok := rr.(*dns.SOA)
			if !ok || s.soa != nil || header.Name != origin {
				return nil, fmt.Errorf("%w: SOA", ErrSnapshot)
			}
			s.soa = soa
		case dns.TypeNS:
			hasNS = hasNS || header.Name == origin
		default:
		}
		key := rrsetKey{name: header.Name, typeCode: header.Rrtype}
		// Each RRSIG shares the TTL of the RRset it covers (RFC 4035 §2.2).
		if sig, ok := rr.(*dns.RRSIG); ok {
			key.typeCode = sig.TypeCovered
			if !s.window.Include(sig) {
				return nil, fmt.Errorf("%w: signature validity", ErrSnapshot)
			}
		}
		if ttl, exists := sets[key]; exists && ttl != header.Ttl {
			return nil, fmt.Errorf("%w: inconsistent RRset TTL", ErrSnapshot)
		}
		sets[key] = header.Ttl
		length := dns.Len(rr)
		if length > dns.MaxMsgSize-12 {
			return nil, fmt.Errorf("%w: record too large", ErrSnapshot)
		}
		encoded := make([]byte, length)
		end, packErr := dns.PackRR(rr, encoded, 0, nil, false)
		if packErr != nil {
			return nil, fmt.Errorf("%w: record encoding", ErrSnapshot)
		}
		if _, _, unpackErr := dns.UnpackRR(encoded[:end], 0); unpackErr != nil {
			return nil, fmt.Errorf("%w: record data", ErrSnapshot)
		}
		text := string(encoded[:end])
		if _, exists := seen[text]; exists {
			continue
		}
		seen[text] = struct{}{}
		s.bytes += int64(length)
		if header.Rrtype != dns.TypeSOA {
			s.body = append(s.body, rr)
			s.keys = append(s.keys, text)
		} else {
			s.soaWire = text
		}
	}
	if s.soa == nil || !hasNS {
		return nil, fmt.Errorf("%w: missing SOA or NS", ErrSnapshot)
	}
	if digest.Validate(origin, records, nil) != nil {
		return nil, ErrSnapshot
	}
	return s, nil
}

// Origin returns the lowercase fully qualified zone name.
func (s *Snapshot) Origin() string { return s.origin }

// Serial returns the snapshot's SOA serial.
func (s *Snapshot) Serial() uint32 { return s.soa.Serial }

// Expired reports whether the image is outside its signatures' common
// serving interval, including before inception. Unsigned images never expire.
func (s *Snapshot) Expired(now time.Time) bool {
	return !s.window.Contains(now)
}

// Records returns a fresh complete zone image with the SOA first, exactly once.
func (s *Snapshot) Records() []dns.RR {
	result := make([]dns.RR, 0, len(s.body)+1)
	result = append(result, dns.Copy(s.soa))
	for _, rr := range s.body {
		result = append(result, dns.Copy(rr))
	}
	return result
}

// Wire returns the validated uncompressed records with the SOA first.
func (s *Snapshot) Wire() []byte {
	wire := make([]byte, 0, s.bytes)
	wire = append(wire, s.soaWire...)
	for _, key := range s.keys {
		wire = append(wire, key...)
	}
	return wire
}

// NextSerial advances an automatically managed SOA serial, skipping zero
// on wraparound as recommended by RFC 2136 section 7.11.
func NextSerial(serial uint32) uint32 { return max(1, serial+1) }

// SerialAfter implements RFC 1982's defined 32-bit serial ordering. The exactly
// half-range case is unordered and returns false in both directions.
func SerialAfter(next, previous uint32) bool {
	return next != previous && next-previous < 1<<31
}

// StoreOptions bounds the global journal, across every zone. Zero values select
// 256 retained changes, 32 MiB of journal records and at most 10,000 zones. A
// negative value removes that limit.
// Current snapshots are owned data; callers additionally bound their input size.
type StoreOptions struct {
	HistoryEntries int
	HistoryBytes   int64
	MaxZones       int
}

// Keep the exact uncompressed size from publication. Presentation escapes
// in records such as TXT can make dns.Len overestimate the wire size.
type sizedRecord struct {
	rr   dns.RR
	size int
}

type change struct {
	origin  string
	before  *dns.SOA
	after   *dns.SOA
	deleted []sizedRecord
	added   []sizedRecord
	bytes   int64
}

// View pins one immutable transfer directory and its IXFR history.
type View struct {
	zones   map[string]*Snapshot
	history []change
	bytes   int64
}

// Store publishes one immutable current-zone directory and bounded IXFR journal
// atomically. Readers pin one view for a complete transfer. It has no worker.
type Store struct {
	mu      sync.Mutex
	view    atomic.Pointer[View]
	options StoreOptions
}

func bound[T int | int64](value *T, standard, unlimited T) {
	switch {
	case *value == 0:
		*value = standard
	case *value < 0:
		*value = unlimited
	}
}

// NewStore constructs an empty transfer store with bounded global history.
func NewStore(options StoreOptions) *Store {
	bound(&options.HistoryEntries, 256, math.MaxInt)
	bound(&options.HistoryBytes, 32<<20, math.MaxInt64)
	bound(&options.MaxZones, 10_000, math.MaxInt)
	s := &Store{options: options}
	s.view.Store(&View{zones: make(map[string]*Snapshot)})
	return s
}

// Load returns the current immutable snapshot. Missing zones return false.
func (s *Store) Load(origin string) (*Snapshot, bool) {
	origin, err := dnsname.Canonical(origin)
	if err != nil {
		return nil, false
	}
	view := s.view.Load()
	if view == nil {
		return nil, false
	}
	snapshot, exists := view.zones[origin]
	return snapshot, exists
}

// Publish commits a complete default snapshot and its diff. Call only after the
// caller has durably stored that generation. Changed data or renewed DNSSEC
// signatures must advance the serial; RFC 1982 wraparound is supported.
func (s *Store) Publish(snapshot *Snapshot) error {
	if snapshot == nil || snapshot.soa == nil {
		return ErrSnapshot
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.view.Load()
	if old == nil {
		return ErrConfig
	}
	next := cloneView(old)
	if err := s.add(next, snapshot); err != nil {
		return err
	}
	s.view.Store(next)
	return nil
}

func cloneView(old *View) *View {
	return &View{zones: maps.Clone(old.zones), history: slices.Clone(old.history), bytes: old.bytes}
}

func (s *Store) add(next *View, snapshot *Snapshot) error {
	previous := next.zones[snapshot.origin]
	if previous == snapshot {
		return nil
	}
	if previous != nil && !SerialAfter(snapshot.Serial(), previous.Serial()) {
		return ErrSerial
	}
	if previous == nil && len(next.zones) >= s.options.MaxZones {
		return exceeded("zones")
	}
	next.zones[snapshot.origin] = snapshot
	if previous != nil {
		delta := difference(previous, snapshot)
		next.history = append(next.history, delta)
		next.bytes += delta.bytes
	}
	for len(next.history) > s.options.HistoryEntries || next.bytes > s.options.HistoryBytes {
		next.bytes -= next.history[0].bytes
		next.history[0] = change{}
		next.history = next.history[1:]
	}
	return nil
}

// Remove atomically removes a zone and its retained journal. Transfers already
// started finish their pinned snapshot; terminate their connections to revoke
// access immediately.
func (s *Store) Remove(origin string) bool {
	origin, err := dnsname.Canonical(origin)
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.view.Load()
	if old == nil || old.zones[origin] == nil {
		return false
	}
	next := &View{zones: maps.Clone(old.zones), history: make([]change, 0, len(old.history))}
	delete(next.zones, origin)
	for _, delta := range old.history {
		if delta.origin != origin {
			next.history = append(next.history, delta)
			next.bytes += delta.bytes
		}
	}
	s.view.Store(next)
	return true
}

func difference(before, after *Snapshot) change {
	delta := change{origin: after.origin, before: before.soa, after: after.soa}
	old := make(map[string]dns.RR, len(before.body))
	newRecords := make(map[string]dns.RR, len(after.body))
	for i, rr := range before.body {
		old[before.keys[i]] = rr
	}
	for i, rr := range after.body {
		key := after.keys[i]
		newRecords[key] = rr
		if _, exists := old[key]; !exists {
			delta.added = append(delta.added, sizedRecord{rr, len(key)})
			delta.bytes += int64(len(key))
		}
	}
	for i, rr := range before.body {
		key := before.keys[i]
		if _, exists := newRecords[key]; !exists {
			delta.deleted = append(delta.deleted, sizedRecord{rr, len(key)})
			delta.bytes += int64(len(key))
		}
	}
	delta.bytes += int64(len(before.soaWire) + len(after.soaWire))
	return delta
}

type transferPlan struct {
	snapshot *Snapshot
	deltas   []change
	single   bool
}

// plan finds a continuous history. Only the exchange knows how much it
// costs to frame that history for this request.
//
// A serial identifies a version only within half the serial space (RFC 1982
// section 3.2), and the retained history can be longer. The search therefore
// follows the chain of versions back from the current image, and a serial that
// names two retained versions selects no history: the full zone is sent, as
// RFC 1995 section 4 allows whenever the difference is not available.
func (v *View) plan(origin string, qtype uint16, serial uint32) (transferPlan, bool) {
	snapshot := v.zones[origin]
	if snapshot == nil {
		return transferPlan{}, false
	}
	plan := transferPlan{snapshot: snapshot}
	if qtype != dns.TypeIXFR {
		return plan, true
	}
	if serial == snapshot.Serial() || SerialAfter(serial, snapshot.Serial()) {
		plan.single = true
		return plan, true
	}
	start, after := -1, snapshot.soa
	for i, delta := range slices.Backward(v.history) {
		if delta.origin != origin {
			continue
		}
		if delta.after != after {
			break
		}
		after = delta.before
		if delta.before.Serial != serial {
			continue
		}
		if start >= 0 {
			return plan, true
		}
		start = i
	}
	if start < 0 {
		return plan, true
	}
	for _, delta := range v.history[start:] {
		if delta.origin == origin {
			plan.deltas = append(plan.deltas, delta)
		}
	}
	return plan, true
}

func (p transferPlan) each(yield func(dns.RR, int) bool) {
	soa := p.snapshot.soa
	size := len(p.snapshot.soaWire)
	if !yield(soa, size) || p.single {
		return
	}
	if len(p.deltas) == 0 {
		for i, rr := range p.snapshot.body {
			if !yield(rr, len(p.snapshot.keys[i])) {
				return
			}
		}
	} else {
		for _, delta := range p.deltas {
			if !yield(delta.before, dns.Len(delta.before)) {
				return
			}
			for _, r := range delta.deleted {
				if !yield(r.rr, r.size) {
					return
				}
			}
			if !yield(delta.after, dns.Len(delta.after)) {
				return
			}
			for _, r := range delta.added {
				if !yield(r.rr, r.size) {
					return
				}
			}
		}
	}
	yield(soa, size)
}

// View captures a read-only generation for a transfer.
func (s *Store) View() *View { return s.view.Load() }

// Batch stages an unpublished fork for ordered replay with one directory copy.
// A batch belongs to a single goroutine until Store consumes it.
type Batch struct {
	store *Store
	view  *View
}

// Batch starts a detached atomic publication.
func (s *Store) Batch() *Batch {
	return &Batch{store: &Store{options: s.options}, view: cloneView(s.view.Load())}
}

// Load looks up a staged canonical origin.
func (b *Batch) Load(name string) (*Snapshot, bool) { v, ok := b.view.zones[name]; return v, ok }

// Publish stages a serial-checked snapshot.
func (b *Batch) Publish(s *Snapshot) error {
	if s == nil || s.soa == nil {
		return ErrSnapshot
	}
	return b.store.add(b.view, s)
}

// Remove stages a tombstone and discards its history.
func (b *Batch) Remove(name string) bool {
	if b.view.zones[name] == nil {
		return false
	}
	delete(b.view.zones, name)
	b.view.history = slices.DeleteFunc(b.view.history, func(c change) bool {
		if c.origin == name {
			b.view.bytes -= c.bytes
			return true
		}
		return false
	})
	return true
}

// Store seals the batch and returns the new directory.
func (b *Batch) Store() *Store { b.store.view.Store(b.view); b.view = nil; return b.store }
