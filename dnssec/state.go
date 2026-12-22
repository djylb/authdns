package dnssec

import (
	"crypto"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/miekg/dns"
)

// Phase is one stage of a key change.
type Phase uint8

const (
	// Stable has no change in progress. A State without keys is unsigned.
	Stable Phase = iota
	// Introduced publishes the new keys beside the old ones.
	Introduced
	// Switched signs ordinary data with the new keys only. The old keys stay
	// published for cached signatures.
	Switched
	// Parent waits until the parent zone holds the wanted DS records and caches
	// have dropped the previous ones.
	Parent
)

// String returns a short stable name for documents and logs.
func (p Phase) String() string {
	switch p {
	case Introduced:
		return "introduced"
	case Switched:
		return "switched"
	case Parent:
		return "parent"
	default:
		return "stable"
	}
}

// CacheState tells how much cached data carries a signature by a key.
type CacheState uint8

const (
	// CachedNone means no ordinary data.
	CachedNone CacheState = iota
	// CachedSome means that the key signed data during the longest TTL of the
	// zone, which is the larger of Timing.MaxTTL and the DNSKEY TTL.
	CachedSome
	// CachedAll means that the key signed all data during that time and is
	// in every cached DNSKEY RRset.
	CachedAll
)

// StateKey is one published key of a State.
type StateKey struct {
	// PresentAt and AbsentAt start uninterrupted confirmations by every parent
	// server. Absence counts only while the DS is not being requested.
	// An ambiguous DS can refute absence but cannot prove presence.
	PresentAt time.Time `json:"presentAt"`
	AbsentAt  time.Time `json:"absentAt"`
	// HeldFrom records when a full DS TTL of confirmed presence elapsed.
	HeldFrom time.Time  `json:"heldFrom"`
	DNSKEY   dns.DNSKEY `json:"dnskey"`
	// Requested selects this key for publication at the parent. Disable
	// suspends the request until signing resumes.
	Requested bool `json:"requested"`
	// Role is the job of the key once it is in full use.
	Role Role `json:"role"`
	// Active is its job in the current step.
	Active Role `json:"active"`
	// Target reports that the key stays after the change.
	Target bool `json:"target"`
	// Anchored reports that the parent or a cache might name this key.
	// A request or a possible match on any known server creates this risk.
	Anchored bool `json:"anchored"`
	// Delegated reports that the parent may have held a DS record for this
	// key at any time. Its signature can outlive the record in caches.
	Delegated bool `json:"delegated"`
	// Known reports that every cached DNSKEY RRset contains this key: all
	// servers have published it for a DNSKEY TTL.
	Known bool `json:"known"`
	// Cached describes the data that caches may hold.
	Cached CacheState `json:"cached"`
}

// State is the durable progress of turning signing on or off and of replacing
// keys. It holds no private material, does no I/O and reads no clock, so it can
// be stored as JSON and advanced by any single coordinator. The zero value is
// an unsigned zone.
//
// Change and Disable start a change and Advance completes it. After each new
// Step, store the State, give every answering server SignerKeys and Signals,
// and report the lowest step that all of them publish in Observation.Applied.
// Drop removes a compromised key without waiting. Adopt takes over a zone that
// is already signed.
//
// Secondaries answer with the signatures of the transferred image. Publish every
// step of a transferred zone with a newer SOA serial, and count a secondary as
// publishing a step once it serves that serial.
//
// A State restored from a backup can be older than what the servers publish. It
// must go through Adopt before anything else: a step number alone does not show
// that two histories have parted. A State is stored as JSON with its format
// number. One of another format cannot be read, and its zone is taken over
// with Adopt on the zero State.
//
// Invariants for a single history, with complete server lists, synchronized
// observations and TTL bounds covering all answers still in circulation:
//
//   - I1. Every combination of cached DS, DNSKEY and data from any servers
//     validates, except during a failure window reported by Drop. An outside
//     change at the parent must itself preserve a validation path.
//   - I2. Only Drop can remove a key while a DS may still depend on it.
//   - I3. Event times never exceed the latest observation time, which never
//     moves back. An older observation can end a confirmation and cannot
//     start one. A new clock epoch restarts all waits.
//   - I4. Equal steps have identical SignerKeys, ParentDS and Signals.
//   - I5. Once the servers and parent follow the publication, every change
//     finishes if complete parent observations recur within one DS TTL,
//     even with missing answers between them.
type State struct {
	// ObservedAt is the latest Observation.Now of the clock epoch. It is the
	// present for all waits. ParentAt is the last complete observation of
	// all parent servers.
	ObservedAt time.Time `json:"observedAt"`
	ParentAt   time.Time `json:"parentAt"`
	// CleanAt starts the wait for the last unverifiable DS to expire.
	CleanAt time.Time  `json:"cleanAt"`
	Keys    []StateKey `json:"keys"`
	// Dropped lists compromised keys that still have effects. Change refuses
	// them.
	Dropped []DroppedKey `json:"dropped"`
	// AppliedAt is when all servers were first seen at Step.
	AppliedAt time.Time `json:"appliedAt"`
	// ConfirmedAt is when all servers of the parent were first seen with the
	// wanted DS records and no others.
	ConfirmedAt time.Time `json:"confirmedAt"`
	// AdoptedUntil is when caches have dropped every DS record that the parent
	// withdrew before Adopt. No key leaves before. Advance clears it.
	AdoptedUntil time.Time `json:"adoptedUntil"`
	// Step increases whenever the published keys or signals change.
	Step uint64 `json:"step"`
	// Epoch is the highest Observation.Epoch.
	Epoch uint64 `json:"epoch"`
	// DSTTL is the largest DS TTL that applied since the zone was signed.
	DSTTL uint32 `json:"dsTtl"`
	Phase Phase  `json:"phase"`
	// Unverified means a DS without an eligible signer may still be cached.
	Unverified bool `json:"unverified"`
	// Full makes the Introduced phase wait for the longest TTL of the zone
	// instead of the DNSKEY TTL, because cached data may lack a signature by
	// these algorithms.
	Full bool `json:"full"`
}

// ParentServer is the answer of one server of the parent zone to a DS query.
type ParentServer struct {
	// DS is the RRset, empty if the server denies that one exists.
	DS []dns.DS
	// Known is false for a server that gave no usable answer.
	Known bool
}

// Observation is what an observer found at one moment. Observations can be
// reported late, repeatedly and in any order.
type Observation struct {
	// Now is when the answers were collected, by a synchronized clock, not
	// when they are reported. The latest Now is the present of the State. An
	// observation with an earlier Now is late: it can end a confirmation
	// that it contradicts, and starts none.
	Now time.Time
	// Epoch counts the corrections of the clock that gives Now. Increase it
	// with every correction, in either direction. A higher epoch restarts all
	// waits, and observations of a lower one are late. Without it a clock
	// that was set forward counts as elapsed time and can allow the
	// withdrawal of a key that caches still depend on, and one that was set
	// back makes all observations late until it has caught up. A gap longer
	// than all cache lifetimes restarts the waits by itself.
	Epoch uint64
	// Parent lists every server of the parent zone, also those that did not
	// answer. Only a complete set of known answers, taken while every
	// answering server publishes the current step, can start or refresh a
	// confirmation: before, the parent can still follow an older request. A
	// single known answer can refute one. Missing answers and an empty list
	// leave unexpired confirmations unchanged.
	//
	// Once no server publishes an older request, the parent must not return
	// to one: RFC 7344 section 6.2 obliges it to keep an old CDS or CDNSKEY
	// RRset, for example from a cache, from replacing a newer one. No wait on
	// this side can stand in for that. A confirmation by a parent that takes
	// requests from a cache without this check proves nothing: with such a
	// parent, set its DS records by hand and publish no Signals.
	Parent []ParentServer
	// Applied is the lowest State.Step that any answering server publishes,
	// including secondaries. Omit a server only when it can no longer answer. One
	// that uses Config.SignedKeys stops when the last set given to it expires;
	// allow for the error of its clock.
	Applied uint64
	// Latest is the highest step that any server publishes. It detects an
	// outdated State. Zero selects Applied.
	Latest uint64
}

func (o Observation) latest() uint64 { return max(o.Applied, o.Latest) }

// Timing bounds how long caches keep records and how long signatures can be
// replayed. Zero values select a day, and 30 days for DSValidity.
type Timing struct {
	// KeySetValidity is the Config.Validity of servers that sign the DNSKEY
	// RRset themselves. Drop and Exposure use it.
	KeySetValidity time.Duration
	// DSValidity is the longest validity of the parent's signatures over DS
	// records. Drop and Exposure use it.
	DSValidity time.Duration
	// MaxTTL covers every record of the zone, including negative answers. The
	// DNSKEY RRset has its own TTL, which the keys state: a smaller MaxTTL is
	// raised to it.
	MaxTTL uint32
	// DSTTL covers the DS records at the parent.
	DSTTL uint32
}

// Validate returns the effective timing or ErrConfig for a negative validity.
func (t Timing) Validate() (Timing, error) {
	if t.KeySetValidity < 0 || t.DSValidity < 0 {
		return Timing{}, fmt.Errorf("%w: negative signature validity", ErrConfig)
	}
	if t.MaxTTL == 0 {
		t.MaxTTL = defaultMaxTTL
	}
	if t.DSTTL == 0 {
		t.DSTTL = defaultMaxTTL
	}
	if t.KeySetValidity == 0 {
		t.KeySetValidity = defaultValidity
	}
	if t.DSValidity == 0 {
		t.DSValidity = 30 * 24 * time.Hour
	}
	return t, nil
}

// recordTTL is how long a cache can keep any record of a zone whose DNSKEY
// RRset has the TTL keyTTL. Every wait for cached answers of the zone uses it.
func (t Timing) recordTTL(keyTTL uint32) uint32 { return max(t.MaxTTL, keyTTL) }

// keyTTL is the TTL of the DNSKEY RRset, or zero for an unsigned zone.
func (s State) keyTTL() uint32 {
	if len(s.Keys) == 0 {
		return 0
	}
	return s.Keys[0].DNSKEY.Hdr.Ttl
}

// WaitReason tells what a State needs before its next step.
type WaitReason uint8

const (
	// WaitNothing means that no change is in progress. Dropped keys can remain in
	// State.Dropped until their misuse limit.
	WaitNothing WaitReason = iota
	// WaitServers means that a server has not published the current step.
	WaitServers
	// WaitCaches means that old records may be cached until Wait.Until.
	WaitCaches
	// WaitParent means that the parent does not hold the DS records of
	// State.ParentDS, that it still holds one of a dropped key, or that its
	// content is unknown.
	WaitParent
	// WaitAdopt means that a server publishes a later step than this State,
	// which is therefore outdated. Use Adopt.
	WaitAdopt
)

// String returns a short stable name for documents and logs.
func (r WaitReason) String() string {
	switch r {
	case WaitServers:
		return "servers"
	case WaitCaches:
		return "caches"
	case WaitParent:
		return "parent"
	case WaitAdopt:
		return "adopt"
	default:
		return "nothing"
	}
}

// Wait describes the condition for the next step. Until is set for WaitCaches.
type Wait struct {
	Until time.Time
	For   WaitReason
}

// Disabling reports that the zone is still signed but is becoming unsigned.
func (s State) Disabling() bool {
	return len(s.Keys) != 0 && !slices.ContainsFunc(s.Keys, func(k StateKey) bool { return k.Target })
}

// Change starts the transition to a complete new key configuration, from an
// unsigned zone or from other keys. Private handles are ignored. Keys that stay
// must be listed again. It returns ErrBusy while another change is in progress,
// with two exceptions: a zone being disabled can be signed again, and a change
// that only waits for new DS records at the parent can be followed by another.
func (s State) Change(next []Key) (State, error) {
	disabling := s.Disabling()
	adding := s.Phase == Parent && !slices.ContainsFunc(s.Keys, func(k StateKey) bool { return !k.Target && k.Role.signsKeys() })
	if s.Phase != Stable && !adding && !disabling {
		return s, ErrBusy
	}
	if len(next) == 0 {
		return s, fmt.Errorf("%w: use Disable to remove all keys", ErrConfig)
	}
	next, origin, err := stateKeys(next)
	if err != nil {
		return s, err
	}
	published := make([]dns.RR, len(next))
	for i := range next {
		if next[i].Role == Standby {
			return s, fmt.Errorf("%w: standby key as a target", ErrConfig)
		}
		if s.dropped(&next[i].DNSKEY) {
			return s, fmt.Errorf("%w: key was dropped as compromised", ErrKey)
		}
		published[i] = &next[i].DNSKEY
	}
	if err = validateCoverage(published, next, true, true); err != nil {
		return s, err
	}
	covered := s.dataAlgorithms(func(StateKey) bool { return true })
	result := s
	result.Keys = slices.Clone(s.Keys)
	known := len(result.Keys)
	for i := range result.Keys {
		result.Keys[i].Target = false
	}
	for _, key := range next {
		i := slices.IndexFunc(result.Keys, func(k StateKey) bool { return k.DNSKEY.PublicKey == key.DNSKEY.PublicKey })
		if i >= 0 {
			old := &result.Keys[i]
			if !samePublicKey(&old.DNSKEY, &key.DNSKEY) || old.DNSKEY.Hdr.Ttl != key.DNSKEY.Hdr.Ttl {
				return s, fmt.Errorf("%w: published key with other flags or TTL", ErrKey)
			}
			old.Role, old.Target = key.Role, true
			continue
		}
		if len(result.Keys) != 0 {
			first := &result.Keys[0].DNSKEY.Hdr
			if first.Name != origin || first.Ttl != key.DNSKEY.Hdr.Ttl {
				return s, fmt.Errorf("%w: mixed zones or DNSKEY TTL", ErrKey)
			}
		}
		// Caches cannot validate data signed by a key they have not seen, so a
		// new key signs data only if no published key has its algorithm.
		signsData := key.Role.signsData() && !covered[key.DNSKEY.Algorithm]
		result.Keys = append(result.Keys, StateKey{DNSKEY: key.DNSKEY, Role: key.Role,
			Active: roleOf(key.Role.signsKeys(), signsData), Target: true})
	}
	if !disabling && slices.Equal(result.Keys, s.Keys) && (s.Phase == Parent || s.settled()) {
		return s, nil
	}
	// Until the first DS record is requested, caches may hold any older data.
	result.Full = disabling || !s.requested() || !s.AdoptedUntil.IsZero() || result.mixedSignatures()
	if result.Full || len(result.Keys) != known {
		return s.publish(result.enter(Introduced)), nil
	}
	return s.publish(result.proceed(Introduced)), nil
}

// Disable starts the return to an unsigned zone. It is valid at any time and
// replaces a change in progress. The zone keeps its keys and signatures until
// the parent has no DS record and caches have dropped it.
func (s State) Disable() State {
	if len(s.Keys) == 0 || s.Disabling() {
		return s
	}
	old := s
	s.Keys = slices.Clone(s.Keys)
	for i := range s.Keys {
		s.Keys[i].Target = false
	}
	return old.publish(s.enter(Parent))
}

// Advance records an observation and moves at most one step forward. Store the
// result even if the step is unchanged: it holds the start of the current wait.
// While a change is pending or Dropped is nonempty, obtain a complete
// observation at least once per DS TTL. Report partial observations too,
// since known answers can refute confirmations. An outdated State records
// the observation and returns WaitAdopt without changing publication.
func (s State) Advance(o Observation, t Timing) (State, Wait, error) {
	t, err := t.Validate()
	if err != nil {
		return s, Wait{}, err
	}
	next := s.observe(o, t, false)
	if o.latest() > s.Step {
		return next, Wait{For: WaitAdopt}, nil
	}
	next, wait := next.advance(next.ObservedAt, t)
	return s.publish(next), wait, nil
}

// stateFormat is the number of the stored form. It changes whenever a
// State of the previous form would be read with another meaning.
const stateFormat = 1

type storedState State

// MarshalJSON stores the State with its format number.
func (s State) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Format int `json:"format"`
		storedState
	}{stateFormat, storedState(s)})
}

// UnmarshalJSON reads a stored State. It returns ErrFormat for another format.
func (s *State) UnmarshalJSON(data []byte) error {
	stored := struct {
		Format *int `json:"format"`
		*storedState
	}{storedState: (*storedState)(s)}
	if err := json.Unmarshal(data, &stored); err != nil {
		return err
	}
	if stored.Format == nil || *stored.Format != stateFormat {
		*s = State{}
		return ErrFormat
	}
	return nil
}

func (s State) advance(now time.Time, t Timing) (State, Wait) {
	// A key set that lacks a key or its signature stays cached for the DNSKEY
	// TTL, data without a signature for MaxTTL.
	records := t.recordTTL(s.keyTTL())
	if s.Phase != Stable && s.Unverified {
		return s, Wait{For: WaitParent}
	}
	if s.Phase == Stable {
		if !s.AppliedAt.IsZero() && !now.Before(s.AppliedAt.Add(seconds(records))) {
			s.renewed()
		}
		return s, s.dropWait(now, t)
	}
	if s.AppliedAt.IsZero() {
		return s, Wait{For: WaitServers}
	}
	until := s.AppliedAt
	switch s.Phase {
	case Introduced:
		ttl := records
		if !s.Full {
			ttl = s.keyTTL()
		}
		until = until.Add(seconds(ttl))
	case Switched:
		until = until.Add(seconds(records))
	default:
		if s.ConfirmedAt.IsZero() {
			return s, Wait{For: WaitParent}
		}
		// Adding DS records needs no wait. Removing them does.
		if slices.ContainsFunc(s.Keys, func(k StateKey) bool { return !k.Target }) {
			until = s.ConfirmedAt.Add(seconds(s.DSTTL))
		}
	}
	if s.AdoptedUntil.After(until) {
		until = s.AdoptedUntil
	}
	if now.Before(until) {
		return s, Wait{For: WaitCaches, Until: until}
	}
	if s.Phase == Switched || s.Phase == Introduced && s.Full {
		s.renewed()
	}
	s = s.proceed(s.Phase)
	if s.Phase == Stable {
		return s, s.dropWait(now, t)
	}
	return s, Wait{For: WaitServers}
}

const (
	defaultMaxTTL   = 86400
	defaultValidity = 24 * time.Hour
)

// expected is the content of caches that hold only data of the current step.
func (k StateKey) expected() CacheState {
	if k.Active.signsData() {
		return CachedAll
	}
	return CachedNone
}

// mixedSignatures reports whether a DNSKEY TTL alone could leave cached
// data without signatures from the signers of the proposed step.
func (s State) mixedSignatures() bool {
	return slices.ContainsFunc(s.Keys, func(k StateKey) bool { return k.Cached != k.expected() })
}

// renewed records that all older data has left the caches.
func (s State) renewed() {
	for i := range s.Keys {
		s.Keys[i].Cached = s.Keys[i].expected()
	}
}

// settled reports that a completed change left nothing to do.
func (s State) settled() bool {
	return s.Phase == Stable && !s.awaitsParent() && !slices.ContainsFunc(s.Keys, func(k StateKey) bool { return !k.Target })
}

// publish compares the inputs to all three publication functions. A phase
// change or a new observation alone requires no server update.
func (s State) publish(next State) State {
	if s.Disabling() != next.Disabling() || !slices.EqualFunc(s.Keys, next.Keys, func(a, b StateKey) bool {
		return a.DNSKEY == b.DNSKEY && a.Active == b.Active && s.requests(a) == next.requests(b)
	}) {
		next.Step++
		next.AppliedAt = time.Time{}
	}
	return next
}

func (s State) enter(phase Phase) State {
	s.Keys = slices.Clone(s.Keys)
	s.Phase = phase
	disabling := s.Disabling()
	for i := range s.Keys {
		k := &s.Keys[i]
		if k.Active.signsData() && k.Cached == CachedNone {
			k.Cached = CachedSome
		}
		if phase == Parent && !disabling {
			k.Requested = k.Target && k.eligible()
		}
		if s.requests(*k) {
			k.Anchored, k.Delegated = true, true
			k.AbsentAt = time.Time{}
		} else {
			k.PresentAt, k.HeldFrom = time.Time{}, time.Time{}
		}
	}
	s.AppliedAt = time.Time{}
	if phase != Stable {
		s.ConfirmedAt = time.Time{}
	}
	return s
}

// proceed enters the first later phase that changes anything.
func (s State) proceed(from Phase) State {
	if from < Switched {
		covered := s.dataAlgorithms(func(k StateKey) bool { return k.Target })
		keys := slices.Clone(s.Keys)
		changed := false
		for i := range keys {
			k := &keys[i]
			active := k.Role
			if !k.Target {
				// An algorithm still named by the old DS records needs signatures.
				active = roleOf(k.Active.signsKeys(), k.Active.signsData() && !covered[k.DNSKEY.Algorithm])
			}
			changed = changed || active != k.Active
			k.Active = active
		}
		if changed {
			s.Keys = keys
			return s.enter(Switched)
		}
	}
	if from < Parent && (s.awaitsParent() || slices.ContainsFunc(s.Keys, func(k StateKey) bool { return !k.Target })) {
		return s.enter(Parent)
	}
	keys := make([]StateKey, 0, len(s.Keys))
	for _, k := range s.Keys {
		if k.Target {
			keys = append(keys, k)
		}
	}
	s.Keys, s.Full = keys, false
	if len(keys) == 0 {
		s.DSTTL = 0
	}
	return s.enter(Stable)
}

// awaitsParent reports that the parent does not match the keys that stay.
func (s State) awaitsParent() bool {
	return slices.ContainsFunc(s.Keys, func(k StateKey) bool {
		if k.Target {
			return k.Role.signsKeys() && !k.Requested
		}
		return k.Anchored
	})
}

// requests reports whether the parent should hold a DS record for k.
func (s State) requests(k StateKey) bool {
	return k.Requested && k.eligible() && (s.Phase != Parent || k.Target)
}

func (k StateKey) eligible() bool {
	return delegatable(k.Active, &k.DNSKEY)
}

func delegatable(role Role, key *dns.DNSKEY) bool {
	return role.signsKeys() && key.Flags == 257
}

// stateKeys also checks the wire encoding before a future step needs to
// generate DS and child signals, including for a successor or standby.
func stateKeys(input []Key) ([]Key, string, error) {
	keys, origin, err := normalizeKeys(input)
	if err != nil {
		return nil, "", err
	}
	for i := range keys {
		if keys[i].DNSKEY.KeyTag() == 0 || keys[i].DNSKEY.ToDS(dns.SHA256) == nil {
			return nil, "", fmt.Errorf("%w: unusable DNSKEY", ErrConfig)
		}
	}
	return keys, origin, nil
}

// dataAlgorithms returns the algorithms that sign ordinary data, now for
// published keys and after the change for keys that stay.
func (s State) dataAlgorithms(include func(StateKey) bool) map[uint8]bool {
	algorithms := make(map[uint8]bool)
	for _, k := range s.Keys {
		if include(k) && (k.Active.signsData() || k.Target && k.Role.signsData()) {
			algorithms[k.DNSKEY.Algorithm] = true
		}
	}
	return algorithms
}

// parentKeys returns the keys that the parent should currently delegate to.
func (s State) parentKeys() []Key {
	var keys []Key
	for _, k := range s.Keys {
		if s.requests(k) {
			keys = append(keys, Key{DNSKEY: k.DNSKEY, Role: KeySigning})
		}
	}
	return keys
}

// ParentDS returns the DS records the parent should hold at this step, and no
// others. It is empty while the zone is being enabled, until the Parent phase,
// and while it is being disabled. A zero digest selects SHA-256.
func (s State) ParentDS(digest uint8) ([]*dns.DS, error) {
	keys := s.parentKeys()
	public := make([]dns.DNSKEY, len(keys))
	for i := range keys {
		public[i] = keys[i].DNSKEY
	}
	return delegationSigners(public, digest)
}

// Signals returns the CDS and CDNSKEY records for this step, for
// Config.Signals. They ask the parent for the content of ParentDS, or for
// deletion while the zone is being disabled.
func (s State) Signals(digest uint8) ([]dns.RR, error) {
	if s.Disabling() {
		return DeleteSignals(s.Keys[0].DNSKEY.Hdr.Name, s.Keys[0].DNSKEY.Hdr.Ttl)
	}
	keys := s.parentKeys()
	if len(keys) == 0 {
		return nil, nil
	}
	return ChildSignals(keys, digest)
}

// SignerKeys returns all keys with their current roles, for Config.Keys. Open
// supplies the private handle of a public key, or nil where it is not
// available. A server that uses Config.SignedKeys must leave out the
// key-signing keys.
func (s State) SignerKeys(open func(dns.DNSKEY) crypto.Signer) []Key {
	keys := make([]Key, len(s.Keys))
	for i, k := range s.Keys {
		keys[i] = Key{DNSKEY: k.DNSKEY, Role: k.Active}
		if k.Active != Standby {
			keys[i].Private = open(k.DNSKEY)
		}
	}
	return keys
}
