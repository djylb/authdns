package dnssec

import (
	"crypto"
	"fmt"
	"slices"
	"strings"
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
	// CachedSome means that the key signed data during the last MaxTTL.
	CachedSome
	// CachedAll means that the key signed all data during the last MaxTTL.
	CachedAll
)

// StateKey is one published key of a State.
type StateKey struct {
	// HeldFrom is when every DS RRset in caches includes the key. It is zero
	// before the parent is known to hold the record and after the state withdrew it.
	HeldFrom time.Time  `json:"heldFrom"`
	DNSKEY   dns.DNSKEY `json:"dnskey"`
	// Role is the job of the key once it is in full use.
	Role Role `json:"role"`
	// Active is its job in the current step.
	Active Role `json:"active"`
	// Target reports that the key stays after the change.
	Target bool `json:"target"`
	// Anchored reports that the parent may hold a DS record for the key: the
	// state asked for it or an observation had it. It lasts until the key leaves,
	// also while the request is withdrawn.
	Anchored bool `json:"anchored"`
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
// that two histories have parted.
type State struct {
	Keys []StateKey `json:"keys"`
	// Dropped lists compromised keys that still have effects. Change refuses
	// them.
	Dropped []DroppedKey `json:"dropped"`
	// AppliedAt is when all servers were first seen at Step.
	AppliedAt time.Time `json:"appliedAt"`
	// ConfirmedAt is when all servers of the parent were first seen with the
	// wanted DS records and no other key of this state.
	ConfirmedAt time.Time `json:"confirmedAt"`
	// AdoptedUntil is when caches have dropped every DS record that the parent
	// withdrew before Adopt. No key leaves before. Advance clears it.
	AdoptedUntil time.Time `json:"adoptedUntil"`
	// Step increases whenever the published keys or signals change.
	Step uint64 `json:"step"`
	// DSTTL is the largest DS TTL that applied since the zone was signed.
	DSTTL uint32 `json:"dsTtl"`
	Phase Phase  `json:"phase"`
	// Full makes the Introduced phase wait for all record TTLs instead of the
	// DNSKEY TTL, because cached data may lack a signature by these algorithms.
	Full bool `json:"full"`
}

// ParentServer is the answer of one server of the parent zone to a DS query.
type ParentServer struct {
	// DS is the RRset, empty if the server denies that one exists.
	DS []dns.DS
	// Known is false for a server that gave no usable answer.
	Known bool
}

// Observation is what the coordinator currently knows.
type Observation struct {
	// Now must come from a synchronized clock. Recorded times that turn out to
	// lie in the future are corrected, but a clock that is behind shortens waits
	// without a trace.
	Now time.Time
	// Parent lists every server of the parent zone, also those that did not
	// answer. Something is confirmed only if all of them are known. An empty list
	// means that nothing is known.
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

// parent compares the DS RRset of every parent server with a condition. One
// known server is enough to refute it. All must be known to confirm it.
func (o Observation) parent(holds func([]dns.DS) bool) (confirmed, refuted bool) {
	confirmed = len(o.Parent) != 0
	for _, server := range o.Parent {
		switch {
		case !server.Known:
			confirmed = false
		case !holds(server.DS):
			refuted = true
		}
	}
	return confirmed && !refuted, refuted
}

// dsTTL returns the largest DS TTL at the parent, or least if that is larger.
func (o Observation) dsTTL(least uint32) uint32 {
	for _, server := range o.Parent {
		for i := range server.DS {
			if server.Known {
				least = max(least, server.DS[i].Hdr.Ttl)
			}
		}
	}
	return least
}

// Timing bounds how long caches keep records and how long signatures can be
// replayed. Zero values select a day, and 30 days for DSValidity.
type Timing struct {
	// KeySetValidity is the Config.Validity of servers that sign the DNSKEY
	// RRset themselves. Only Drop needs it.
	KeySetValidity time.Duration
	// DSValidity is the longest validity of the parent's signatures over DS
	// records. Only Drop needs it.
	DSValidity time.Duration
	// MaxTTL covers every record of the zone, including negative answers.
	MaxTTL uint32
	// DSTTL covers the DS records at the parent.
	DSTTL uint32
}

func (t Timing) withDefaults() Timing {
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
	return t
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
	// which is therefore outdated and stays unchanged. Use Adopt.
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
	next, origin, err := normalizeKeys(next)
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
	if adding && !disabling {
		// Keys that left before the Parent phase are in no cache any more.
		result.Keys = slices.DeleteFunc(result.Keys, func(k StateKey) bool {
			return !k.Target && k.Active == Standby && k.Cached == CachedNone
		})
	}
	// Until the first DS record is requested, caches may hold any older data.
	// Adopt and Drop also leave a mixture of signatures behind.
	result.Full = disabling || !s.delegated() || !s.AdoptedUntil.IsZero() || slices.ContainsFunc(s.Keys, func(k StateKey) bool {
		return k.Cached != k.expected()
	})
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
		result.Full = result.Full || signsData
		result.Keys = append(result.Keys, StateKey{DNSKEY: key.DNSKEY, Role: key.Role,
			Active: roleOf(key.Role.signsKeys(), signsData), Target: true})
	}
	if !disabling && slices.Equal(result.Keys, s.Keys) && (s.Phase == Parent || s.settled()) {
		return s, nil
	}
	if result.Full || len(result.Keys) != known || known != len(s.Keys) {
		return result.enter(Introduced), nil
	}
	return result.proceed(Introduced), nil
}

// Disable starts the return to an unsigned zone. It is valid at any time and
// replaces a change in progress. The zone keeps its keys and signatures until
// the parent has no DS record and caches have dropped it.
func (s State) Disable() State {
	if len(s.Keys) == 0 || s.Disabling() {
		return s
	}
	s.Keys = slices.Clone(s.Keys)
	for i := range s.Keys {
		s.Keys[i].Target = false
	}
	return s.enter(Parent)
}

// Advance records an observation and moves at most one step forward. Store the
// result even if the step is unchanged: it holds the start of the current wait.
// Keep calling it while Dropped is not empty. An outdated State is returned
// unchanged with WaitAdopt.
func (s State) Advance(o Observation, t Timing) (State, Wait) {
	if o.latest() > s.Step {
		return s, Wait{For: WaitAdopt}
	}
	t = t.withDefaults()
	s = s.observe(o, t)
	if !o.Now.Before(s.AdoptedUntil) {
		s.AdoptedUntil = time.Time{}
	}
	if o.Applied < s.Step {
		s.AppliedAt = time.Time{}
	} else if s.AppliedAt.IsZero() {
		s.AppliedAt = o.Now
	}
	if s.Phase == Stable {
		if !s.AppliedAt.IsZero() && !o.Now.Before(s.AppliedAt.Add(seconds(t.MaxTTL))) {
			s.renewed()
		}
		return s, s.dropWait(o.Now, t)
	}
	if s.AppliedAt.IsZero() {
		return s, Wait{For: WaitServers}
	}
	until := s.AppliedAt
	switch s.Phase {
	case Introduced:
		ttl := t.MaxTTL
		if !s.Full {
			ttl = s.Keys[0].DNSKEY.Hdr.Ttl
		}
		until = until.Add(seconds(ttl))
	case Switched:
		until = until.Add(seconds(t.MaxTTL))
	default:
		if s.ConfirmedAt.IsZero() {
			return s, Wait{For: WaitParent}
		}
		// Adding DS records needs no wait. Removing them does.
		if slices.ContainsFunc(s.Keys, func(k StateKey) bool { return !k.Target && k.Role.signsKeys() }) {
			until = s.ConfirmedAt.Add(seconds(s.DSTTL))
		}
	}
	if s.AdoptedUntil.After(until) {
		until = s.AdoptedUntil
	}
	if o.Now.Before(until) {
		return s, Wait{For: WaitCaches, Until: until}
	}
	if s.Phase == Switched || s.Phase == Introduced && s.Full {
		s.renewed()
	}
	s = s.proceed(s.Phase)
	if s.Phase == Stable {
		return s, s.dropWait(o.Now, t)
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

func (s State) enter(phase Phase) State {
	s.Keys = slices.Clone(s.Keys)
	for i := range s.Keys {
		if k := &s.Keys[i]; k.Active.signsData() && k.Cached == CachedNone {
			k.Cached = CachedSome
		}
	}
	s.Phase = phase
	for i := range s.Keys {
		if k := &s.Keys[i]; s.requests(*k) {
			k.Anchored = true
		} else {
			k.HeldFrom = time.Time{}
		}
	}
	s.Step++
	s.AppliedAt, s.ConfirmedAt = time.Time{}, time.Time{}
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
	if from < Parent && s.awaitsParent() {
		return s.enter(Parent)
	}
	keys := make([]StateKey, 0, len(s.Keys))
	for _, k := range s.Keys {
		if k.Target {
			if k.Role.signsKeys() && k.HeldFrom.IsZero() {
				k.HeldFrom = s.ConfirmedAt.Add(seconds(s.DSTTL))
			}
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
			return k.Role.signsKeys() && k.HeldFrom.IsZero()
		}
		return k.Anchored
	})
}

// delegated reports that the parent may hold a DS record for a published key.
// Drop passes the fact on to the remaining keys, so it survives until the zone
// is unsigned.
func (s State) delegated() bool {
	return slices.ContainsFunc(s.Keys, func(k StateKey) bool { return k.Anchored })
}

// requests reports whether the parent should hold a DS record for k.
func (s State) requests(k StateKey) bool {
	if s.Phase == Parent {
		return k.Target && k.Role.signsKeys()
	}
	return k.Anchored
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

// observe records the state of the servers and the parent.
func (s State) observe(o Observation, t Timing) State {
	s = s.corrected(o.Now, t).track(o, t)
	s.DSTTL = o.dsTTL(s.DSTTL)
	for i := range s.Keys {
		k := &s.Keys[i]
		if _, seen := o.parent(func(ds []dns.DS) bool { return !delegates(ds, &k.DNSKEY) }); seen {
			k.Anchored = true
		}
	}
	if s.Phase != Parent {
		return s
	}
	s.DSTTL = max(s.DSTTL, t.DSTTL)
	confirmed, refuted := o.parent(func(ds []dns.DS) bool {
		if s.Disabling() {
			return len(ds) == 0
		}
		return !slices.ContainsFunc(s.Keys, func(k StateKey) bool {
			return k.Role.signsKeys() && delegates(ds, &k.DNSKEY) != k.Target
		})
	})
	switch {
	case refuted:
		s.ConfirmedAt = time.Time{}
	case confirmed && s.ConfirmedAt.IsZero():
		s.ConfirmedAt = o.Now
	}
	return s
}

// corrected returns a detached copy without times that a clock running ahead
// recorded. An event cannot lie in the future, and HeldFrom is at most one DS
// TTL away.
func (s State) corrected(now time.Time, t Timing) State {
	s.Keys, s.Dropped = slices.Clone(s.Keys), slices.Clone(s.Dropped)
	s.AppliedAt, s.ConfirmedAt = earliest(s.AppliedAt, now), earliest(s.ConfirmedAt, now)
	held := now.Add(seconds(max(s.DSTTL, t.DSTTL)))
	s.AdoptedUntil = earliest(s.AdoptedUntil, held)
	for i := range s.Keys {
		s.Keys[i].HeldFrom = earliest(s.Keys[i].HeldFrom, held)
	}
	for i := range s.Dropped {
		d := &s.Dropped[i]
		d.ReplacedAt, d.GoneAt = earliest(d.ReplacedAt, now), earliest(d.GoneAt, now)
	}
	return s
}

// earliest keeps a zero time.
func earliest(recorded, limit time.Time) time.Time {
	if recorded.After(limit) {
		return limit
	}
	return recorded
}

func delegates(records []dns.DS, key *dns.DNSKEY) bool {
	return slices.ContainsFunc(records, func(ds dns.DS) bool { return identifies(&ds, key) })
}

func identifies(ds *dns.DS, key *dns.DNSKEY) bool {
	if ds.KeyTag != key.KeyTag() || ds.Algorithm != key.Algorithm {
		return false
	}
	// An unknown digest type can only be compared by tag and algorithm.
	computed := key.ToDS(ds.DigestType)
	return computed == nil || strings.EqualFold(computed.Digest, ds.Digest)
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
