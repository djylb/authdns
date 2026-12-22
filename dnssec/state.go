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

// StateKey is one published key of a State.
type StateKey struct {
	DNSKEY dns.DNSKEY `json:"dnskey"`
	// Role is the job of the key once it is in full use.
	Role Role `json:"role"`
	// Active is its job in the current step.
	Active Role `json:"active"`
	// Target reports that the key stays after the change.
	Target bool `json:"target"`
	// Anchored reports that the parent held a DS record for the key when the
	// last change completed.
	Anchored bool `json:"anchored"`
}

// State is the durable progress of turning signing on or off and of replacing
// keys. It holds no private material, does no I/O and reads no clock, so it can
// be stored as JSON and advanced by any single coordinator. The zero value is
// an unsigned zone.
//
// Change and Disable start a change and Advance completes it. After each new
// Step, store the State, give every answering server SignerKeys and Signals,
// and report the lowest step that all of them publish in Observation.Applied.
type State struct {
	Keys []StateKey `json:"keys"`
	// AppliedAt is when all servers were first seen at Step.
	AppliedAt time.Time `json:"appliedAt"`
	// ConfirmedAt is when the parent was first seen with the wanted DS records.
	ConfirmedAt time.Time `json:"confirmedAt"`
	// Step increases whenever the published keys or signals change.
	Step uint64 `json:"step"`
	// DSTTL is the largest DS TTL seen at the parent during this change.
	DSTTL uint32 `json:"dsTtl"`
	Phase Phase  `json:"phase"`
	// Full makes the Introduced phase wait for all record TTLs instead of the
	// DNSKEY TTL, because cached data may lack a signature by these algorithms.
	Full bool `json:"full"`
}

// Observation is what the coordinator currently knows.
type Observation struct {
	Now time.Time
	// Applied is the lowest State.Step that any answering server publishes. Omit
	// a server only when it can no longer answer.
	Applied uint64
	// Parent points to the DS records present at any server of the parent zone.
	// An empty set means that none has one. Nil means unknown.
	Parent *[]dns.DS
}

// Timing bounds how long caches keep records. Zero values select 86400 seconds.
type Timing struct {
	// MaxTTL covers every record of the zone, including negative answers.
	MaxTTL uint32
	// DSTTL covers the DS records at the parent.
	DSTTL uint32
}

// WaitReason tells what a State needs before its next step.
type WaitReason uint8

const (
	// WaitNothing means that no change is in progress.
	WaitNothing WaitReason = iota
	// WaitServers means that a server has not published the current step.
	WaitServers
	// WaitCaches means that old records may be cached until Wait.Until.
	WaitCaches
	// WaitParent means that the parent does not hold the DS records of
	// State.ParentDS, or that its content is unknown.
	WaitParent
)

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
// except that a zone being disabled can be signed again and a zone that never
// had a DS record can change its keys.
func (s State) Change(next []Key) (State, error) {
	enabling := s.Phase == Parent && !slices.ContainsFunc(s.Keys, func(k StateKey) bool { return !k.Target || k.Anchored })
	disabling := s.Disabling()
	if s.Phase != Stable && !enabling && !disabling {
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
		published[i] = &next[i].DNSKEY
	}
	if err = validateCoverage(published, next, true, true); err != nil {
		return s, err
	}
	covered := s.dataAlgorithms(func(StateKey) bool { return true })
	result := s
	result.Keys = slices.Clone(s.Keys)
	result.Full = disabling || len(s.Keys) == 0
	for i := range result.Keys {
		result.Keys[i].Target = false
	}
	introduced := false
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
		introduced = true
	}
	if introduced || disabling {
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
func (s State) Advance(o Observation, t Timing) (State, Wait) {
	if s.Phase == Stable {
		return s, Wait{}
	}
	if t.MaxTTL == 0 {
		t.MaxTTL = defaultMaxTTL
	}
	if t.DSTTL == 0 {
		t.DSTTL = defaultMaxTTL
	}
	if s.Phase == Parent {
		s = s.observeParent(o, t)
	}
	if o.Applied < s.Step {
		s.AppliedAt = time.Time{}
		return s, Wait{For: WaitServers}
	}
	if s.AppliedAt.IsZero() {
		s.AppliedAt = o.Now
	}
	until := s.AppliedAt
	switch s.Phase {
	case Introduced:
		ttl := t.MaxTTL
		if !s.Full {
			ttl = s.Keys[0].DNSKEY.Hdr.Ttl
		}
		until = until.Add(time.Duration(ttl) * time.Second)
	case Switched:
		until = until.Add(time.Duration(t.MaxTTL) * time.Second)
	default:
		if s.ConfirmedAt.IsZero() {
			return s, Wait{For: WaitParent}
		}
		// Adding DS records needs no wait. Removing them does.
		if slices.ContainsFunc(s.Keys, func(k StateKey) bool { return !k.Target && k.Role.signsKeys() }) {
			until = s.ConfirmedAt.Add(time.Duration(s.DSTTL) * time.Second)
		}
	}
	if o.Now.Before(until) {
		return s, Wait{For: WaitCaches, Until: until}
	}
	s = s.proceed(s.Phase)
	if s.Phase == Stable {
		return s, Wait{}
	}
	return s, Wait{For: WaitServers}
}

const defaultMaxTTL = 86400

func (s State) enter(phase Phase) State {
	s.Phase = phase
	s.Step++
	s.AppliedAt, s.ConfirmedAt, s.DSTTL = time.Time{}, time.Time{}, 0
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
				active = roleOf(k.Role.signsKeys(), k.Active.signsData() && !covered[k.DNSKEY.Algorithm])
			}
			changed = changed || active != k.Active
			k.Active = active
		}
		if changed {
			s.Keys = keys
			return s.enter(Switched)
		}
	}
	if from < Parent && slices.ContainsFunc(s.Keys, func(k StateKey) bool { return k.Role.signsKeys() && k.Target != k.Anchored }) {
		return s.enter(Parent)
	}
	keys := make([]StateKey, 0, len(s.Keys))
	for _, k := range s.Keys {
		if k.Target {
			k.Anchored = k.Role.signsKeys()
			keys = append(keys, k)
		}
	}
	unchanged := s.Phase == Stable && slices.Equal(keys, s.Keys)
	s.Keys, s.Full = keys, false
	if unchanged {
		return s
	}
	return s.enter(Stable)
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

func (s State) observeParent(o Observation, t Timing) State {
	s.DSTTL = max(s.DSTTL, t.DSTTL)
	if o.Parent == nil {
		return s
	}
	wanted, unwanted := false, false
	disabling := s.Disabling()
	for i := range *o.Parent {
		ds := &(*o.Parent)[i]
		s.DSTTL = max(s.DSTTL, ds.Hdr.Ttl)
		unwanted = unwanted || disabling
		for j := range s.Keys {
			if k := &s.Keys[j]; k.Role.signsKeys() && identifies(ds, &k.DNSKEY) {
				wanted = wanted || k.Target
				unwanted = unwanted || !k.Target
			}
		}
	}
	switch {
	case unwanted || !wanted && !disabling:
		s.ConfirmedAt = time.Time{}
	case s.ConfirmedAt.IsZero():
		s.ConfirmedAt = o.Now
	}
	return s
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
		wanted := k.Anchored
		if s.Phase == Parent {
			wanted = k.Target && k.Role.signsKeys()
		}
		if wanted {
			keys = append(keys, Key{DNSKEY: k.DNSKEY, Role: KeySigning})
		}
	}
	return keys
}

// ParentDS returns the DS records the parent should hold at this step. It is
// empty while the zone is being enabled, until the Parent phase, and while it
// is being disabled. A zero digest selects SHA-256.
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
