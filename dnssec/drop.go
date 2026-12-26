package dnssec

import (
	"fmt"
	"slices"
	"time"

	"github.com/miekg/dns"
)

// Compromise names a published key that somebody else may be able to use.
type Compromise struct {
	// KeySetsUntil is the latest expiration of any signature over a DNSKEY RRset
	// that contains Key, if these sets are made with SignKeySet. Zero means that
	// the answering servers sign the set themselves. They can do so until all of
	// them publish the new step.
	KeySetsUntil time.Time
	// Successor takes over the work of Key at once. It needs the same role,
	// algorithm and TTL. Leave it nil if the remaining keys can sign the zone,
	// for example because Key was being replaced.
	Successor *Key
	Key       dns.DNSKEY
}

// DroppedKey records the after-effects of one compromised key.
type DroppedKey struct {
	// SetsUntil is Compromise.KeySetsUntil.
	SetsUntil time.Time `json:"setsUntil"`
	// ReplacedAt is when all servers were first seen without the key.
	ReplacedAt time.Time `json:"replacedAt"`
	// GoneAt is when the parent was first seen without a DS record for the key.
	GoneAt time.Time  `json:"goneAt"`
	DNSKEY dns.DNSKEY `json:"dnskey"`
	// Step is the first State.Step without the key.
	Step uint64 `json:"step"`
	// MaxTTL and DSTTL retain the bounds for answers issued before removal.
	MaxTTL uint32 `json:"maxTtl"`
	DSTTL  uint32 `json:"dsTtl"`
	// Signed reports that cached data may depend on a signature by the key.
	Signed bool `json:"signed"`
	// Delegated reports that the parent may have held its DS record.
	Delegated bool `json:"delegated"`
	// Severed reports that a cached delegation may depend on the key alone.
	Severed bool `json:"severed"`
}

// ParentAction tells what the parent zone has to do after State.Drop.
type ParentAction uint8

const (
	// ParentUnchanged needs no change at the parent.
	ParentUnchanged ParentAction = iota
	// ParentAlso needs the DS record of the dropped key removed as well.
	// Validation does not depend on it, but Exposure.MisuseUntil does.
	ParentAlso
	// ParentFirst needs the DS records replaced before anything else. Until the
	// parent holds State.ParentDS, resolvers reject every answer. A parent that
	// follows CDS cannot learn this change from the zone, because it no longer
	// trusts the zone's signatures either.
	ParentFirst
)

// String returns a short stable name for documents and logs.
func (a ParentAction) String() string {
	switch a {
	case ParentAlso:
		return "also"
	case ParentFirst:
		return "first"
	default:
		return "unchanged"
	}
}

// Exposure is the outcome of State.Drop.
type Exposure struct {
	// FailUntil is when correct answers validate everywhere again. Before, they
	// can fail with resolvers that combine cached and current records, and with
	// servers that still publish an older step. It ends earlier if the zone
	// becomes unsigned. Zero means no failure.
	FailUntil time.Time
	// MisuseUntil is when resolvers stop accepting new answers signed by a
	// dropped key. Before, an attacker who can intercept queries can replay an
	// old signed key set or DS record. Zero means that no key was dropped or
	// that the time has passed and was recorded by Advance.
	MisuseUntil time.Time
	Parent      ParentAction
	// Settled reports that all servers and the parent have changed, so that both
	// times are final.
	Settled bool
}

// Drop removes compromised keys without the waits of Change. They stop signing
// and leave the key set in the next step, and their successors sign at once. It
// is valid in every phase. A change in progress, including the return to an
// unsigned zone, continues with the successors. ErrInactive means that a
// published algorithm or the zone after the change would lack a key: supply a
// successor, or drop all keys of an algorithm that is being replaced.
//
// Validation can fail until Exposure.FailUntil. Use Change instead if the old
// key is not in danger. Leave a server that an attacker controls out of
// Observation.Applied. Dropped keys stay in State.Dropped until Advance sees
// that they can no longer be misused. ErrOutdated means that a server publishes a
// later step than this State.
func (s State) Drop(compromised []Compromise, o Observation, t Timing) (State, Exposure, error) {
	t, err := t.Validate()
	if err != nil {
		return s, Exposure{}, err
	}
	observed := s.observe(o, t, false)
	if len(compromised) == 0 {
		return s, Exposure{}, fmt.Errorf("%w: no key to drop", ErrConfig)
	}
	if o.latest() > observed.Step {
		return s, Exposure{}, ErrOutdated
	}
	next := observed.prepare()
	var kept, successors []StateKey
	for _, k := range next.Keys {
		if !slices.ContainsFunc(compromised, func(c Compromise) bool { return samePublicKey(&c.Key, &k.DNSKEY) }) {
			kept = append(kept, k)
		}
	}
	signerDropped, anchored := false, false
	for _, c := range compromised {
		i := slices.IndexFunc(observed.Keys, func(k StateKey) bool { return samePublicKey(&k.DNSKEY, &c.Key) })
		if i < 0 || next.dropped(&c.Key) {
			return s, Exposure{}, fmt.Errorf("%w: dropped key is not published", ErrKey)
		}
		next.Dropped = append(next.Dropped, observed.drop(next.Keys[i], kept, c.KeySetsUntil))
		signerDropped = signerDropped || observed.Keys[i].Role.signsKeys()
		anchored = anchored || observed.trusted(observed.Keys[i], observed.ObservedAt)
		if c.Successor != nil {
			successor, err := succeed(observed.Keys[i], *c.Successor)
			if err != nil {
				return s, Exposure{}, err
			}
			successors = append(successors, successor)
		}
	}
	for i := range successors {
		same := func(k StateKey) bool { return k.DNSKEY.PublicKey == successors[i].DNSKEY.PublicKey }
		if slices.ContainsFunc(observed.Keys, same) || slices.ContainsFunc(successors[:i], same) || next.dropped(&successors[i].DNSKEY) {
			return s, Exposure{}, fmt.Errorf("%w: successor was already published", ErrKey)
		}
	}
	next.Keys = slices.Concat(kept, successors)
	next.promote()
	if err := next.covered(observed.Disabling()); err != nil {
		return s, Exposure{}, err
	}
	phase := observed.Phase
	severed := observed.requested() && !next.requested()
	if phase == Stable && signerDropped && observed.requested() && next.awaitsParent() {
		if anchored {
			phase, severed = Parent, true
		} else {
			// Nothing trusted the dropped keys, so their successors can wait.
			phase = Introduced
		}
	}
	// A promotion or successor can replace the last data signer of an
	// algorithm before its DS is requested, even midway through introduction.
	if phase == Introduced {
		next.Full = next.Full || next.mixedSignatures()
	}
	if severed && !next.anchor() {
		// The parent gets an algorithm before caches have its signatures.
		next.Dropped[len(next.Dropped)-1].Signed = true
	}
	next = observed.publish(next.enter(phase))
	if signerDropped {
		next.ConfirmedAt = time.Time{}
	}
	return next, next.exposure(next.ObservedAt, t), nil
}

// drop describes the after-effects of removing k while kept stays published.
func (s State) drop(k StateKey, kept []StateKey, setsUntil time.Time) DroppedKey {
	now := s.ObservedAt
	among := func(keys []StateKey, member func(StateKey) bool) bool {
		return slices.ContainsFunc(keys, func(other StateKey) bool {
			return other.DNSKEY.Algorithm == k.DNSKEY.Algorithm && member(other)
		})
	}
	// A DS record that has left the caches can be replayed for as long as the
	// parent's signature is valid (RFC 4035 section 5.3.3), so the record of a
	// past delegation outlives the dependence of caches on it.
	d := DroppedKey{DNSKEY: k.DNSKEY, Step: s.Step + 1, SetsUntil: setsUntil, MaxTTL: s.carryTTL(), DSTTL: s.DSTTL, Delegated: k.Delegated || s.trusted(k, now), GoneAt: k.AbsentAt}
	// Data fails if it is cached with a signature by this key only and a cached
	// DS record demands its algorithm.
	d.Signed = (k.Active.signsData() || k.Prior != CachedNone) && among(s.Keys, func(other StateKey) bool { return s.trusted(other, now) }) &&
		!among(kept, func(other StateKey) bool { return other.Active.signsData() && other.Prior == CachedAll })
	d.Severed = s.trusted(k, now) && !s.backed(&k.DNSKEY, kept)
	return d
}

// backed reports that a kept key of the algorithm takes the place of the
// dropped one in every chain: each cached DS RRset names it, and each cached
// DNSKEY RRset contains it with its signature (RFC 4035 section 5.2). A key
// signs every key set that contains it, except a standby key of an adopted
// zone. Once that is used, its DS record is requested after the wait of the
// step that made it sign, which covers the DNSKEY TTL, or by a Drop that
// severs the delegation and announces a failure for at least as long.
func (s State) backed(dropped *dns.DNSKEY, kept []StateKey) bool {
	return slices.ContainsFunc(kept, func(k StateKey) bool {
		return k.DNSKEY.Algorithm == dropped.Algorithm && k.Target && k.Requested && k.eligible() && s.confirmed(k.PresentAt) && (!k.Missing || elapsed(s.ObservedAt, s.deadlines().keys))
	})
}

// A suspended request can resume at any time during Disable.
func (s State) anchored(k StateKey) bool {
	return k.Requested || k.Seen && !s.confirmed(k.AbsentAt)
}

// trusted reports that a DS record for a published key may be at the parent or in
// caches.
func (s State) trusted(k StateKey, now time.Time) bool {
	return s.anchored(k) || now.Before(s.adoptionDeadline())
}

func (s State) requested() bool {
	return slices.ContainsFunc(s.Keys, func(k StateKey) bool { return k.Requested && k.eligible() })
}

// anchor passes the delegation on to the remaining keys, after the last key with
// a DS record was dropped. It reports whether all data in caches has a signature
// for each of them.
func (s State) anchor() bool {
	ready := true
	for i := range s.Keys {
		k := &s.Keys[i]
		if !k.eligible() || !k.Target && !s.Disabling() {
			continue
		}
		k.Seen, k.Delegated, k.Requested, k.AbsentAt = true, true, true, time.Time{}
		ready = ready && slices.ContainsFunc(s.Keys, func(other StateKey) bool {
			return other.DNSKEY.Algorithm == k.DNSKEY.Algorithm && other.Active.signsData() && other.Prior == CachedAll
		})
	}
	return ready
}

func succeed(old StateKey, key Key) (StateKey, error) {
	normalized, origin, err := stateKeys([]Key{key})
	if err != nil {
		return StateKey{}, err
	}
	key = normalized[0]
	if origin != old.DNSKEY.Hdr.Name || key.Role != old.Role || key.DNSKEY.Flags != old.DNSKEY.Flags ||
		key.DNSKEY.Algorithm != old.DNSKEY.Algorithm || key.DNSKEY.Hdr.Ttl != old.DNSKEY.Hdr.Ttl {
		return StateKey{}, fmt.Errorf("%w: successor differs in zone, role, algorithm or TTL", ErrKey)
	}
	return StateKey{DNSKEY: key.DNSKEY, Role: old.Role, Active: old.Active, Target: old.Target, Missing: true}, nil
}

// promote lets introduced keys sign data if their algorithm lost its signer.
func (s State) promote() {
	signed := make(map[uint8]bool)
	for _, k := range s.Keys {
		signed[k.DNSKEY.Algorithm] = signed[k.DNSKEY.Algorithm] || k.Active.signsData()
	}
	for i := range s.Keys {
		if k := &s.Keys[i]; k.Target && k.Role.signsData() && !signed[k.DNSKEY.Algorithm] {
			k.Active = k.Role
		}
	}
}

// covered checks the signers of this step and of the state after the change.
func (s State) covered(disabling bool) error {
	now, published := make([]Key, 0, len(s.Keys)), make([]dns.RR, 0, len(s.Keys))
	var after []Key
	var staying []dns.RR
	for i := range s.Keys {
		k := &s.Keys[i]
		now = append(now, Key{DNSKEY: k.DNSKEY, Role: k.Active})
		published = append(published, &k.DNSKEY)
		if k.Target {
			after = append(after, Key{DNSKEY: k.DNSKEY, Role: k.Role})
			staying = append(staying, &k.DNSKEY)
		}
	}
	if len(now) == 0 || len(after) == 0 && !disabling {
		return fmt.Errorf("%w: no key left", ErrInactive)
	}
	if err := validateCoverage(published, now, true, true); err != nil {
		return err
	}
	return validateCoverage(staying, after, true, true)
}

func (s State) dropped(key *dns.DNSKEY) bool {
	return slices.ContainsFunc(s.Dropped, func(d DroppedKey) bool { return d.DNSKEY.PublicKey == key.PublicKey })
}

// track records the progress of dropped keys and forgets harmless ones.
func (s State) track(o Observation, t Timing, previous, at time.Time, late, complete bool) State {
	pending := s.Dropped[:0]
	for _, d := range s.Dropped {
		confirm(&d.ReplacedAt, at, !late, o.Applied < d.Step)
		seen := slices.ContainsFunc(o.Parent, func(server ParentServer) bool {
			return server.Known && slices.ContainsFunc(server.DS, func(ds dns.DS) bool {
				_, possible := compareDS(&ds, &d.DNSKEY)
				return possible
			})
		})
		confirm(&d.GoneAt, at, complete, seen)
		d.Delegated = d.Delegated || seen
		if seen && !s.backed(&d.DNSKEY, s.Keys) {
			d.Severed = true
		}
		d = d.withBounds(previous, t.MaxTTL, s.DSTTL)
		failing, misuse := d.limits(s.ObservedAt, t)
		if !d.settled() || s.ObservedAt.Before(failing) || s.ObservedAt.Before(misuse) {
			pending = append(pending, d)
		}
	}
	s.Dropped = pending
	return s
}

func (d DroppedKey) settled() bool {
	return !d.ReplacedAt.IsZero() && (!d.Delegated || !d.GoneAt.IsZero())
}

// withBounds extends only outstanding cache waits. Once Advance has
// recorded expiry, new answers cannot carry the old signatures or DS.
func (d DroppedKey) withBounds(observed time.Time, dataTTL, dsTTL uint32) DroppedKey {
	cache := cacheDeadlines(d.ReplacedAt, d.GoneAt, d.DNSKEY.Hdr.Ttl, d.MaxTTL, d.DSTTL)
	if !elapsed(observed, cache.data) {
		d.MaxTTL = max(d.MaxTTL, dataTTL)
	}
	if !elapsed(observed, cache.ds) {
		d.DSTTL = max(d.DSTTL, dsTTL)
	}
	return d
}

// limits assumes that whatever is missing happens now.
func (d DroppedKey) limits(now time.Time, t Timing) (failing, misuse time.Time) {
	replaced, gone := d.ReplacedAt, d.GoneAt
	if replaced.IsZero() {
		replaced = now
	}
	if gone.IsZero() {
		gone = now
	}
	cache := cacheDeadlines(replaced, gone, d.DNSKEY.Hdr.Ttl, d.MaxTTL, d.DSTTL)
	if d.Signed {
		failing = cache.data
	}
	if d.Severed {
		failing = latest(failing, latest(cache.keys, cache.ds))
	}
	if misuse = d.SetsUntil; misuse.IsZero() {
		misuse = replaced.Add(t.KeySetValidity)
	}
	if d.Delegated {
		misuse = latest(misuse, latest(cache.ds, gone.Add(t.DSValidity)))
	}
	return failing, misuse
}

func seconds(ttl uint32) time.Duration { return time.Duration(ttl) * time.Second }

func latest(a, b time.Time) time.Time {
	if a.Before(b) {
		return b
	}
	return a
}

// Exposure returns the current effects of all dropped keys. While servers or
// the parent have not changed, it assumes that they do so at now. Pass a
// deadline as now to learn the latest times if they meet it. All times belong
// to the clock epoch of the latest observation: after a correction of the
// clock, report an observation first.
func (s State) Exposure(now time.Time, t Timing) (Exposure, error) {
	t, err := t.Validate()
	if err != nil {
		return Exposure{}, err
	}
	return s.exposure(now, t), nil
}

func (s State) exposure(now time.Time, t Timing) Exposure {
	e := Exposure{Settled: true}
	for _, d := range s.Dropped {
		if d.Delegated && !s.fresh(now, t) {
			d.GoneAt, d.Severed = time.Time{}, true
		}
		d = d.withBounds(s.ObservedAt, t.MaxTTL, t.DSTTL)
		failing, misuse := d.limits(now, t)
		e.FailUntil, e.MisuseUntil = latest(e.FailUntil, failing), latest(e.MisuseUntil, misuse)
		e.Settled = e.Settled && d.settled()
		if d.Delegated && d.GoneAt.IsZero() {
			action := ParentAlso
			if d.Severed {
				action = ParentFirst
			}
			e.Parent = max(e.Parent, action)
		}
	}
	return e
}

// dropWait describes what a completed change still needs after Drop.
func (s State) dropWait(now time.Time, t Timing) Wait {
	e := s.exposure(now, t)
	switch {
	case slices.ContainsFunc(s.Dropped, func(d DroppedKey) bool { return d.ReplacedAt.IsZero() }):
		return Wait{For: WaitServers}
	case !e.Settled || s.unverified() || len(s.Keys) > 0 && s.ConfirmedAt.IsZero():
		return Wait{For: WaitParent}
	case now.Before(e.FailUntil):
		return Wait{For: WaitCaches, Until: e.FailUntil}
	default:
		return Wait{}
	}
}
