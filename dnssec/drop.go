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
	// DSTTL is the largest DS TTL seen at the parent.
	DSTTL uint32 `json:"dsTtl"`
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
	if len(compromised) == 0 {
		return s, Exposure{}, fmt.Errorf("%w: no key to drop", ErrConfig)
	}
	if o.latest() > s.Step {
		return s, Exposure{}, ErrOutdated
	}
	t = t.withDefaults()
	original := s
	s = s.corrected(o.Now, t)
	next := s
	next.Dropped = slices.Clone(s.Dropped)
	var kept, successors []StateKey
	for _, k := range s.Keys {
		if !slices.ContainsFunc(compromised, func(c Compromise) bool { return samePublicKey(&c.Key, &k.DNSKEY) }) {
			kept = append(kept, k)
		}
	}
	signerDropped := false
	for _, c := range compromised {
		i := slices.IndexFunc(s.Keys, func(k StateKey) bool { return samePublicKey(&k.DNSKEY, &c.Key) })
		if i < 0 || next.dropped(&c.Key) {
			return original, Exposure{}, fmt.Errorf("%w: dropped key is not published", ErrKey)
		}
		next.Dropped = append(next.Dropped, s.drop(s.Keys[i], kept, c.KeySetsUntil, o.Now))
		signerDropped = signerDropped || s.Keys[i].Role.signsKeys()
		if c.Successor != nil {
			successor, err := succeed(s.Keys[i], *c.Successor)
			if err != nil {
				return original, Exposure{}, err
			}
			successors = append(successors, successor)
		}
	}
	for i := range successors {
		same := func(k StateKey) bool { return k.DNSKEY.PublicKey == successors[i].DNSKEY.PublicKey }
		if slices.ContainsFunc(s.Keys, same) || slices.ContainsFunc(successors[:i], same) || next.dropped(&successors[i].DNSKEY) {
			return original, Exposure{}, fmt.Errorf("%w: successor was already published", ErrKey)
		}
	}
	next.Keys = slices.Concat(kept, successors)
	next.promote()
	if err := next.covered(s.Disabling()); err != nil {
		return original, Exposure{}, err
	}
	phase := s.Phase
	severed := s.delegated() && !next.delegated()
	if phase == Stable && signerDropped && s.delegated() && next.awaitsParent() {
		recent := next.Dropped[len(s.Dropped):]
		if slices.ContainsFunc(recent, func(d DroppedKey) bool { return d.Delegated }) {
			phase, severed = Parent, true
			for i, c := range compromised {
				// The parent gets every successor before caches have its key set.
				recent[i].Severed = c.Key.Flags&dns.SEP != 0 && !backed(&c.Key, kept, o.Now)
			}
		} else {
			// Nothing trusted the dropped keys, so their successors can wait.
			phase = Introduced
			next.Full = slices.ContainsFunc(next.Keys, func(k StateKey) bool { return k.Cached != k.expected() })
		}
	}
	if severed && !next.anchor() {
		// The parent gets an algorithm before caches have its signatures.
		next.Dropped[len(next.Dropped)-1].Signed = true
	}
	next = next.enter(phase)
	if s.Phase == Parent && !signerDropped {
		next.ConfirmedAt = s.ConfirmedAt
	}
	next = next.track(o, t)
	return next, next.Exposure(o.Now, t), nil
}

// drop describes the after-effects of removing k while kept stays published.
func (s State) drop(k StateKey, kept []StateKey, setsUntil, now time.Time) DroppedKey {
	among := func(keys []StateKey, member func(StateKey) bool) bool {
		return slices.ContainsFunc(keys, func(other StateKey) bool {
			return other.DNSKEY.Algorithm == k.DNSKEY.Algorithm && member(other)
		})
	}
	d := DroppedKey{DNSKEY: k.DNSKEY, Step: s.Step + 1, SetsUntil: setsUntil, DSTTL: s.DSTTL, Delegated: s.trusted(k, now)}
	// Data fails if it is cached with a signature by this key only and a cached
	// DS record demands its algorithm.
	d.Signed = (k.Active.signsData() || k.Cached != CachedNone) && among(s.Keys, func(other StateKey) bool { return s.trusted(other, now) }) &&
		!among(kept, func(other StateKey) bool { return other.Active.signsData() && other.Cached == CachedAll })
	d.Severed = d.Delegated && !backed(&k.DNSKEY, kept, now)
	return d
}

// backed reports that every cached DS RRset names a kept key of the algorithm.
func backed(dropped *dns.DNSKEY, kept []StateKey, now time.Time) bool {
	return slices.ContainsFunc(kept, func(k StateKey) bool {
		return k.DNSKEY.Algorithm == dropped.Algorithm && !k.HeldFrom.IsZero() && !now.Before(k.HeldFrom)
	})
}

// trusted reports that a DS record for a published key may be at the parent or in
// caches.
func (s State) trusted(k StateKey, now time.Time) bool {
	return k.Anchored || k.DNSKEY.Flags&dns.SEP != 0 && now.Before(s.AdoptedUntil)
}

// anchor passes the delegation on to the remaining keys, after the last key with
// a DS record was dropped. It reports whether all data in caches has a signature
// for each of them.
func (s State) anchor() bool {
	ready := true
	for i := range s.Keys {
		k := &s.Keys[i]
		if !k.Role.signsKeys() || !k.Target && !s.Disabling() {
			continue
		}
		k.Anchored = true
		ready = ready && slices.ContainsFunc(s.Keys, func(other StateKey) bool {
			return other.DNSKEY.Algorithm == k.DNSKEY.Algorithm && other.Active.signsData() && other.Cached == CachedAll
		})
	}
	return ready
}

func succeed(old StateKey, key Key) (StateKey, error) {
	normalized, origin, err := normalizeKeys([]Key{key})
	if err != nil {
		return StateKey{}, err
	}
	key = normalized[0]
	if origin != old.DNSKEY.Hdr.Name || key.Role != old.Role || key.DNSKEY.Flags != old.DNSKEY.Flags ||
		key.DNSKEY.Algorithm != old.DNSKEY.Algorithm || key.DNSKEY.Hdr.Ttl != old.DNSKEY.Hdr.Ttl {
		return StateKey{}, fmt.Errorf("%w: successor differs in zone, role, algorithm or TTL", ErrKey)
	}
	return StateKey{DNSKEY: key.DNSKEY, Role: old.Role, Active: old.Active, Target: old.Target}, nil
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
func (s State) track(o Observation, t Timing) State {
	var pending []DroppedKey
	for _, d := range s.Dropped {
		switch {
		case o.Applied < d.Step:
			d.ReplacedAt = time.Time{}
		case d.ReplacedAt.IsZero():
			d.ReplacedAt = o.Now
		}
		if d.DNSKEY.Flags&dns.SEP != 0 {
			d.DSTTL = o.dsTTL(d.DSTTL)
			absent, present := o.parent(func(ds []dns.DS) bool { return !delegates(ds, &d.DNSKEY) })
			switch {
			case present:
				d.Delegated, d.GoneAt = true, time.Time{}
			case absent && d.GoneAt.IsZero():
				d.GoneAt = o.Now
			}
		}
		failing, misuse := d.limits(o.Now, t)
		if !d.settled() || o.Now.Before(failing) || o.Now.Before(misuse) {
			pending = append(pending, d)
		}
	}
	s.Dropped = pending
	return s
}

func (d DroppedKey) settled() bool {
	return !d.ReplacedAt.IsZero() && (!d.Delegated || !d.GoneAt.IsZero())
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
	keyTTL := d.DNSKEY.Hdr.Ttl
	dsTTL := seconds(max(d.DSTTL, t.DSTTL))
	if d.Signed {
		failing = replaced.Add(seconds(max(t.MaxTTL, keyTTL)))
	}
	if d.Severed {
		failing = latest(failing, latest(replaced.Add(seconds(keyTTL)), gone.Add(dsTTL)))
	}
	if misuse = d.SetsUntil; misuse.IsZero() {
		misuse = replaced.Add(t.KeySetValidity)
	}
	if d.Delegated {
		misuse = latest(misuse, gone.Add(max(dsTTL, t.DSValidity)))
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
// deadline as now to learn the latest times if they meet it.
func (s State) Exposure(now time.Time, t Timing) Exposure {
	t = t.withDefaults()
	e := Exposure{Settled: true}
	for _, d := range s.Dropped {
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
	e := s.Exposure(now, t)
	switch {
	case slices.ContainsFunc(s.Dropped, func(d DroppedKey) bool { return d.ReplacedAt.IsZero() }):
		return Wait{For: WaitServers}
	case !e.Settled:
		return Wait{For: WaitParent}
	case now.Before(e.FailUntil):
		return Wait{For: WaitCaches, Until: e.FailUntil}
	default:
		return Wait{}
	}
}
