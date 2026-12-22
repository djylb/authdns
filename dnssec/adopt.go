package dnssec

import (
	"fmt"
	"slices"

	"github.com/miekg/dns"
)

// Adopt builds the state of a zone that is already signed: when signing moves
// to this package, or when s was restored from a backup and is behind the
// servers. Call it on the restored State, whose dropped keys stay on record, or
// on the zero State.
//
// Keys lists every key that any server publishes, with the role in which it is
// used now. Private handles are ignored. The observation must know every server
// of the parent. Set Observation.Latest to the highest step that any server
// reports, or leave it zero if the servers know no steps. The new Step is higher.
//
// The result is Stable and assumes the least about caches. Give it to all
// servers like any other step, then use Change with the keys to keep. Change
// removes standby keys, asks the parent for missing DS records and, if the
// parent has none yet, first waits until all data in caches is signed. If the
// parent only has DS records of unknown keys, resolvers reject the zone, and
// ParentDS asks at once for those of the present key-signing keys.
func (s State) Adopt(keys []Key, o Observation, t Timing) (State, error) {
	t = t.withDefaults()
	keys, _, err := normalizeKeys(keys)
	if err != nil {
		return s, err
	}
	if len(keys) == 0 {
		return s, fmt.Errorf("%w: no key to adopt", ErrConfig)
	}
	if len(o.Parent) == 0 || slices.ContainsFunc(o.Parent, func(p ParentServer) bool { return !p.Known }) {
		return s, fmt.Errorf("%w: unknown content of the parent zone", ErrConfig)
	}
	published := make([]dns.RR, len(keys))
	next := State{Dropped: s.Dropped, Step: max(s.Step, o.latest()), DSTTL: max(s.DSTTL, o.dsTTL(t.DSTTL))}
	next = next.corrected(o.Now, t)
	next.AdoptedUntil = o.Now.Add(seconds(next.DSTTL))
	for i := range keys {
		key := &keys[i]
		if s.dropped(&key.DNSKEY) {
			return s, fmt.Errorf("%w: key was dropped as compromised", ErrKey)
		}
		published[i] = &key.DNSKEY
		k := StateKey{DNSKEY: key.DNSKEY, Role: key.Role, Active: key.Role, Target: key.Role != Standby, Cached: CachedSome}
		everywhere, _ := o.parent(func(ds []dns.DS) bool { return delegates(ds, &k.DNSKEY) })
		_, somewhere := o.parent(func(ds []dns.DS) bool { return !delegates(ds, &k.DNSKEY) })
		if somewhere {
			if k.Role == Standby {
				k.Role = KeySigning
			}
			k.Anchored = true
		}
		if everywhere {
			k.HeldFrom = next.AdoptedUntil
		}
		if key.Role == KeySigning {
			k.Cached = CachedNone
		}
		next.Keys = append(next.Keys, k)
	}
	if err = validateCoverage(published, keys, true, true); err != nil {
		return s, err
	}
	if _, foreign := o.parent(func(ds []dns.DS) bool { return len(ds) == 0 }); foreign && !next.delegated() {
		next.anchor()
	}
	return next.enter(Stable), nil
}
