package dnssec

import (
	"fmt"

	"github.com/miekg/dns"
)

// Takeover tells what Adopt could not learn from the servers and the parent.
type Takeover struct {
	// Behind is the number of steps that the servers published after the
	// adopted State. Whatever was recorded during them is lost. Above all a
	// key that Drop removed in one of them is no longer in State.Dropped:
	// Change accepts it again and Exposure does not report it. Keep such keys
	// away by other means until their Exposure.MisuseUntil has passed.
	Behind uint64
}

// maxStep leaves room for more steps than a State can ever take.
const maxStep = 1 << 62

// Adopt builds the state of a zone that is already signed: when signing moves
// to this package, when the stored State has another format, or when s was
// restored from a backup and may be behind the servers. Call it on the
// restored State, whose dropped keys stay on record, or on the zero State.
//
// Keys lists every key that any server publishes, with the role in which it is
// used now. Private handles are ignored. It is empty if no server signs any
// more. The observation must know every server of the parent. Set
// Observation.Latest to the highest step that any server reports, or leave it
// zero if the servers know no steps. The result always has a higher Step, also
// if s seems to be current: s cannot show what the servers publish.
//
// Timing must cover the TTLs of older answers that may still be cached.
// Include old data and DNSKEY RRsets in MaxTTL and old DS records in DSTTL.
//
// ErrKey means that a server publishes a key which s records as dropped.
// Usually one server is behind the step that removed the key: let it catch up
// with the others or stop it, then call Adopt again. If every server publishes
// the key, an earlier takeover without the record has brought it back: note
// the Exposure of s, adopt the zone on the zero State and Drop the key again.
// The zero State forgets all dropped keys of s, as Takeover.Behind describes.
//
// The result is Stable and assumes the least about the past, which the present
// keys do not show: any key may have signed data in another role, may be
// missing from cached DNSKEY RRsets, and may have had a DS record whose
// signature can still be replayed. A Drop soon after Adopt therefore reports
// longer limits. Give the result to all servers like any other step, then use
// Change with the keys to keep. Change removes standby keys, asks the parent
// for missing DS records and, if the parent has none yet, first waits until
// all data in caches is signed. If the parent only has DS records of unknown
// keys, resolvers reject the zone, and ParentDS asks at once for those of the
// present key-signing keys.
func (s State) Adopt(keys []Key, o Observation, t Timing) (State, Takeover, error) {
	t, err := t.Validate()
	if err != nil {
		return s, Takeover{}, err
	}
	keys, _, err = stateKeys(keys)
	if err != nil {
		return s, Takeover{}, fmt.Errorf("%w: %w", ErrConfig, err)
	}
	if !o.complete() {
		return s, Takeover{}, fmt.Errorf("%w: unknown content of the parent zone", ErrConfig)
	}
	highest := max(s.Step, o.latest())
	if highest >= maxStep || o.Epoch < s.Epoch {
		return s, Takeover{}, fmt.Errorf("%w: step or clock epoch out of range", ErrConfig)
	}
	// The times of s stay comparable only for its dropped keys. Everything
	// else starts with this observation.
	next := State{Dropped: s.Dropped, Step: highest + 1, DSTTL: s.DSTTL, Epoch: s.Epoch, UnknownDS: s.unverified(), MaxTTL: s.carryTTL()}
	published := make([]dns.RR, len(keys))
	for i := range keys {
		key := &keys[i]
		if s.dropped(&key.DNSKEY) {
			return s, Takeover{}, fmt.Errorf("%w: key was dropped as compromised", ErrKey)
		}
		published[i] = &key.DNSKEY
		next.Keys = append(next.Keys, StateKey{DNSKEY: key.DNSKEY, Role: key.Role, Active: key.Role, Target: key.Role != Standby, Missing: true, Prior: CachedSome, Delegated: true})
	}
	if len(keys) != 0 {
		if err = validateCoverage(published, keys, true, true); err != nil {
			return s, Takeover{}, fmt.Errorf("%w: %w", ErrConfig, err)
		}
	}
	next = next.observe(o, t, true)
	return next, Takeover{Behind: o.latest() - min(s.Step, o.latest())}, nil
}
