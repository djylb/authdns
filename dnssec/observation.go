package dnssec

import (
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

func (o Observation) complete() bool {
	return len(o.Parent) > 0 && !slices.ContainsFunc(o.Parent, func(server ParentServer) bool { return !server.Known })
}

// observe owns all evidence about the servers and the parent. Only adoption
// uses evidence to select an initial request. Later observations never edit
// the publication.
func (s State) observe(o Observation, t Timing, adopting bool) State {
	ttl := max(s.DSTTL, t.DSTTL)
	for _, server := range o.Parent {
		if !server.Known {
			continue
		}
		for i := range server.DS {
			ttl = max(ttl, server.DS[i].Hdr.Ttl)
		}
	}
	next, late := s.corrected(o, t, ttl)
	// now is the present. at places the observation among the starts of the
	// confirmations: one of another clock has no place and is taken as new.
	now, at := next.ObservedAt, o.Now
	if o.Epoch != next.Epoch {
		at = now
	}
	applied := !late && o.Applied >= next.Step
	recent := !late && o.complete()
	if recent {
		next.ParentAt = now
	}
	// A lagging server still lets us see the parent, but it can lead
	// the parent back to an older request before withdrawal completes.
	complete := applied && recent
	if complete {
		next.ParentThrough = latest(next.ParentThrough, cacheDeadlines(time.Time{}, now, 0, 0, next.DSTTL).through)
	}
	if adopting {
		next.AdoptedAt = now
	} else if elapsed(now, next.adoptionDeadline()) {
		next.AdoptedAt = time.Time{}
	}
	restarting := next.AppliedAt.IsZero()
	confirm(&next.AppliedAt, at, applied, o.Applied < next.Step)
	if !s.AppliedAt.IsZero() && (restarting || next.AppliedAt.IsZero()) {
		// Restart only outstanding waits. Answers that had already expired
		// before the interruption cannot reappear in caches.
		next.inherit(s.ObservedAt, s.deadlines())
	}
	matching, clean := true, true
	for i := range next.Keys {
		k := &next.Keys[i]
		present, absent, seen := true, true, false
		for _, server := range o.Parent {
			if !server.Known {
				continue
			}
			valid, possible := false, false
			for j := range server.DS {
				match, risk := compareDS(&server.DS[j], &k.DNSKEY)
				valid = valid || match && k.eligible()
				possible = possible || risk
			}
			present = present && valid
			absent = absent && !possible
			seen = seen || valid
		}
		if adopting {
			k.Requested = seen
		}
		requested := next.requests(*k)
		confirm(&k.PresentAt, at, complete, !present)
		// A denial can precede fulfillment of an outstanding request.
		// It cannot start the cache or replay wait for its withdrawal.
		confirm(&k.AbsentAt, at, complete, requested || !absent)
		if k.Requested || !absent {
			k.Seen, k.Delegated = true, true
		}
		if requested && !present {
			matching = false
		}
	}
	for _, server := range o.Parent {
		if !server.Known {
			continue
		}
		for j := range server.DS {
			ds := &server.DS[j]
			i := slices.IndexFunc(next.Keys, func(k StateKey) bool { return k.eligible() && identifies(ds, &k.DNSKEY) })
			if i < 0 {
				clean = false
				matching = false
			} else if !next.requests(next.Keys[i]) {
				matching = false
			}
		}
	}
	if adopting && !clean && !next.requested() {
		next.anchor()
	}
	next.UnknownDS = next.UnknownDS || !clean
	if next.UnknownDS {
		confirm(&next.CleanAt, at, complete, !clean)
	}
	confirm(&next.ConfirmedAt, at, complete, !matching || next.unverified())
	return next.track(o, t, s.ObservedAt, at, late, complete)
}

// confirm starts a continuous run only on current and complete evidence.
// Any observation that is not older than the run can end it.
func confirm(since *time.Time, at time.Time, establish, refuted bool) {
	switch {
	case refuted && !at.Before(*since):
		*since = time.Time{}
	case establish && since.IsZero():
		*since = at
	}
}

// Only a full observation can finish a run of parent evidence. A partial
// answer can break it, but cannot turn it into proof by the passage of time.
func (s State) confirmed(start time.Time) bool {
	return elapsed(s.ParentThrough, start)
}

func (s State) unverified() bool {
	return s.UnknownDS && !s.confirmed(s.CleanAt)
}

func (s State) fresh(now time.Time, t Timing) bool {
	// Going unsigned clears the stored DS TTL, but the last observation
	// still covers dropped keys for the DS TTL supplied by the caller.
	until := dsDeadline(s.ParentAt, max(s.DSTTL, t.DSTTL))
	return !s.ParentAt.IsZero() && !now.Before(s.ParentAt) && !now.After(until)
}

// corrected detaches the state and moves its present to the observation,
// unless that is late: older than the present, or of an older clock epoch. A
// parent observation is usable for at most one DS TTL. After that, every
// cache could hold a completely different set. Check freshness before
// including the TTL of any newly observed DS record.
func (s State) corrected(o Observation, t Timing, ttl uint32) (State, bool) {
	s.Keys, s.Dropped = slices.Clone(s.Keys), slices.Clone(s.Dropped)
	s.CurrentTTL = max(s.CurrentTTL, t.MaxTTL)
	if !elapsed(s.ObservedAt, s.deadlines().data) {
		s.MaxTTL = max(s.MaxTTL, s.CurrentTTL)
	}
	if o.Epoch < s.Epoch || o.Epoch == s.Epoch && o.Now.Before(s.ObservedAt) {
		// What a late observation shows can only add to the risk.
		s.DSTTL = ttl
		return s, true
	}
	now := o.Now
	gap := cacheDeadlines(s.ObservedAt, s.ObservedAt, s.keyTTL(), max(s.MaxTTL, s.CurrentTTL), ttl)
	epoch := o.Epoch > s.Epoch
	reset := epoch || !s.ObservedAt.IsZero() && now.After(latest(gap.data, gap.ds))
	stale := reset || !s.fresh(now, t)
	s.DSTTL = ttl
	if stale {
		// Discard expired evidence only after preserving unresolved risks.
		s.UnknownDS = s.unverified()
		for i := range s.Keys {
			k := &s.Keys[i]
			k.Seen = s.anchored(*k)
			k.PresentAt, k.AbsentAt = time.Time{}, time.Time{}
		}
		s.ParentAt, s.ParentThrough = time.Time{}, time.Time{}
		s.ConfirmedAt, s.CleanAt = time.Time{}, time.Time{}
	}
	if reset {
		s.AppliedAt = time.Time{}
		if !s.AdoptedAt.IsZero() {
			s.AdoptedAt = now
		}
	}
	for i := range s.Dropped {
		d := &s.Dropped[i]
		previous := cacheDeadlines(d.ReplacedAt, d.ReplacedAt, d.DNSKEY.Hdr.Ttl, d.MaxTTL, d.DSTTL)
		if epoch || reset && s.ObservedAt.Before(latest(previous.data, previous.ds)) {
			d.ReplacedAt = time.Time{}
		}
		if stale {
			d.GoneAt = time.Time{}
		}
	}
	s.ObservedAt, s.Epoch = now, o.Epoch
	return s, false
}

// compareDS separates proof (RFC 4035 section 5.2) from risk. A validator
// supporting another digest might use a DS we cannot check (RFC 6840 section 5.2).
func compareDS(ds *dns.DS, key *dns.DNSKEY) (verified, possible bool) {
	if ds.Algorithm != key.Algorithm || ds.KeyTag != key.KeyTag() {
		return false, false
	}
	computed := key.ToDS(ds.DigestType)
	if computed == nil {
		return false, true
	}
	match := strings.EqualFold(computed.Digest, ds.Digest)
	return match && ds.Hdr.Class == dns.ClassINET && ds.Hdr.Rrtype == dns.TypeDS && strings.EqualFold(ds.Hdr.Name, key.Hdr.Name), match
}

func identifies(ds *dns.DS, key *dns.DNSKEY) bool {
	match, _ := compareDS(ds, key)
	return match
}
