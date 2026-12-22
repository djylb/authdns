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
	s, late := s.corrected(o, t, ttl)
	// now is the present. at places the observation among the starts of the
	// confirmations: one of another clock has no place and is taken as new.
	now, at := s.ObservedAt, o.Now
	if o.Epoch != s.Epoch {
		at = now
	}
	applied := !late && o.Applied >= s.Step
	// While a server publishes an older step, the parent can still follow
	// its request and return to the content that the evidence denies.
	complete := o.complete() && applied
	if adopting {
		s.AdoptedUntil = now.Add(seconds(ttl))
	}
	confirm(&s.AppliedAt, at, applied, o.Applied < s.Step)
	if !s.AppliedAt.IsZero() && len(s.Keys) != 0 && now.Sub(s.AppliedAt) >= seconds(s.Keys[0].DNSKEY.Hdr.Ttl) {
		for i := range s.Keys {
			s.Keys[i].Known = true
		}
	}
	matching, clean := true, true
	for i := range s.Keys {
		k := &s.Keys[i]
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
		requested := s.requests(*k)
		confirm(&k.PresentAt, at, complete, !present)
		// A denial can precede fulfillment of an outstanding request.
		// It cannot start the cache or replay wait for its withdrawal.
		confirm(&k.AbsentAt, at, complete, requested || !absent)
		switch {
		case k.PresentAt.IsZero() || now.Sub(k.PresentAt) < seconds(ttl):
			k.HeldFrom = time.Time{}
		case complete:
			k.HeldFrom = k.PresentAt.Add(seconds(ttl))
		}
		// A suspended request can resume at any time during Disable,
		// so only forget risk for unrequested keys.
		switch {
		case k.Requested || !absent:
			k.Anchored, k.Delegated = true, true
		case complete && !k.AbsentAt.IsZero() && now.Sub(k.AbsentAt) >= seconds(ttl):
			k.Anchored = false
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
			i := slices.IndexFunc(s.Keys, func(k StateKey) bool { return k.eligible() && identifies(ds, &k.DNSKEY) })
			if i < 0 {
				clean = false
				matching = false
			} else if !s.requests(s.Keys[i]) {
				matching = false
			}
		}
	}
	if adopting && !clean && !s.requested() {
		s.anchor()
	}
	s.Unverified = s.Unverified || !clean
	if s.Unverified {
		confirm(&s.CleanAt, at, complete, !clean)
		if complete && !s.CleanAt.IsZero() && now.Sub(s.CleanAt) >= seconds(ttl) {
			s.Unverified, s.CleanAt = false, time.Time{}
		}
	}
	confirm(&s.ConfirmedAt, at, complete, !matching || s.Unverified)
	if o.complete() && !late {
		s.ParentAt = now
	}
	return s.track(o, t, at, late, complete)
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

func (s State) fresh(now time.Time, t Timing) bool {
	return !s.ParentAt.IsZero() && !s.ParentAt.After(now) && now.Sub(s.ParentAt) <= seconds(max(s.DSTTL, t.DSTTL))
}

// corrected detaches the state and moves its present to the observation,
// unless that is late: older than the present, or of an older clock epoch. A
// parent observation is usable for at most one DS TTL. After that, every
// cache could hold a completely different set. Use the previous bound before
// increasing it for a newly observed TTL.
func (s State) corrected(o Observation, t Timing, ttl uint32) (State, bool) {
	s.Keys, s.Dropped = slices.Clone(s.Keys), slices.Clone(s.Dropped)
	if o.Epoch < s.Epoch || o.Epoch == s.Epoch && o.Now.Before(s.ObservedAt) {
		// What a late observation shows can only add to the risk.
		s.DSTTL = ttl
		return s, true
	}
	now := o.Now
	longest := max(t.MaxTTL, ttl)
	if len(s.Keys) > 0 {
		longest = max(longest, s.Keys[0].DNSKEY.Hdr.Ttl)
	}
	// Times of another epoch cannot be compared with now. Neither can
	// times before a gap that no cache lifetime explains.
	epoch := o.Epoch > s.Epoch
	reset := epoch || !s.ObservedAt.IsZero() && now.Sub(s.ObservedAt) > seconds(longest)
	stale := reset || !s.fresh(now, t)
	if stale {
		s.ParentAt, s.ConfirmedAt, s.CleanAt = time.Time{}, time.Time{}, time.Time{}
	}
	if reset {
		s.AppliedAt = time.Time{}
	}
	if !s.AdoptedUntil.IsZero() {
		start := s.AdoptedUntil.Add(-seconds(s.DSTTL))
		if reset {
			start = now
		}
		s.AdoptedUntil = start.Add(seconds(ttl))
		if !now.Before(s.AdoptedUntil) {
			s.AdoptedUntil = time.Time{}
		}
	}
	for i := range s.Keys {
		k := &s.Keys[i]
		if stale {
			k.PresentAt, k.AbsentAt = time.Time{}, time.Time{}
		}
	}
	for i := range s.Dropped {
		d := &s.Dropped[i]
		if epoch || reset && s.ObservedAt.Sub(d.ReplacedAt) < seconds(longest) {
			d.ReplacedAt = time.Time{}
		}
		if stale {
			d.GoneAt = time.Time{}
		}
	}
	s.DSTTL, s.ObservedAt, s.Epoch = ttl, now, o.Epoch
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
