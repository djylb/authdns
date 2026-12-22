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

// observe owns all evidence about the parent. Only adoption uses evidence to
// select an initial request. Later observations never edit the publication.
func (s State) observe(o Observation, t Timing, adopting bool) State {
	// A late answer may contradict newer evidence, but cannot establish
	// that the parent or the answering servers have already changed.
	late := o.Now.Before(s.ObservedAt)
	if late {
		o.Applied = 0
	}
	complete := o.complete() && !late
	ttl := max(s.DSTTL, t.DSTTL)
	for _, server := range o.Parent {
		if !server.Known {
			continue
		}
		for i := range server.DS {
			ttl = max(ttl, server.DS[i].Hdr.Ttl)
		}
	}
	s = s.corrected(o, t, ttl)
	if adopting {
		s.AdoptedUntil = o.Now.Add(seconds(ttl))
	}
	confirm(&s.AppliedAt, o.Now, o.Applied >= s.Step, o.Applied < s.Step)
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
		confirm(&k.PresentAt, o.Now, complete, !present)
		// A denial can precede fulfillment of an outstanding request.
		// It cannot start the cache or replay wait for its withdrawal.
		confirm(&k.AbsentAt, o.Now, complete, requested || !absent)
		switch {
		case k.PresentAt.IsZero() || o.Now.Sub(k.PresentAt) < seconds(ttl):
			k.HeldFrom = time.Time{}
		case complete:
			k.HeldFrom = k.PresentAt.Add(seconds(ttl))
		}
		// A suspended request can resume at any time during Disable,
		// so only forget risk for unrequested keys.
		switch {
		case k.Requested || !absent:
			k.Anchored = true
		case complete && !k.AbsentAt.IsZero() && o.Now.Sub(k.AbsentAt) >= seconds(ttl):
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
		confirm(&s.CleanAt, o.Now, complete, !clean)
		if complete && !s.CleanAt.IsZero() && o.Now.Sub(s.CleanAt) >= seconds(ttl) {
			s.Unverified, s.CleanAt = false, time.Time{}
		}
	}
	confirm(&s.ConfirmedAt, o.Now, complete, !matching || s.Unverified)
	if complete {
		s.ParentAt = o.Now
	}
	return s.track(o, t, complete)
}

// confirm starts a continuous run only on complete evidence. Even a partial
// observation can end it.
func confirm(since *time.Time, now time.Time, complete, refuted bool) {
	switch {
	case refuted || since.After(now):
		*since = time.Time{}
	case complete && since.IsZero():
		*since = now
	}
}

func (s State) fresh(now time.Time, t Timing) bool {
	return !s.ParentAt.IsZero() && !s.ParentAt.After(now) && now.Sub(s.ParentAt) <= seconds(max(s.DSTTL, t.DSTTL))
}

// corrected detaches the state. A parent observation is usable for at most
// one DS TTL. After that, every cache could hold a completely different set.
// Use the previous bound before increasing it for a newly observed TTL.
func (s State) corrected(o Observation, t Timing, ttl uint32) State {
	s.Keys, s.Dropped = slices.Clone(s.Keys), slices.Clone(s.Dropped)
	now := o.Now
	age := now.Sub(s.ObservedAt)
	longest := max(t.MaxTTL, ttl)
	if len(s.Keys) > 0 {
		longest = max(longest, s.Keys[0].DNSKEY.Hdr.Ttl)
	}
	reset := o.ClockReset || age < 0 || !s.ObservedAt.IsZero() && age > seconds(longest)
	stale := reset || !s.fresh(now, t)
	if stale {
		s.ParentAt, s.ConfirmedAt, s.CleanAt = time.Time{}, time.Time{}, time.Time{}
	}
	if reset || s.AppliedAt.After(now) {
		s.AppliedAt = time.Time{}
	}
	if !s.AdoptedUntil.IsZero() {
		start := s.AdoptedUntil.Add(-seconds(s.DSTTL))
		if reset || start.After(now) {
			start = now
		}
		s.AdoptedUntil = start.Add(seconds(ttl))
		if !now.Before(s.AdoptedUntil) {
			s.AdoptedUntil = time.Time{}
		}
	}
	for i := range s.Keys {
		k := &s.Keys[i]
		if stale || k.HeldFrom.After(now) {
			k.PresentAt, k.AbsentAt = time.Time{}, time.Time{}
		}
	}
	for i := range s.Dropped {
		d := &s.Dropped[i]
		if o.ClockReset || age < 0 || d.ReplacedAt.After(now) || reset && s.ObservedAt.Sub(d.ReplacedAt) < seconds(longest) {
			d.ReplacedAt = time.Time{}
		}
		if stale || d.GoneAt.After(now) {
			d.GoneAt = time.Time{}
		}
	}
	s.DSTTL, s.ObservedAt = ttl, now
	return s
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
