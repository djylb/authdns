package dnssec

import (
	"context"
	"crypto"
	"fmt"
	"maps"
	"time"

	"github.com/miekg/dns"
)

// KeyStore resolves an application-defined key reference at publication time.
type KeyStore interface {
	OpenSigner(ctx context.Context, ref string) (crypto.Signer, error)
}

// MemoryKeys is an immutable registry of signing handles.
type MemoryKeys struct{ handles map[string]crypto.Signer }

// NewMemoryKeys copies the registry. Handles must support concurrent signing.
func NewMemoryKeys(keys map[string]crypto.Signer) *MemoryKeys {
	return &MemoryKeys{handles: maps.Clone(keys)}
}

// OpenSigner looks up a handle without exposing private key bytes.
func (m *MemoryKeys) OpenSigner(ctx context.Context, ref string) (crypto.Signer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if ref == "" || m.handles[ref] == nil {
		return nil, ErrKey
	}
	return m.handles[ref], nil
}

// GenerateRole generates a key with flags matching the selected signing role.
func GenerateRole(origin string, algorithm uint8, ttl uint32, role Role) (Key, error) {
	if role > ZoneSigning {
		return Key{}, ErrKey
	}
	key, err := Generate(origin, algorithm, ttl)
	if err != nil {
		return Key{}, err
	}
	key.Role = role
	if role == ZoneSigning {
		key.DNSKEY.Flags = 256
	}
	return key, nil
}

// Rollover is the durable input for a double-signature rollover. Persist the
// schedule and parent observation with the key references. Rebuild the signer
// and publish a new image at each returned deadline.
type Rollover struct {
	Old               Key
	Next              Key
	Plan              Rotation
	ParentConfirmedAt time.Time
}

// Keys returns the publishable key set and next transition. A zero deadline
// means the transition is complete or waiting for a parent observation.
// For a split KSK/ZSK pair concatenate the two resulting key sets before New.
func (r Rollover) Keys(now time.Time) ([]Key, time.Time, error) {
	old, next, p := r.Old, r.Next, r.Plan
	if old.Role != next.Role || old.Role > ZoneSigning || old.DNSKEY.Hdr.Name != next.DNSKEY.Hdr.Name ||
		old.DNSKEY.PublicKey == next.DNSKEY.PublicKey || old.DNSKEY.Hdr.Ttl != next.DNSKEY.Hdr.Ttl ||
		p.PublishNewAt.IsZero() || p.ActivateNewAfter.Sub(p.PublishNewAt) < time.Duration(next.DNSKEY.Hdr.Ttl)*time.Second ||
		!p.RetireOldAfter.After(p.ActivateNewAfter) || !p.RemoveOldAfter.After(p.RetireOldAfter) ||
		!old.RetireAt.IsZero() || !old.RemoveAt.IsZero() || !next.RetireAt.IsZero() || !next.RemoveAt.IsZero() {
		return nil, time.Time{}, ErrConfig
	}
	if now.Before(p.PublishNewAt) {
		return []Key{old}, p.PublishNewAt, nil
	}
	next.PublishAt, next.ActivateAt = p.PublishNewAt, p.ActivateNewAfter
	if old.DNSKEY.Algorithm != next.DNSKEY.Algorithm {
		// A new algorithm must cover the zone as soon as its DNSKEY appears.
		next.PublishAt, next.ActivateAt = time.Time{}, time.Time{}
	}
	if now.Before(p.ActivateNewAfter) {
		return []Key{old, next}, p.ActivateNewAfter, nil
	}
	if old.Role != ZoneSigning || old.DNSKEY.Algorithm != next.DNSKEY.Algorithm {
		if r.ParentConfirmedAt.IsZero() || r.ParentConfirmedAt.After(now) {
			return []Key{old, next}, time.Time{}, nil
		}
		if r.ParentConfirmedAt.Before(p.ActivateNewAfter) {
			return nil, time.Time{}, fmt.Errorf("%w: premature parent confirmation", ErrConfig)
		}
		delay := r.ParentConfirmedAt.Sub(p.ActivateNewAfter)
		p.RetireOldAfter = p.RetireOldAfter.Add(delay)
		p.RemoveOldAfter = p.RemoveOldAfter.Add(delay)
		old.ParentDSConfirmed = true
	}
	if !now.Before(p.RemoveOldAfter) {
		return []Key{next}, time.Time{}, nil
	}
	// During algorithm migration retain both sets of signatures until removal.
	if old.DNSKEY.Algorithm == next.DNSKEY.Algorithm {
		old.RetireAt, old.RemoveAt = p.RetireOldAfter, p.RemoveOldAfter
		if now.Before(p.RetireOldAfter) {
			return []Key{old, next}, p.RetireOldAfter, nil
		}
	}
	return []Key{old, next}, p.RemoveOldAfter, nil
}

// ChildSignals returns matching CDS and CDNSKEY sets for the selected parent
// trust anchors. Pass only the keys intended for the next parent DS set.
func ChildSignals(keys []Key, digest uint8) ([]dns.RR, error) {
	if digest == 0 {
		digest = dns.SHA256
	}
	if len(keys) == 0 || digest != dns.SHA256 && digest != dns.SHA384 {
		return nil, ErrConfig
	}
	out := make([]dns.RR, 0, len(keys)*2)
	for _, key := range keys {
		pub := key.DNSKEY
		if key.Role != KeySigning && key.Role != Combined || pub.Flags != 257 || pub.Hdr.Name != keys[0].DNSKEY.Hdr.Name || pub.Hdr.Ttl != keys[0].DNSKEY.Hdr.Ttl {
			return nil, ErrKey
		}
		ds := pub.ToDS(digest)
		if ds == nil {
			return nil, ErrKey
		}
		ds.Hdr.Rrtype = dns.TypeCDS
		pub.Hdr.Rrtype = dns.TypeCDNSKEY
		out = append(out, &dns.CDS{DS: *ds}, &dns.CDNSKEY{DNSKEY: pub})
	}
	return out, nil
}

// DeleteSignals creates an explicit RFC 8078 request to remove the parent DS set.
func DeleteSignals(origin string, ttl uint32) ([]dns.RR, error) {
	name, err := canonicalName(origin)
	if err != nil {
		return nil, err
	}
	h := dns.RR_Header{Name: name, Class: dns.ClassINET, Ttl: ttl, Rrtype: dns.TypeCDS}
	cds := &dns.CDS{Hdr: h, Digest: "00"}
	h.Rrtype = dns.TypeCDNSKEY
	return []dns.RR{cds, &dns.CDNSKEY{Hdr: h, Protocol: 3, PublicKey: "AA=="}}, nil
}

// OpenKey binds persisted public metadata to a key-store handle. New checks
// the public/private pairing before accepting the key.
func OpenKey(ctx context.Context, store KeyStore, ref string, metadata Key) (Key, error) {
	if store == nil || metadata.Private != nil {
		return Key{}, ErrKey
	}
	handle, err := store.OpenSigner(ctx, ref)
	if err != nil {
		return Key{}, err
	}
	if handle == nil {
		return Key{}, ErrKey
	}
	metadata.Private = handle
	return metadata, nil
}

// NewRotating builds the current signing generation. Config.Keys contains
// unaffected keys. Rebuild at RefreshAt and when parent observations change.
// For an algorithm migration pass matching KSK and ZSK plans together.
func NewRotating(config Config, plans ...Rollover) (*Signer, error) {
	cfg := defaults(config)
	now := cfg.Clock.Now()
	cfg.Keys = append([]Key(nil), config.Keys...)
	var transition time.Time
	for _, plan := range plans {
		p := plan.Plan
		ttl := time.Duration(cfg.MaxTTL) * time.Second
		if p.RetireOldAfter.Sub(p.ActivateNewAfter) < ttl || p.RemoveOldAfter.Sub(p.RetireOldAfter) < ttl+cfg.Validity {
			return nil, ErrConfig
		}
		keys, at, err := plan.Keys(now)
		if err != nil {
			return nil, err
		}
		cfg.Keys = append(cfg.Keys, keys...)
		if !at.IsZero() && (transition.IsZero() || at.Before(transition)) {
			transition = at
		}
	}
	signer, err := New(cfg)
	if err != nil {
		return nil, err
	}
	signer.transition = transition
	return signer, nil
}
