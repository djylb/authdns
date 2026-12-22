package dnssec

import (
	"context"
	"crypto"
	"maps"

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
		if !key.Role.signsKeys() || pub.Flags != 257 || pub.Hdr.Name != keys[0].DNSKEY.Hdr.Name || pub.Hdr.Ttl != keys[0].DNSKEY.Hdr.Ttl {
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
