package dnssec

import (
	"crypto"
	"fmt"
	"slices"

	"github.com/djylb/authdns/internal/configerr"
	"github.com/djylb/authdns/internal/dnsname"
	"github.com/miekg/dns"
)

// Error identifies a configuration or authoritative-data failure.
type Error string

// Error returns the failure text unchanged.
func (e Error) Error() string { return string(e) }

// Is groups configuration failures under authdns.ErrConfig.
func (e Error) Is(target error) bool { return e == ErrConfig && target == configerr.ErrInvalid }

const (
	// ErrConfig indicates invalid signing configuration.
	ErrConfig Error = "dnssec: invalid configuration"
	// ErrKey indicates missing or inconsistent key material.
	ErrKey Error = "dnssec: invalid key"
	// ErrInactive indicates that no suitable signing key is currently active.
	ErrInactive Error = "dnssec: no active signing key"
	// ErrBusy indicates that another key change is still in progress.
	ErrBusy Error = "dnssec: key change in progress"
	// ErrOutdated indicates a State older than what a server publishes.
	ErrOutdated Error = "dnssec: outdated key state"
	// ErrFormat indicates a stored State of another format. See State.Adopt.
	ErrFormat Error = "dnssec: stored key state of another format"
	// ErrRRset indicates an invalid or mixed resource-record set.
	ErrRRset Error = "dnssec: invalid RRset"
	// ErrZone indicates invalid authoritative zone data.
	ErrZone Error = "dnssec: invalid zone"
)

// Role chooses which RRsets a key signs.
type Role uint8

const (
	// Combined signs both the key records and ordinary RRsets.
	Combined Role = iota
	// KeySigning signs only the apex DNSKEY, CDS and CDNSKEY RRsets.
	KeySigning
	// ZoneSigning signs all authoritative RRsets except the key records.
	ZoneSigning
	// Standby signs nothing. The key is only published.
	Standby
)

// String returns a short stable name for documents and logs.
func (r Role) String() string {
	switch r {
	case Combined:
		return "combined"
	case KeySigning:
		return "key-signing"
	case ZoneSigning:
		return "zone-signing"
	default:
		return "standby"
	}
}

func (r Role) signsKeys() bool { return r == Combined || r == KeySigning }
func (r Role) signsData() bool { return r == Combined || r == ZoneSigning }

func roleOf(keys, data bool) Role {
	switch {
	case keys && data:
		return Combined
	case keys:
		return KeySigning
	case data:
		return ZoneSigning
	default:
		return Standby
	}
}

// Key combines a public DNSKEY and an immutable private signing handle. A
// Standby key needs no handle, which publishes a key held elsewhere.
type Key struct {
	DNSKEY  dns.DNSKEY
	Private crypto.Signer
	Role    Role
}

// Generate creates a combined signing key for a supported DNSSEC algorithm.
// A zero algorithm selects Ed25519. The default DNSKEY TTL is 3600 seconds.
func Generate(origin string, algorithm uint8, ttl uint32) (Key, error) {
	name, err := canonicalName(origin)
	if err != nil {
		return Key{}, err
	}
	if algorithm == 0 {
		algorithm = dns.ED25519
	}
	if ttl == 0 {
		ttl = 3600
	}
	if !SupportedAlgorithm(algorithm) {
		return Key{}, fmt.Errorf("%w: algorithm %d is not enabled", ErrKey, algorithm)
	}
	public := dns.DNSKEY{
		Hdr:   dns.RR_Header{Name: name, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: ttl},
		Flags: 257, Protocol: 3, Algorithm: algorithm,
	}
	private, err := generateKey(&public)
	// The DNS codec refuses to sign with key tag 0, which one key in 65536 has.
	for err == nil && slices.Contains([]uint16{tagWith(public, 256), tagWith(public, 257)}, 0) {
		private, err = generateKey(&public)
	}
	if err != nil {
		return Key{}, err
	}
	handle, ok := private.(crypto.Signer)
	if !ok {
		return Key{}, fmt.Errorf("%w: implementation does not provide crypto.Signer", ErrKey)
	}
	return Key{DNSKEY: public, Private: handle, Role: Combined}, nil
}

func tagWith(public dns.DNSKEY, flags uint16) uint16 {
	public.Flags = flags
	return public.KeyTag()
}

func canonicalName(name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("%w: empty name", ErrZone)
	}
	canonical, err := dnsname.Canonical(name)
	if err != nil {
		return "", fmt.Errorf("%w: malformed name", ErrZone)
	}
	return canonical, nil
}

func isKeyRecord(kind uint16) bool {
	return kind == dns.TypeDNSKEY || kind == dns.TypeCDS || kind == dns.TypeCDNSKEY
}

func (k Key) signs(kind uint16) bool {
	if isKeyRecord(kind) {
		return k.Role.signsKeys()
	}
	return k.Role.signsData()
}

func samePublicKey(a, b *dns.DNSKEY) bool {
	return a.Algorithm == b.Algorithm && a.Flags == b.Flags && a.PublicKey == b.PublicKey
}

func validatePublic(public *dns.DNSKEY) error {
	if public.Protocol != 3 || public.Hdr.Class != dns.ClassINET || public.Hdr.Rrtype != dns.TypeDNSKEY || public.Flags&256 == 0 {
		return ErrKey
	}
	if !SupportedAlgorithm(public.Algorithm) {
		return fmt.Errorf("%w: unsupported algorithm", ErrKey)
	}
	return nil
}

// normalizeKeys returns detached keys of one zone with canonical names.
func normalizeKeys(input []Key) ([]Key, string, error) {
	keys := make([]Key, len(input))
	origin := ""
	for i, key := range input {
		if err := validatePublic(&key.DNSKEY); err != nil {
			return nil, "", err
		}
		name, err := canonicalName(key.DNSKEY.Hdr.Name)
		if err != nil {
			return nil, "", err
		}
		key.DNSKEY.Hdr.Name = name
		switch key.Role {
		case Combined, KeySigning:
			if key.DNSKEY.Flags != 257 {
				return nil, "", fmt.Errorf("%w: flags do not match role", ErrKey)
			}
		case ZoneSigning:
			if key.DNSKEY.Flags != 256 {
				return nil, "", fmt.Errorf("%w: flags do not match role", ErrKey)
			}
		case Standby:
		default:
			return nil, "", ErrKey
		}
		if i == 0 {
			origin = name
		}
		if name != origin || key.DNSKEY.Hdr.Ttl != keys[0].DNSKEY.Hdr.Ttl && i > 0 {
			return nil, "", fmt.Errorf("%w: mixed zones or DNSKEY TTL", ErrKey)
		}
		for j := range i {
			if keys[j].DNSKEY.PublicKey == key.DNSKEY.PublicKey {
				return nil, "", fmt.Errorf("%w: duplicate key", ErrKey)
			}
		}
		keys[i] = key
	}
	return keys, origin, nil
}

// validateCoverage requires a signer of ordinary data and of key records for
// every published algorithm (RFC 4035 section 2.2).
func validateCoverage(published []dns.RR, keys []Key, data, keyRecords bool) error {
	for _, rr := range published {
		public, ok := rr.(*dns.DNSKEY)
		if !ok {
			continue
		}
		hasData, hasKeys := !data, !keyRecords
		for i := range keys {
			if keys[i].DNSKEY.Algorithm == public.Algorithm {
				hasData = hasData || keys[i].Role.signsData()
				hasKeys = hasKeys || keys[i].Role.signsKeys()
			}
		}
		if !hasData || !hasKeys {
			return fmt.Errorf("%w for algorithm %d", ErrInactive, public.Algorithm)
		}
	}
	return nil
}

// validatePair proves that the private handle belongs to the public key.
func validatePair(key Key) error {
	probe := &dns.TXT{Hdr: dns.RR_Header{Name: key.DNSKEY.Hdr.Name,
		Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 0}, Txt: []string{"key-consistency"}}
	sig := &dns.RRSIG{Hdr: probe.Hdr, TypeCovered: dns.TypeTXT, Algorithm: key.DNSKEY.Algorithm,
		KeyTag:     key.DNSKEY.KeyTag(),
		SignerName: key.DNSKEY.Hdr.Name, Inception: 1, Expiration: 2}
	sig.Hdr.Rrtype = dns.TypeRRSIG
	if err := signRR(sig, key.Private, []dns.RR{probe}); err != nil {
		return fmt.Errorf("%w: %w", ErrKey, err)
	}
	if err := Verify(sig, &key.DNSKEY, []dns.RR{probe}); err != nil {
		return fmt.Errorf("%w: %w", ErrKey, err)
	}
	return nil
}
