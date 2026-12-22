package dnssec

import (
	"crypto"
	"fmt"
	"strings"
	"time"

	"github.com/djylb/authdns/internal/configerr"
	"github.com/djylb/authdns/internal/dnsname"
	"github.com/miekg/dns"
)

// Error identifies a configuration or authoritative-data failure.
type Error string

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
	// ErrRRset indicates an invalid or mixed resource-record set.
	ErrRRset Error = "dnssec: invalid RRset"
	// ErrZone indicates invalid authoritative zone data.
	ErrZone Error = "dnssec: invalid zone"
)

// Role chooses which RRsets a key signs.
type Role uint8

const (
	// Combined signs both DNSKEY and ordinary RRsets.
	Combined Role = iota
	// KeySigning signs only the apex DNSKEY RRset.
	KeySigning
	// ZoneSigning signs all authoritative RRsets except DNSKEY.
	ZoneSigning
)

// Key combines a public DNSKEY and an immutable private signing handle.
// Zero timing fields mean immediately published/active and no retirement.
// A scheduled retiring Combined or KeySigning key requires the caller's
// explicit assertion that the parent DS change has been confirmed.
type Key struct {
	DNSKEY            dns.DNSKEY
	Private           crypto.Signer
	PublishAt         time.Time
	ActivateAt        time.Time
	RetireAt          time.Time
	RemoveAt          time.Time
	Role              Role
	ParentDSConfirmed bool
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
	if err != nil {
		return Key{}, err
	}
	handle, ok := private.(crypto.Signer)
	if !ok {
		return Key{}, fmt.Errorf("%w: implementation does not provide crypto.Signer", ErrKey)
	}
	return Key{DNSKEY: public, Private: handle, Role: Combined}, nil
}

// Rotation gives a conservative sequence for a double-signature rollover.
// The caller must confirm parent DS propagation before retiring a key that
// signs DNSKEY. Dates are recommendations, never an automatic registrar action.
type Rotation struct {
	PublishNewAt       time.Time
	ActivateNewAfter   time.Time
	RetireOldAfter     time.Time
	RemoveOldAfter     time.Time
	ParentConfirmation bool
}

// PlanRotation calculates a rollover schedule from cache and validity bounds.
// maxTTL must include the largest TTL and any configured stale-serving window
// used by the deployment; unknown parent DS propagation must delay retirement.
func PlanRotation(now time.Time, dnskeyTTL, maxTTL uint32, validity time.Duration) (Rotation, error) {
	if validity <= 0 || validity >= 1<<31*time.Second || maxTTL < dnskeyTTL {
		return Rotation{}, fmt.Errorf("%w: signature validity", ErrConfig)
	}
	activate := now.Add(time.Duration(dnskeyTTL) * time.Second)
	retire := activate.Add(time.Duration(maxTTL) * time.Second)
	remove := retire.Add(validity).Add(time.Duration(maxTTL) * time.Second)
	return Rotation{
		PublishNewAt: now, ActivateNewAfter: activate,
		RetireOldAfter: retire, RemoveOldAfter: remove,
		ParentConfirmation: true,
	}, nil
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

func (k Key) published(now time.Time) bool {
	return (k.PublishAt.IsZero() || !now.Before(k.PublishAt)) &&
		(k.RemoveAt.IsZero() || now.Before(k.RemoveAt))
}

func (k Key) active(now time.Time, kind uint16) bool {
	if !k.published(now) || (!k.ActivateAt.IsZero() && now.Before(k.ActivateAt)) ||
		(!k.RetireAt.IsZero() && !now.Before(k.RetireAt)) {
		return false
	}
	if kind == dns.TypeDNSKEY || kind == dns.TypeCDS || kind == dns.TypeCDNSKEY {
		return k.Role == Combined || k.Role == KeySigning
	}
	return k.Role == Combined || k.Role == ZoneSigning
}

func validateKey(key Key, cfg Config) error {
	if key.Private == nil || key.DNSKEY.Protocol != 3 || key.DNSKEY.Hdr.Class != dns.ClassINET ||
		key.DNSKEY.Hdr.Rrtype != dns.TypeDNSKEY || key.DNSKEY.Flags&256 == 0 || key.Role > ZoneSigning {
		return ErrKey
	}
	if !SupportedAlgorithm(key.DNSKEY.Algorithm) {
		return fmt.Errorf("%w: unsupported algorithm", ErrKey)
	}
	if (key.Role == ZoneSigning && key.DNSKEY.Flags != 256) ||
		(key.Role != ZoneSigning && key.DNSKEY.Flags != 257) {
		return fmt.Errorf("%w: flags do not match role", ErrKey)
	}
	if _, err := canonicalName(key.DNSKEY.Hdr.Name); err != nil {
		return err
	}
	if !key.PublishAt.IsZero() && !key.ActivateAt.IsZero() &&
		key.ActivateAt.Sub(key.PublishAt) < time.Duration(key.DNSKEY.Hdr.Ttl)*time.Second {
		return fmt.Errorf("%w: prepublication must cover DNSKEY TTL", ErrKey)
	}
	if !key.RetireAt.IsZero() {
		if !key.ActivateAt.IsZero() && !key.RetireAt.After(key.ActivateAt) {
			return fmt.Errorf("%w: retirement precedes activation", ErrKey)
		}
		if key.Role != ZoneSigning && !key.ParentDSConfirmed {
			return fmt.Errorf("%w: parent DS confirmation required", ErrKey)
		}
		retain := cfg.Validity + time.Duration(cfg.MaxTTL)*time.Second
		if !key.RemoveAt.IsZero() && key.RemoveAt.Sub(key.RetireAt) < retain {
			return fmt.Errorf("%w: removal precedes signature/cache retention", ErrKey)
		}
	} else if !key.RemoveAt.IsZero() {
		return fmt.Errorf("%w: removal requires retirement", ErrKey)
	}
	probe := &dns.TXT{Hdr: dns.RR_Header{Name: strings.ToLower(key.DNSKEY.Hdr.Name),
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
