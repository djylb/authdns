package authdns

import (
	"fmt"
	"strings"
	"time"

	"github.com/djylb/authdns/dnssec"
	"github.com/djylb/authdns/internal/digest"
	"github.com/djylb/authdns/internal/rrcheck"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

// SignedZoneConfig supplies a complete, immutable signed image and trusted
// parent DS records. Now anchors 32-bit signature times to a calendar date.
// Clock supplies live export time (default system time) and can supply Now
// if omitted. ValidUntil optionally shortens the serving deadline.
type SignedZoneConfig struct {
	Clock        dnssec.Clock
	Now          time.Time
	ValidUntil   time.Time
	Origin       string
	Records      []dns.RR
	Trust        []*dns.DS
	MaxAliasHops int
	// Transfer has the meaning of ZoneConfig.Transfer.
	Transfer bool
}

// CompileSigned verifies a pre-signed image for a read-only secondary. It
// infers the denial mode and validates the supplied chain and its parameters.
// Images can be loaded offline. Only the common signature interval permits
// serving or exporting the image.
func CompileSigned(config SignedZoneConfig) (*Zone, error) {
	if config.Now.IsZero() && config.Clock != nil {
		config.Now = config.Clock.Now()
	}
	if config.Now.IsZero() || len(config.Trust) == 0 {
		return nil, ErrZone
	}
	input := ZoneConfig{Origin: config.Origin, ValidUntil: config.ValidUntil, MaxAliasHops: config.MaxAliasHops}
	var keys []dns.RR
	algorithms := make(map[uint8]bool)
	signatures := make(map[rrkey][]dns.RR)
	proofs := make([]dns.RR, 0)
	for _, record := range config.Records {
		if !rrcheck.TypeMatches(record) || record.Header().Class != dns.ClassINET {
			return nil, ErrZone
		}
		rr := dns.Copy(record)
		if err := normalizeRecord(rr); err != nil {
			return nil, err
		}
		h := rr.Header()
		switch v := rr.(type) {
		case *dns.RRSIG:
			id := rrkey{name: h.Name, typeID: v.TypeCovered}
			signatures[id] = append(signatures[id], rr)
		case *dns.NSEC, *dns.NSEC3, *dns.NSEC3PARAM:
			proofs = append(proofs, rr)
		case *dns.DNSKEY:
			if v.Protocol != 3 || v.Flags&256 == 0 || !dnssec.SupportedAlgorithm(v.Algorithm) {
				return nil, dnssec.ErrKey
			}
			algorithms[v.Algorithm] = true
			keys = append(keys, rr)
		default:
			input.Records = append(input.Records, rr)
		}
	}
	if len(keys) == 0 {
		return nil, dnssec.ErrKey
	}
	z, err := compileZone(input, keys, proofs)
	if err != nil {
		return nil, err
	}
	if digest.Validate(z.origin, config.Records, nil) != nil {
		return nil, ErrZone
	}
	z.exportClock = config.Clock
	if z.exportClock == nil {
		z.exportClock = timeshim.Real
	}
	var window rrcheck.SignatureWindow
	z.signed = make(map[rrkey][]dns.RR, len(signatures))
	for name, sets := range z.nodes {
		cut := z.cut(name)
		for kind, set := range sets {
			if cut != "" && (name != cut || kind != dns.TypeDS && kind != dns.TypeNSEC) {
				continue
			}
			id := rrkey{name: name, typeID: kind}
			labels := dns.CountLabel(name)
			if strings.HasPrefix(name, "*.") {
				labels--
			}
			covered := make(map[uint8]bool)
			trusted := false
			for _, record := range signatures[id] {
				sig := record.(*dns.RRSIG)
				if int(sig.Labels) != labels || !window.Include(sig) || sig.Hdr.Ttl != set[0].Header().Ttl || sig.OrigTtl != sig.Hdr.Ttl || !strings.EqualFold(sig.SignerName, z.origin) {
					return nil, dnssec.ErrRRset
				}
				verified := false
				for _, public := range keys {
					key := public.(*dns.DNSKEY)
					if key.KeyTag() != sig.KeyTag || key.Algorithm != sig.Algorithm || dnssec.Verify(sig, key, set) != nil {
						continue
					}
					verified = true
					covered[sig.Algorithm] = true
					if kind != dns.TypeDNSKEY || trustedDNSKEY(key, config.Trust) {
						trusted = true
					}
				}
				if !verified {
					return nil, dnssec.ErrRRset
				}
			}
			if !trusted || len(covered) != len(algorithms) {
				return nil, fmt.Errorf("%w: missing trusted signature for %s/%d", dnssec.ErrRRset, name, kind)
			}
			z.signed[id] = signatures[id]
			delete(signatures, id)
		}
	}
	if len(signatures) != 0 {
		return nil, ErrZone
	}
	from, until := window.Bounds(config.Now)
	z.validFrom, z.validUntil = from, earliest(until, config.ValidUntil)
	if config.Transfer {
		if err = z.exportImage(); err != nil {
			return nil, err
		}
	}
	return z, nil
}

func trustedDNSKEY(key *dns.DNSKEY, anchors []*dns.DS) bool {
	for _, anchor := range anchors {
		if anchor == nil || anchor.Hdr.Class != dns.ClassINET || anchor.Hdr.Rrtype != dns.TypeDS || !strings.EqualFold(anchor.Hdr.Name, key.Hdr.Name) ||
			anchor.DigestType != dns.SHA256 && anchor.DigestType != dns.SHA384 {
			continue
		}
		ds := key.ToDS(anchor.DigestType)
		if ds != nil && ds.KeyTag == anchor.KeyTag && ds.Algorithm == anchor.Algorithm && strings.EqualFold(ds.Digest, anchor.Digest) {
			return true
		}
	}
	return false
}

func (z *Zone) signatures(set []dns.RR, original string) ([]dns.RR, error) {
	if z.signer != nil {
		if prepared := z.prepared[rrkey{name: original, typeID: set[0].Header().Rrtype}]; prepared != nil {
			return prepared.Sign(set[0].Header().Name)
		}
		return z.signer.SignAtOwner(set, original)
	}
	h := set[0].Header()
	out := cloneRecords(z.signed[rrkey{name: original, typeID: h.Rrtype}])
	if len(out) == 0 {
		return nil, dnssec.ErrRRset
	}
	for _, rr := range out {
		rr.Header().Name = h.Name
		rr.Header().Ttl = min(rr.Header().Ttl, h.Ttl)
	}
	return out, nil
}
