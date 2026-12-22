package authdns

import (
	"crypto/sha512"
	"fmt"
	"slices"
	"strings"

	"github.com/djylb/authdns/dnssec"
	"github.com/djylb/authdns/internal/digest"
	"github.com/djylb/authdns/internal/rrcheck"
	"github.com/miekg/dns"
)

// ZoneDigest computes an RFC 8976 SIMPLE digest over the supplied image,
// including glue and occluded records. Insert a placeholder before signing
// and replace it and its covering signature after computing the digest.
func ZoneDigest(origin string, records []dns.RR, algorithm uint8) (*dns.ZONEMD, error) {
	md, err := digest.ZoneDigest(origin, records, algorithm)
	if err != nil {
		return nil, ErrZone
	}
	return md, nil
}

// VerifyZoneDigest requires at least one matching, unique supported digest.
// For authenticated images validate the DNSSEC chain first with CompileSigned.
func VerifyZoneDigest(origin string, records []dns.RR) error {
	name, err := Name(origin)
	if err != nil {
		return err
	}
	hashes := map[uint8][]*dns.ZONEMD{}
	for _, rr := range records {
		if md, ok := rr.(*dns.ZONEMD); ok && md != nil && md.Scheme == dns.ZoneMDSchemeSimple {
			owner, e := Name(md.Hdr.Name)
			if e != nil {
				return e
			}
			if owner == name {
				hashes[md.Hash] = append(hashes[md.Hash], md)
			}
		}
	}
	for algorithm, values := range hashes {
		if len(values) != 1 {
			continue
		}
		md, e := ZoneDigest(name, records, algorithm)
		if e == nil && md.Serial == values[0].Serial && strings.EqualFold(md.Digest, values[0].Digest) {
			return nil
		}
	}
	return ErrZone
}

// Start with an apex placeholder so the denial chain includes ZONEMD.
func digestInput(origin string, records []dns.RR, algorithms []uint8) ([]dns.RR, error) {
	var soa *dns.SOA
	input := make([]dns.RR, 0, len(records)+len(algorithms))
	for _, rr := range records {
		if rrcheck.IsNil(rr) {
			return nil, ErrZone
		}
		switch v := rr.(type) {
		case *dns.SOA:
			soa = v
		case *dns.ZONEMD:
			name, err := Name(v.Hdr.Name)
			if err != nil {
				return nil, err
			}
			if name == origin {
				return nil, fmt.Errorf("%w: %w", ErrZone, errGenerated)
			}
		}
		input = append(input, rr)
	}
	if soa == nil {
		return nil, ErrZone
	}
	for i, alg := range algorithms {
		if slices.Contains(algorithms[:i], alg) {
			return nil, ErrZone
		}
		size := sha512.Size384
		switch alg {
		case dns.ZoneMDHashAlgSHA384:
		case dns.ZoneMDHashAlgSHA512:
			size = sha512.Size
		default:
			return nil, ErrZone
		}
		input = append(input, &dns.ZONEMD{Hdr: dns.RR_Header{Name: origin, Rrtype: dns.TypeZONEMD, Class: dns.ClassINET, Ttl: soa.Hdr.Ttl}, Serial: soa.Serial, Hash: alg, Scheme: dns.ZoneMDSchemeSimple, Digest: strings.Repeat("00", size)})
	}
	return input, nil
}

// Replace the placeholders on an owned image without re-signing other RRsets.
func finishDigests(origin string, image *dnssec.SignedSnapshot, signer dnssec.Publisher) error {
	image.Records = slices.DeleteFunc(image.Records, func(rr dns.RR) bool {
		sig, ok := rr.(*dns.RRSIG)
		return ok && sig.Hdr.Name == origin && sig.TypeCovered == dns.TypeZONEMD
	})
	var set []dns.RR
	for i, rr := range image.Records {
		if md, ok := rr.(*dns.ZONEMD); ok && md.Hdr.Name == origin {
			computed, err := ZoneDigest(origin, image.Records, md.Hash)
			if err != nil {
				return err
			}
			image.Records[i] = computed
			set = append(set, computed)
		}
	}
	if len(set) == 0 {
		return ErrZone
	}
	if signer == nil {
		return nil
	}
	sigs, err := signer.SignAtOwner(set, origin)
	if err != nil {
		return err
	}
	image.Records = append(image.Records, sigs...)
	image.RefreshAt, err = signer.RefreshAt(image.Records)
	return err
}
