// Package digest verifies ZONEMD on all publication paths.
package digest

import (
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/djylb/authdns/internal/canonical"
	"github.com/djylb/authdns/internal/dnsname"
	"github.com/djylb/authdns/internal/rrcheck"
	"github.com/miekg/dns"
)

// ZoneDigest computes an RFC 8976 SIMPLE digest over the supplied image,
// including glue and occluded records. Insert a placeholder before signing
// and replace it and its covering signature after computing the digest.
func ZoneDigest(origin string, records []dns.RR, algorithm uint8) (*dns.ZONEMD, error) {
	name, err := dnsname.Canonical(origin)
	if err != nil {
		return nil, err
	}
	digest := sha512.New384()
	switch algorithm {
	case dns.ZoneMDHashAlgSHA512:
		digest = sha512.New()
	case dns.ZoneMDHashAlgSHA384:
	default:
		return nil, ErrInvalid
	}
	var soa *dns.SOA
	data := make([]canonical.Record, 0, len(records))
	for _, rr := range records {
		if !rrcheck.TypeMatches(rr) || rr.Header().Class != dns.ClassINET {
			return nil, ErrInvalid
		}
		owner, e := dnsname.Canonical(rr.Header().Name)
		if e != nil {
			return nil, e
		}
		if !dns.IsSubDomain(name, owner) {
			continue
		}
		if owner == name {
			switch v := rr.(type) {
			case *dns.SOA:
				if soa != nil && !dns.IsDuplicate(soa, v) {
					return nil, ErrInvalid
				}
				soa = v
			case *dns.ZONEMD:
				continue
			case *dns.RRSIG:
				if v.TypeCovered == dns.TypeZONEMD {
					continue
				}
			}
		}
		r, e := canonical.Pack(rr)
		if e != nil {
			return nil, e
		}
		data = append(data, r)
	}
	if soa == nil {
		return nil, ErrInvalid
	}
	unique := canonical.Unique(data)
	for i, record := range unique {
		if i > 0 && record.SameIdentity(unique[i-1]) {
			return nil, ErrInvalid
		}
		digest.Write(record.Wire)
	}
	return &dns.ZONEMD{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeZONEMD, Class: dns.ClassINET, Ttl: soa.Hdr.Ttl}, Serial: soa.Serial, Scheme: dns.ZoneMDSchemeSimple, Hash: algorithm, Digest: hex.EncodeToString(digest.Sum(nil))}, nil
}

// ErrInvalid identifies a malformed or inconsistent image.
var ErrInvalid = errors.New("invalid zone digest")

// Validate checks every supported apex digest and requires all configured algorithms.
func Validate(origin string, records []dns.RR, required []uint8) error {
	seen := map[uint8]bool{}
	for _, rr := range records {
		md, ok := rr.(*dns.ZONEMD)
		if !ok {
			continue
		}
		if md == nil {
			return ErrInvalid
		}
		owner, err := dnsname.Canonical(md.Hdr.Name)
		if err != nil {
			return err
		}
		if owner != origin {
			continue
		}
		if md.Scheme != dns.ZoneMDSchemeSimple || md.Hash != dns.ZoneMDHashAlgSHA384 && md.Hash != dns.ZoneMDHashAlgSHA512 {
			continue
		}
		if seen[md.Hash] {
			return ErrInvalid
		}
		seen[md.Hash] = true
		v, err := ZoneDigest(origin, records, md.Hash)
		if err != nil || v.Serial != md.Serial || !strings.EqualFold(v.Digest, md.Digest) {
			return ErrInvalid
		}
	}
	for _, alg := range required {
		if !seen[alg] {
			return ErrInvalid
		}
	}
	return nil
}
