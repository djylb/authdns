package dnssec

import (
	"slices"
	"strings"

	"github.com/djylb/authdns/internal/rrcheck"
	"github.com/miekg/dns"
)

// ImportDenial validates and indexes the supplied chain. The caller must verify
// signatures over the returned records before publishing the zone.
func ImportDenial(origin string, records, proofs []dns.RR) (*Zone, error) {
	mode := NSEC
	var param *dns.NSEC3PARAM
	byName := make(map[string]dns.RR, len(proofs))
	for _, input := range proofs {
		if !rrcheck.TypeMatches(input) || input.Header().Class != dns.ClassINET {
			return nil, ErrZone
		}
		rr := dns.Copy(input)
		name, err := canonicalName(rr.Header().Name)
		if err != nil {
			return nil, err
		}
		rr.Header().Name = name
		switch v := rr.(type) {
		case *dns.NSEC3PARAM:
			if param != nil || v.Flags != 0 {
				return nil, ErrZone
			}
			param = v
			continue
		case *dns.NSEC3:
			mode = NSEC3
		case *dns.NSEC:
		default:
			return nil, ErrZone
		}
		if byName[name] != nil {
			return nil, ErrZone
		}
		byName[name] = rr
	}
	z, err := prepareNames(origin, records, mode)
	if err != nil {
		return nil, err
	}
	if mode == NSEC {
		if param != nil || len(byName) != len(z.names) {
			return nil, ErrZone
		}
		for i, entry := range z.names {
			n, ok := byName[entry.name].(*dns.NSEC)
			if !ok || n.Hdr.Ttl != entry.nsec.Hdr.Ttl || !slices.Equal(n.TypeBitMap, entry.types) {
				return nil, ErrZone
			}
			next, e := canonicalName(n.NextDomain)
			if e != nil || next != entry.nsec.NextDomain {
				return nil, ErrZone
			}
			z.names[i].nsec = n
		}
		return z, nil
	}
	if err = z.importHashes(byName, param); err != nil {
		return nil, err
	}
	return z, nil
}

func (z *Zone) importHashes(byName map[string]dns.RR, param *dns.NSEC3PARAM) error {
	z.param = param
	if param != nil {
		if param.Hdr.Name != z.origin {
			return ErrZone
		}
		z.records = append(z.records, param)
	}
	for _, entry := range z.names {
		z.hashTypes(entry, z.cutFor(entry.name) == entry.name && !slices.Contains(entry.types, dns.TypeDS))
	}
	var p *dns.NSEC3
	for name, rr := range byName {
		n, ok := rr.(*dns.NSEC3)
		if !ok || n.Hash != dns.SHA1 || n.Hdr.Ttl != z.ttl || n.Flags > 1 || n.HashLength != 20 || int(n.SaltLength)*2 != len(n.Salt) || parentName(name) != z.origin {
			return ErrZone
		}
		if p == nil {
			p = n
		}
		if n.Iterations != p.Iterations || !strings.EqualFold(n.Salt, p.Salt) {
			return ErrZone
		}
		hash := strings.ToUpper(strings.SplitN(name, ".", 2)[0])
		z.hashed = append(z.hashed, hashedName{hash: hash, record: n})
	}
	if p == nil || param != nil && (param.Hash != p.Hash || param.SaltLength != p.SaltLength || param.Iterations != p.Iterations || !strings.EqualFold(param.Salt, p.Salt)) {
		return ErrZone
	}
	slices.SortFunc(z.hashed, func(a, b hashedName) int { return strings.Compare(a.hash, b.hash) })
	for i, entry := range z.hashed {
		if !strings.EqualFold(entry.record.NextDomain, z.hashed[(i+1)%len(z.hashed)].hash) {
			return ErrZone
		}
	}
	required := make(map[string]bool)
	for _, e := range z.names {
		if len(e.types) == 0 || z.cutFor(e.name) == e.name && !slices.Contains(e.types, dns.TypeDS) {
			continue
		}
		for n := e.name; n != "" && !required[n]; n = parentName(n) {
			required[n] = true
		}
	}
	visited := make(map[string]bool)
	for _, entry := range z.names {
		rr, exact := z.hashRecord(entry.name)
		n := rr.(*dns.NSEC3)
		if !exact {
			if required[entry.name] || n.Flags != 1 {
				return ErrZone
			}
			if len(entry.types) == 0 {
				z.empty[entry.name] = true
			}
			continue
		}
		if visited[n.Hdr.Name] || !slices.Equal(n.TypeBitMap, entry.types) {
			return ErrZone
		}
		if _, exists := z.index[n.Hdr.Name]; exists {
			return ErrZone
		}
		visited[n.Hdr.Name] = true
	}
	if len(visited) != len(z.hashed) {
		return ErrZone
	}
	return nil
}
