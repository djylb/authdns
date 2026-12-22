package dnssec

import (
	"fmt"
	"slices"
	"strings"

	"github.com/miekg/dns"
)

// DenialMode selects the denial chain for a signed zone.
type DenialMode uint8

const (
	// NSEC uses canonical owner ordering.
	NSEC DenialMode = iota
	// NSEC3 uses the RFC 9276 zero-iteration, empty-salt profile.
	NSEC3
	// NSEC3OptOut omits unsigned delegations from the chain.
	NSEC3OptOut
)

type hashedName struct {
	hash   string
	record *dns.NSEC3
}

func (z *Zone) buildHashes(mode DenialMode) error {
	param := &dns.NSEC3PARAM{Hdr: dns.RR_Header{Name: z.origin, Class: dns.ClassINET, Rrtype: dns.TypeNSEC3PARAM, Ttl: 0}, Hash: dns.SHA1}
	z.param = param
	z.records = append(z.records, param)
	seen := make(map[string]bool, len(z.names))
	for _, entry := range z.names {
		hash := dns.HashName(entry.name, dns.SHA1, 0, "")
		if hash == "" || seen[hash] {
			return fmt.Errorf("%w: NSEC3 hash collision", ErrZone)
		}
		seen[hash] = true
		insecure := z.cutFor(entry.name) == entry.name && !slices.Contains(entry.types, dns.TypeDS)
		if insecure && mode == NSEC3OptOut {
			continue
		}
		name, err := canonicalName(hash + "." + strings.TrimPrefix(z.origin, "."))
		if err != nil {
			return err
		}
		if _, exists := z.index[name]; exists {
			return ErrZone
		}
		types := z.hashTypes(entry, insecure)
		n := &dns.NSEC3{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeNSEC3, Class: dns.ClassINET, Ttl: z.ttl}, Hash: dns.SHA1, HashLength: 20, TypeBitMap: types}
		if mode == NSEC3OptOut {
			n.Flags = 1
		}
		z.hashed = append(z.hashed, hashedName{hash: hash, record: n})
	}
	slices.SortFunc(z.hashed, func(a, b hashedName) int { return strings.Compare(a.hash, b.hash) })
	for i, entry := range z.hashed {
		entry.record.NextDomain = z.hashed[(i+1)%len(z.hashed)].hash
	}
	return nil
}

// DenialRecords returns the generated chain and its public parameters.
func (z *Zone) DenialRecords() []dns.RR {
	if len(z.hashed) == 0 {
		return z.nsecs()
	}
	out := make([]dns.RR, 0, len(z.hashed)+1)
	if z.param != nil {
		out = append(out, dns.Copy(z.param))
	}
	for _, entry := range z.hashed {
		out = append(out, dns.Copy(entry.record))
	}
	return out
}

func (z *Zone) hashRecord(name string) (dns.RR, bool) {
	p := z.hashed[0].record
	hash := dns.HashName(name, p.Hash, p.Iterations, p.Salt)
	i, exact := slices.BinarySearchFunc(z.hashed, hash, func(entry hashedName, target string) int { return strings.Compare(entry.hash, target) })
	if !exact {
		i = (i + len(z.hashed) - 1) % len(z.hashed)
	}
	return dns.Copy(z.hashed[i].record), exact
}

// hashedAbsence supplies the closest provable encloser and the covering
// next-closer interval, including an omitted insecure delegation.
func (z *Zone) hashedAbsence(name string, wildcard bool) []dns.RR {
	next := name
	for ancestor := parentName(name); ancestor != ""; ancestor = parentName(ancestor) {
		if _, exists := z.index[ancestor]; exists && !z.empty[ancestor] {
			cover, _ := z.hashRecord(next)
			// The expanded answer proves the encloser (RFC 5155 section 7.2.6).
			if wildcard {
				return []dns.RR{cover}
			}
			match, _ := z.hashRecord(ancestor)
			return mergeProofs([]dns.RR{match}, []dns.RR{cover})
		}
		next = ancestor
	}
	return nil
}

func (z *Zone) hashTypes(entry nameData, insecure bool) []uint16 {
	types := entry.types
	if z.param != nil && entry.name == z.origin {
		types = append(types, dns.TypeNSEC3PARAM)
	}
	if len(types) > 0 && !insecure {
		types = append(types, dns.TypeRRSIG)
	}
	slices.Sort(types)
	z.names[z.index[entry.name]].types = types
	return types
}
