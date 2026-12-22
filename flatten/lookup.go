package flatten

import (
	"context"
	"math"
	"net"
	"net/netip"
	"slices"

	"github.com/djylb/authdns"
	"github.com/djylb/authdns/internal/rrcheck"
	"github.com/miekg/dns"
)

func (c *Cache) lookup(ctx context.Context, qtype uint16, budget *int) (family, error) {
	current := c.key.Target
	seen := map[string]bool{current: true}
	ttl := c.maxTTL
	hops := 0
	for {
		if err := ctx.Err(); err != nil {
			return family{}, err
		}
		message, err := c.resolver.Lookup(ctx, current, qtype)
		if err != nil {
			return family{}, err
		}
		if err = ctx.Err(); err != nil {
			return family{}, err
		}
		if err = validateResponse(message, current, qtype, budget); err != nil {
			return family{}, err
		}
		requested := current
		for {
			addresses, target, foundTTL, scanErr := scanAnswer(message.Answer, current, qtype)
			if scanErr != nil {
				return family{}, scanErr
			}
			if target != "" {
				if target == c.key.Origin || seen[target] {
					return family{}, ErrLoop
				}
				if hops >= c.maxDepth {
					return family{}, ErrLimit
				}
				hops++
				seen[target] = true
				ttl = min(ttl, foundTTL)
				current = target
				continue
			}
			if len(addresses) > 0 {
				if message.Rcode != dns.RcodeSuccess {
					return family{}, ErrResponse
				}
				ttl = min(ttl, foundTTL)
				return family{state: Positive, records: c.records(addresses, qtype, ttl), ttl: ttl}, nil
			}
			negativeTTL, negative, negativeErr := scanNegative(message.Ns, current)
			if negativeErr != nil {
				return family{}, negativeErr
			}
			if negative {
				return family{state: Negative, ttl: min(ttl, negativeTTL)}, nil
			}
			if message.Rcode == dns.RcodeNameError || current == requested {
				return family{}, ErrResponse
			}
			// A recursive resolver may return only the CNAME chain. Continue
			// its final target within the same hop and record budgets.
			break
		}
	}
}

func validateResponse(message *dns.Msg, name string, qtype uint16, budget *int) error {
	if message == nil || !message.Response || message.Truncated || message.Opcode != dns.OpcodeQuery ||
		len(message.Question) != 1 ||
		(message.Rcode != dns.RcodeSuccess && message.Rcode != dns.RcodeNameError) {
		return ErrResponse
	}
	question := message.Question[0]
	canonical, err := authdns.Name(question.Name)
	if err != nil || canonical != name || question.Qtype != qtype || question.Qclass != dns.ClassINET {
		return ErrResponse
	}
	for _, section := range [3][]dns.RR{message.Answer, message.Ns, message.Extra} {
		if len(section) > *budget {
			return ErrLimit
		}
		*budget -= len(section)
		if slices.ContainsFunc(section, rrcheck.IsNil) {
			return ErrResponse
		}
	}
	return nil
}

func scanAnswer(records []dns.RR, current string, qtype uint16) ([]netip.Addr, string, uint32, error) {
	var addresses []netip.Addr
	var target string
	ttl := uint32(math.MaxInt32)
	for _, record := range records {
		owner, err := authdns.Name(record.Header().Name)
		if err != nil {
			return nil, "", 0, ErrResponse
		}
		if owner != current {
			continue
		}
		if record.Header().Class != dns.ClassINET {
			return nil, "", 0, ErrResponse
		}
		if alias, ok := record.(*dns.CNAME); ok {
			aliasTarget, aliasErr := authdns.Name(alias.Target)
			if aliasErr != nil || alias.Hdr.Rrtype != dns.TypeCNAME || aliasTarget == "." || wildcard(aliasTarget) ||
				(target != "" && target != aliasTarget) {
				return nil, "", 0, ErrResponse
			}
			target = aliasTarget
			ttl = min(ttl, receivedTTL(alias.Hdr.Ttl))
			continue
		}
		if record.Header().Rrtype != qtype {
			continue
		}
		address, addressErr := recordAddress(record, qtype)
		if addressErr != nil {
			return nil, "", 0, addressErr
		}
		addresses = append(addresses, address)
		ttl = min(ttl, receivedTTL(record.Header().Ttl))
	}
	if target != "" && len(addresses) != 0 {
		return nil, "", 0, ErrResponse
	}
	slices.SortFunc(addresses, netip.Addr.Compare)
	return slices.Compact(addresses), target, ttl, nil
}

func recordAddress(record dns.RR, qtype uint16) (netip.Addr, error) {
	var address netip.Addr
	var valid bool
	switch typed := record.(type) {
	case *dns.A:
		if qtype == dns.TypeA {
			address, valid = netip.AddrFromSlice(typed.A.To4())
		}
	case *dns.AAAA:
		if qtype == dns.TypeAAAA && len(typed.AAAA) == net.IPv6len {
			address, valid = netip.AddrFromSlice(typed.AAAA)
		}
	default:
		return netip.Addr{}, ErrResponse
	}
	if !valid {
		return netip.Addr{}, ErrResponse
	}
	return address, nil
}

func scanNegative(records []dns.RR, current string) (uint32, bool, error) {
	var found bool
	ttl := uint32(math.MaxInt32)
	for _, record := range records {
		soa, ok := record.(*dns.SOA)
		if !ok {
			continue
		}
		owner, err := authdns.Name(soa.Hdr.Name)
		if err != nil || soa.Hdr.Rrtype != dns.TypeSOA || soa.Hdr.Class != dns.ClassINET {
			return 0, false, ErrResponse
		}
		if dns.IsSubDomain(owner, current) {
			found = true
			ttl = min(ttl, receivedTTL(soa.Hdr.Ttl), receivedTTL(soa.Minttl))
		}
	}
	return ttl, found, nil
}

func receivedTTL(ttl uint32) uint32 {
	if ttl > math.MaxInt32 {
		return 0
	}
	return ttl
}

func (c *Cache) records(addresses []netip.Addr, qtype uint16, ttl uint32) []dns.RR {
	records := make([]dns.RR, 0, len(addresses))
	for _, address := range addresses {
		header := dns.RR_Header{Name: c.key.Origin, Rrtype: qtype, Class: dns.ClassINET, Ttl: ttl}
		if qtype == dns.TypeA {
			records = append(records, &dns.A{Hdr: header, A: address.AsSlice()})
		} else {
			records = append(records, &dns.AAAA{Hdr: header, AAAA: address.AsSlice()})
		}
	}
	return records
}
