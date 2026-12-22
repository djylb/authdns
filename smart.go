package authdns

import (
	"context"
	"net/netip"

	"github.com/djylb/authdns/smart"
	"github.com/miekg/dns"
)

// SmartView captures policy, runtime observations and geographic rule matching
// from one immutable application generation. MatchRules sees the entire bucket
// so it can treat a short or globally scoped ECS prefix as unknown geography.
type SmartView struct {
	Routing *smart.Routing
	// Source matches the resolver IP independently of client geography.
	Source   smart.GeoDatabase
	Selector *smart.Selector
	Geo      smart.GeoDatabase
	// Runtime must not be nil. A program without any evidence yet passes an
	// empty reader, as smart.MemoryHealth.Snapshot returns before the first
	// image; the selector then decides whether it may answer.
	Runtime    smart.RuntimeReader
	MatchRules func(bucket smart.Bucket) uint64
	// RuleWords matches additional geographic rules starting at index 64.
	RuleWords func(bucket smart.Bucket) []uint64
}

// SmartResolver adapts the pure selector to the dynamic RRset interface. Acquire
// runs once per RRset and must capture one immutable application view. Health and
// geographic data stay in their existing authorities; this adapter stores none.
func SmartResolver(acquire func(query Query) (SmartView, error)) Resolver {
	return ResolverFunc(func(ctx context.Context, query Query) (DynamicAnswer, error) {
		if err := ctx.Err(); err != nil {
			return DynamicAnswer{}, err
		}
		if acquire == nil {
			return DynamicAnswer{}, ErrUnavailable
		}
		view, err := acquire(query)
		if err != nil || view.Selector == nil || view.Runtime == nil {
			return DynamicAnswer{}, ErrUnavailable
		}
		var prefix *netip.Prefix
		if query.Subnet.IsValid() {
			prefix = &query.Subnet
		}
		bucket, err := smart.MakeBucket(query.Source.Unmap(), prefix)
		if err != nil {
			return DynamicAnswer{}, err
		}
		family := smart.IPv4
		if query.Type == dns.TypeAAAA {
			family = smart.IPv6
		} else if query.Type != dns.TypeA {
			return DynamicAnswer{}, ErrUnavailable
		}
		var rules uint64
		if view.Source != nil {
			addr := query.Source.Unmap()
			if mask, ok := view.Source.Lookup(netip.PrefixFrom(addr, addr.BitLen())); ok {
				rules = mask
			}
		}
		if view.Geo != nil && !bucket.Global {
			if mask, ok := view.Geo.Lookup(bucket.Prefix); ok {
				rules |= mask
			}
		}
		if view.MatchRules != nil && !bucket.Global {
			rules |= view.MatchRules(bucket)
		}
		var words []uint64
		if view.RuleWords != nil && !bucket.Global {
			words = view.RuleWords(bucket)
		}
		var selected smart.Answer
		view.Selector.SelectWithRuntime(smart.Query{Routing: view.Routing, Prefix: bucket.Prefix, Now: query.Now.UnixMilli(), Family: family, Bucket: bucket.Key, MatchedRules: rules, RuleWords: words}, view.Runtime, &selected)
		if selected.Status != smart.AnswerOK || selected.Count == 0 {
			return DynamicAnswer{}, ErrUnavailable
		}
		answer := DynamicAnswer{Scope: bucket.ScopeBits, Records: make([]dns.RR, 0, selected.Count)}
		for _, choice := range selected.Choices() {
			header := dns.RR_Header{Name: query.Owner, Rrtype: query.Type, Class: dns.ClassINET, Ttl: selected.TTLSeconds}
			if family == smart.IPv4 {
				answer.Records = append(answer.Records, &dns.A{Hdr: header, A: choice.Address.AsSlice()})
			} else {
				answer.Records = append(answer.Records, &dns.AAAA{Hdr: header, AAAA: choice.Address.AsSlice()})
			}
		}
		return answer, nil
	})
}
