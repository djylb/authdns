package smart

import (
	"net/netip"
)

// Bucket carries both a stable selection key and the required ECS cache scope.
// Echo the ORIGINAL family, source length and address in the ECS response;
// Prefix here is only the locally normalized selection/geodata prefix.
type Bucket struct {
	Prefix                   netip.Prefix
	Key                      uint64
	ScopeBits, SourceBits    uint8
	ECS, Global, ShortPrefix bool
}

// MakeBucket rejects noncanonical prefixes, mapped IPv6 and scoped addresses.
// No ECS: classify the recursive resolver's /24 or /56, not the visitor.
// ECS /0: one global selection result with no geolocation. Scope is still the
// family cap for these dynamic address RRsets, since nonzero ECS can select
// differently. Only wholly source-independent RRsets may use scope zero.
// Nonzero short ECS: scope remains /24 or /56; a scope longer than source is
// allowed by RFC 7871 sections 7.2.1 and 7.3.1. This avoids declaring a /16
// answer reusable for later /24 requests. Treat ShortPrefix as GeoUnknown
// unless the shared geodata proves the entire supplied prefix homogeneous.
func MakeBucket(remote netip.Addr, ecs *netip.Prefix) (Bucket, error) {
	if !remote.IsValid() || remote.Is4In6() || remote.Zone() != "" {
		return Bucket{}, ErrResolverAddress
	}
	if ecs == nil {
		bits := 56
		if remote.Is4() {
			bits = 24
		}
		p := netip.PrefixFrom(remote, bits).Masked()
		return Bucket{Prefix: p, Key: prefixKey(p, 1)}, nil
	}
	p := *ecs
	if !p.IsValid() || p.Addr().Is4In6() || p.Addr().Zone() != "" || p != p.Masked() {
		return Bucket{}, ErrECSPrefix
	}
	b := Bucket{ECS: true, SourceBits: uint8(p.Bits() & 0xff)}
	capBits := 56
	if p.Addr().Is4() {
		capBits = 24
	}
	b.ScopeBits = uint8(capBits)
	if p.Bits() == 0 {
		b.Global = true
		b.Key = 0x676c6f62616c
		return b, nil
	}
	b.ShortPrefix = p.Bits() < capBits
	if p.Bits() > capBits {
		p = netip.PrefixFrom(p.Addr(), capBits).Masked()
	}
	b.Prefix = p
	b.Key = prefixKey(p, 2)
	return b, nil
}

func prefixKey(p netip.Prefix, tag byte) uint64 {
	h := uint64(14695981039346656037)
	h = (h ^ uint64(tag)) * 1099511628211
	h = (h ^ uint64(uint8(p.Bits()&0xff))) * 1099511628211
	a := p.Addr().As16()
	for _, b := range a {
		h = (h ^ uint64(b)) * 1099511628211
	}
	return h
}
