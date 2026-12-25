package authdns

import (
	"context"
	"net/netip"
	"time"

	"github.com/miekg/dns"
)

// Query is the immutable input to a locally evaluated dynamic RRset. Name is the
// expanded query name; Owner is the declaration name, possibly a wildcard. Subnet
// is a validated ECS prefix or an invalid prefix when ECS was not supplied.
type Query struct {
	// Data is the optional application view captured once for this request.
	Data   any
	Now    time.Time
	Name   string
	Owner  string
	Origin string
	Source netip.Addr
	Subnet netip.Prefix
	Type   uint16
}

// DynamicAnswer contains one complete RRset. Scope is the ECS response scope,
// which may exceed the request prefix length as allowed by RFC 7871. Zero means
// that the answer is globally reusable, so source-dependent answers must set it.
// The engine copies records and caps their TTL at the declared default TTL.
type DynamicAnswer struct {
	// ValidUntil optionally caps every record's TTL, or that of the negative
	// answer for NoData, and forbids expired use.
	ValidUntil time.Time
	Records    []dns.RR
	Scope      uint8
	// NoData reports that this asker has no record of the type, which is
	// answered as NODATA. It excludes Records, and needs a Scope like any other
	// source-dependent answer. A signed zone cannot deny a declared type, so
	// the query fails there as for an empty answer.
	NoData bool
}

// Resolver obtains a complete RRset from local state. An empty answer without
// NoData is a temporary failure, never a denial of a declared record type.
type Resolver interface {
	Resolve(ctx context.Context, query Query) (DynamicAnswer, error)
}

// ResolverFunc adapts a function to Resolver.
type ResolverFunc func(context.Context, Query) (DynamicAnswer, error)

// Resolve calls f.
func (f ResolverFunc) Resolve(ctx context.Context, query Query) (DynamicAnswer, error) {
	return f(ctx, query)
}

// DynamicRRSet replaces one RRset at query time. Records in ZoneConfig hold its
// default answer for zone files and secondary servers. This fixes the namespace
// and NSEC type bitmap even while health or geographic selection changes.
type DynamicRRSet struct {
	Resolver Resolver
	Name     string
	Type     uint16
}
