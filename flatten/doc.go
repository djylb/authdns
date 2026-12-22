// Package flatten materializes a configured apex alias as ordinary A and AAAA
// RRsets. Refresh performs bounded control-plane lookups through an injected
// resolver; Resolve only reads an immutable local snapshot. It never turns an
// authoritative client query into a recursive network lookup.
//
// Target resolution, DNSSEC validation, upstream selection, TCP fallback and
// network policy belong to the injected TargetResolver. Flattened records must
// be signed as records of the local origin; target signatures cannot be reused.
package flatten
