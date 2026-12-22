// Package dnssec signs authoritative DNS data using established DNSSEC and Go
// cryptographic implementations. It provides immutable key configurations,
// bounded signature caching, rollover scheduling and NSEC or NSEC3 proofs.
//
// Private signing handles are caller-owned and must remain immutable. They are
// never serialized, logged or sent through DNS. Parent DS changes and durable
// key storage belong to the caller. Signing and verification use
// miekg/dns and CIRCL through standard signing handles.
package dnssec
