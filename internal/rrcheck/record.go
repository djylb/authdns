// Package rrcheck contains shared checks at caller-owned DNS record boundaries.
package rrcheck

import (
	"reflect"
	"strings"

	"github.com/miekg/dns"
)

// NormalizeOpaque makes alternate hexadecimal spellings of an unknown RR
// compare equally. Call it on an owned record.
func NormalizeOpaque(record dns.RR) {
	if opaque, ok := record.(*dns.RFC3597); ok {
		opaque.Rdata = strings.ToLower(opaque.Rdata)
	}
}

// IsNil reports a nil interface, a typed nil pointer, or a missing RR header.
// Wire decoders do not return typed nil records, but application callbacks can.
func IsNil(record dns.RR) bool {
	if record == nil {
		return true
	}
	value := reflect.ValueOf(record)
	return (value.Kind() == reflect.Pointer && value.IsNil()) || record.Header() == nil
}

// TypeMatches checks that the concrete record represents its header type.
// Known types use the mature decoder's corresponding concrete type; unknown
// types use RFC3597. This administrative check may allocate a prototype record.
func TypeMatches(record dns.RR) bool {
	if IsNil(record) || !ServiceValid(record) {
		return false
	}
	switch record.(type) {
	case *dns.A:
		return record.Header().Rrtype == dns.TypeA
	case *dns.AAAA:
		return record.Header().Rrtype == dns.TypeAAAA
	}
	constructor := dns.TypeToRR[record.Header().Rrtype]
	if constructor != nil {
		return reflect.TypeOf(record) == reflect.TypeOf(constructor())
	}
	_, generic := record.(*dns.RFC3597)
	return generic
}

// AddressValid checks A/AAAA address data. Other record types pass this check.
// The wire library permits empty RDATA for DNS UPDATE; authoritative zone data
// uses ordinary complete records and must reject empty address records.
func AddressValid(record dns.RR) bool {
	if IsNil(record) {
		return false
	}
	switch value := record.(type) {
	case *dns.A:
		return value.A.To4() != nil
	case *dns.AAAA:
		return value.AAAA.To16() != nil
	}
	return true
}

// Publishable excludes reserved codes, message metadata and query types.
func Publishable(kind uint16) bool {
	switch kind {
	case 0, 65535, dns.TypeOPT, dns.TypeTSIG, dns.TypeTKEY, dns.TypeIXFR, dns.TypeAXFR, dns.TypeMAILA, dns.TypeMAILB, dns.TypeANY:
		return false
	}
	return true
}
