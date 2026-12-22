package rrcheck

import (
	"testing"

	"github.com/miekg/dns"
)

func TestRecordPresence(t *testing.T) {
	var absent *dns.A
	if !IsNil(nil) || !IsNil(absent) || IsNil(&dns.A{}) {
		t.Fatal("record presence did not match the caller's value")
	}
}

func TestRecordRepresentation(t *testing.T) {
	if !TypeMatches(&dns.A{Hdr: dns.RR_Header{Rrtype: dns.TypeA}}) ||
		TypeMatches(&dns.A{Hdr: dns.RR_Header{Rrtype: dns.TypeAAAA}}) ||
		!TypeMatches(&dns.RFC3597{Hdr: dns.RR_Header{Rrtype: 65280}}) || TypeMatches(nil) {
		t.Fatal("record type did not match its header")
	}
}
