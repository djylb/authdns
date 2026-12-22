package authdns

import (
	"bytes"
	"errors"
	"testing"

	"github.com/miekg/dns"
)

func TestModernAndUnknownRecordTypes(t *testing.T) {
	modern := recordsFor(t, `
svc 60 IN SVCB 1 svc-target.example.test. alpn=h2 port=8443
https 60 IN HTTPS 1 . alpn=h2
caa 60 IN CAA 0 issue "example.test"
_443._tcp 60 IN TLSA 3 1 1 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
ssh 60 IN SSHFP 4 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
_https 60 IN URI 10 1 "https://example.test/"
naptr 60 IN NAPTR 100 10 "S" "SIP+D2U" "" _sip._udp.example.test.
loc 60 IN LOC 37 47 0 N 122 23 0 W 10m
opaque 60 IN TYPE65401 \# 4 00C0FFEE
`)
	records := append(fixtureRecords(t), modern...)
	var zoneFile bytes.Buffer
	if err := WriteZone(&zoneFile, records); err != nil {
		t.Fatal(err)
	}
	imported, err := ParseZone(&zoneFile, "example.test.", ImportLimits{})
	if err != nil {
		t.Fatal(err)
	}
	zone, err := Compile(ZoneConfig{Origin: "example.test.", Records: imported})
	if err != nil {
		t.Fatal(err)
	}
	server := New(Config{DisableLimits: true})
	if err = server.Publish(zone); err != nil {
		t.Fatal(err)
	}
	for _, expected := range modern {
		header := expected.Header()
		t.Run(header.Name, func(t *testing.T) {
			packet, packErr := question(header.Name, header.Rrtype, false).Pack()
			if packErr != nil {
				t.Fatal(packErr)
			}
			wire, replyErr := server.AppendReply(t.Context(), nil, packet, Client{})
			if replyErr != nil {
				t.Fatal(replyErr)
			}
			var received dns.Msg
			if unpackErr := received.Unpack(wire); unpackErr != nil {
				t.Fatal(unpackErr)
			}
			if !received.Authoritative || received.Rcode != dns.RcodeSuccess || len(received.Answer) != 1 ||
				!dns.IsDuplicate(expected, received.Answer[0]) || received.Answer[0].Header().Ttl != header.Ttl {
				t.Fatalf("want %v, got %v", expected, &received)
			}
		})
	}
}

func TestUnknownRecordDuplicateHex(t *testing.T) {
	records := fixtureRecords(t)
	for _, text := range []string{"opaque.example.test. 60 IN TYPE65401 \\# 1 ab", "opaque.example.test. 60 IN TYPE65401 \\# 1 AB"} {
		record, err := dns.NewRR(text)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, record)
	}
	if _, err := Compile(ZoneConfig{Origin: "example.test.", Records: records}); !errors.Is(err, ErrZone) {
		t.Fatalf("expected a duplicate record error, got %v", err)
	}
}

func TestServiceModeDependencies(t *testing.T) {
	for _, tc := range []struct {
		rdata string
		valid bool
	}{
		{"HTTPS 0 target.example.net.", true},
		{"SVCB 0 .", true},
		{"HTTPS 1 . mandatory=alpn alpn=h2 no-default-alpn", true},
		{"SVCB 1 . mandatory=port alpn=h2", false},
		{"HTTPS 1 . no-default-alpn", false},
	} {
		records := append(fixtureRecords(t), recordsFor(t, "svc 60 IN "+tc.rdata)...)
		_, err := Compile(ZoneConfig{Origin: "example.test.", Records: records})
		if (err == nil) != tc.valid {
			t.Fatalf("%s: %v", tc.rdata, err)
		}
	}
}
