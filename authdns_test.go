package authdns

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/djylb/authdns/dnssec"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

func recordsFor(tb testing.TB, text string) []dns.RR {
	tb.Helper()
	records, err := ParseZone(strings.NewReader(text), "example.test.", ImportLimits{})
	if err != nil {
		tb.Fatal(err)
	}
	return records
}

func fixtureRecords(tb testing.TB) []dns.RR {
	tb.Helper()
	return recordsFor(tb, `
@ 300 IN SOA ns.example.test. hostmaster.example.test. 1 3600 600 86400 30
@ 300 IN NS ns.example.test.
ns 300 IN A 192.0.2.53
@ 60 IN A 192.0.2.1
www 60 IN A 192.0.2.2
www 60 IN AAAA 2001:db8::2
alias 60 IN CNAME www.example.test.
outside 60 IN CNAME other.example.net.
broken 60 IN CNAME missing.example.test.
*.wild 60 IN A 192.0.2.3
leaf.empty.wild 60 IN TXT "leaf"
present.wild 60 IN TXT "exists"
*.wcname 60 IN CNAME www.example.test.
child 300 IN NS ns.child.example.test.
ns.child 300 IN A 192.0.2.54
redirect 60 IN DNAME target.example.net.
txt 60 IN TXT "hello world"
mail 60 IN MX 10 mail.example.net.
`)
}

func fixtureServer(tb testing.TB, signed bool) (*Server, *Zone, *timeshim.Fake) {
	tb.Helper()
	clock := timeshim.NewFake(time.Date(2026, time.December, 22, 0, 0, 0, 0, time.UTC))
	config := ZoneConfig{Origin: "example.test.", Records: fixtureRecords(tb)}
	if signed {
		key, err := dnssec.Generate(config.Origin, dns.ED25519, 300)
		if err != nil {
			tb.Fatal(err)
		}
		config.Signer, err = dnssec.New(dnssec.Config{Clock: clock, Keys: []dnssec.Key{key}})
		if err != nil {
			tb.Fatal(err)
		}
	}
	zone, err := Compile(config)
	if err != nil {
		tb.Fatal(err)
	}
	server := New(Config{Clock: clock, DisableLimits: true})
	if err = server.Publish(zone); err != nil {
		tb.Fatal(err)
	}
	return server, zone, clock
}

func question(name string, typeID uint16, secure bool) *dns.Msg {
	request := new(dns.Msg)
	request.SetQuestion(name, typeID)
	if secure {
		request.SetEdns0(1232, true)
	}
	return request
}

func TestAuthoritativeSemantics(t *testing.T) {
	server, _, _ := fixtureServer(t, false)
	cases := []struct {
		name        string
		match       string
		answerTypes []uint16
		code        int
		kind        uint16
		aa          bool
	}{
		{"www.example.test.", "exact", []uint16{dns.TypeA}, dns.RcodeSuccess, dns.TypeA, true},
		{"WWW.Example.Test.", "exact", []uint16{dns.TypeAAAA}, dns.RcodeSuccess, dns.TypeAAAA, true},
		{"alias.example.test.", "exact", []uint16{dns.TypeCNAME, dns.TypeA}, dns.RcodeSuccess, dns.TypeA, true},
		{"outside.example.test.", "exact", []uint16{dns.TypeCNAME}, dns.RcodeSuccess, dns.TypeA, true},
		{"broken.example.test.", "nxdomain", []uint16{dns.TypeCNAME}, dns.RcodeNameError, dns.TypeA, true},
		{"x.wild.example.test.", "wildcard", []uint16{dns.TypeA}, dns.RcodeSuccess, dns.TypeA, true},
		{"a.b.wild.example.test.", "wildcard", []uint16{dns.TypeA}, dns.RcodeSuccess, dns.TypeA, true},
		{"empty.wild.example.test.", "nodata", nil, dns.RcodeSuccess, dns.TypeA, true},
		{"x.empty.wild.example.test.", "nxdomain", nil, dns.RcodeNameError, dns.TypeA, true},
		{"present.wild.example.test.", "nodata", nil, dns.RcodeSuccess, dns.TypeA, true},
		{"x.present.wild.example.test.", "nxdomain", nil, dns.RcodeNameError, dns.TypeA, true},
		{"missing.example.test.", "nxdomain", nil, dns.RcodeNameError, dns.TypeA, true},
		{"x.child.example.test.", "delegation", nil, dns.RcodeSuccess, dns.TypeA, false},
		{"child.example.test.", "delegation", nil, dns.RcodeSuccess, dns.TypeNS, false},
		{"child.example.test.", "nodata", nil, dns.RcodeSuccess, dns.TypeDS, true},
		{"example.test.", "nodata", nil, dns.RcodeSuccess, dns.TypeDS, true},
		{"x.redirect.example.test.", "dname", []uint16{dns.TypeDNAME, dns.TypeCNAME}, dns.RcodeSuccess, dns.TypeA, true},
		{"redirect.example.test.", "nodata", nil, dns.RcodeSuccess, dns.TypeA, true},
		{"www.example.test.", "exact", []uint16{dns.TypeA}, dns.RcodeSuccess, dns.TypeANY, true},
		{"outside.test.", "outside-authority", nil, dns.RcodeRefused, dns.TypeA, false},
	}
	for _, test := range cases {
		t.Run(fmt.Sprintf("%s/%d", test.name, test.kind), func(t *testing.T) {
			explanation := server.Explain(t.Context(), question(test.name, test.kind, false), Client{})
			reply := explanation.Response
			var gotTypes []uint16
			for _, rr := range reply.Answer {
				gotTypes = append(gotTypes, rr.Header().Rrtype)
			}
			if reply.Rcode != test.code || !slices.Equal(gotTypes, test.answerTypes) || explanation.Match != test.match || reply.Authoritative != test.aa || reply.RecursionAvailable || reply.AuthenticatedData {
				t.Fatalf("match=%s reply=%s", explanation.Match, reply)
			}
			if test.match == "nodata" || test.match == "nxdomain" {
				if len(reply.Ns) != 1 || reply.Ns[0].Header().Rrtype != dns.TypeSOA || reply.Ns[0].Header().Ttl != 30 {
					t.Fatalf("negative SOA: %s", reply)
				}
			}
			if test.match == "delegation" && (len(reply.Ns) != 1 || len(reply.Extra) != 1) {
				t.Fatalf("referral/glue: %s", reply)
			}
		})
	}
}

func TestNamesAndZoneValidation(t *testing.T) {
	for input, expected := range map[string]string{"WWW.Example.Test": "www.example.test.", `\119ww.example.test.`: "www.example.test.", `a\.b.example.test.`: `a\.b.example.test.`, ".": "."} {
		actual, err := Name(input)
		if err != nil || actual != expected {
			t.Fatalf("Name(%q)=%q/%v", input, actual, err)
		}
	}
	base := fixtureRecords(t)
	for _, extra := range []string{
		"@ 60 IN CNAME other.test.",
		"www 61 IN A 192.0.2.9",
		"www 60 IN A 192.0.2.2",
		"loop 60 IN CNAME loop.example.test.",
		"unused 60 IN DS 1 15 2 0123",
		"redirect 60 IN NS ns.example.test.",
		"under.redirect 60 IN A 192.0.2.7",
		"*.redirect2 60 IN DNAME other.test.",
		"redirect2 60 IN DNAME child.redirect2.example.test.",
	} {
		records := append(cloneRecords(base), recordsFor(t, extra)...)
		if _, err := Compile(ZoneConfig{Origin: "example.test.", Records: records}); err == nil {
			t.Errorf("accepted %s", extra)
		}
	}
}

func TestAliasHopBoundary(t *testing.T) {
	records := fixtureRecords(t)
	for i := range maxAliasHops {
		target := "www.example.test."
		if i+1 < maxAliasHops {
			target = fmt.Sprintf("hop%d.example.test.", i+1)
		}
		records = append(records, recordsFor(t, fmt.Sprintf("hop%d 60 IN CNAME %s", i, target))...)
	}
	zone, err := Compile(ZoneConfig{Origin: "example.test.", Records: records})
	if err != nil {
		t.Fatal(err)
	}
	server := New(Config{DisableLimits: true})
	if err = server.Publish(zone); err != nil {
		t.Fatal(err)
	}
	response := server.Answer(t.Context(), question("hop0.example.test.", dns.TypeA, false), Client{})
	if response.Rcode != dns.RcodeSuccess || len(response.Answer) != maxAliasHops+1 || response.Answer[maxAliasHops].Header().Rrtype != dns.TypeA {
		t.Fatalf("16-hop terminal lookup: %s", response)
	}
	records = append(records, recordsFor(t, "one-more 60 IN CNAME hop0.example.test.")...)
	if _, err = Compile(ZoneConfig{Origin: "example.test.", Records: records}); err == nil {
		t.Fatal("accepted a chain longer than the publication limit")
	}
}

func TestDNAMEExpansionLength(t *testing.T) {
	records := fixtureRecords(t)
	for _, rr := range records {
		if dname, ok := rr.(*dns.DNAME); ok {
			dname.Target = strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61) + "."
		}
	}
	zone, err := Compile(ZoneConfig{Origin: "example.test.", Records: records})
	if err != nil {
		t.Fatal(err)
	}
	server := New(Config{DisableLimits: true})
	if err = server.Publish(zone); err != nil {
		t.Fatal(err)
	}
	response := server.Answer(t.Context(), question("x.redirect.example.test.", dns.TypeA, false), Client{})
	if response.Rcode != dns.RcodeYXDomain || !response.Authoritative || len(response.Answer) != 1 || response.Answer[0].Header().Rrtype != dns.TypeDNAME {
		t.Fatalf("DNAME name length result: %s", response)
	}
}

func TestNegativeTTLPolicy(t *testing.T) {
	_, zone, _ := fixtureServer(t, true)
	records := fixtureRecords(t)
	for _, rr := range records {
		if soa, ok := rr.(*dns.SOA); ok {
			soa.Minttl = zone.signer.MaximumTTL() + 1
		}
	}
	if _, err := Compile(ZoneConfig{Origin: zone.Origin(), Records: records, Signer: zone.signer}); err != nil {
		t.Fatal(err)
	}
}

func TestRecordInputValidation(t *testing.T) {
	var missing *dns.A
	for _, invalid := range []dns.RR{
		missing,
		&dns.A{Hdr: dns.RR_Header{Name: "extra.example.test.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 1)},
		&dns.A{Hdr: dns.RR_Header{Name: "extra.example.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}},
	} {
		records := append(fixtureRecords(t), invalid)
		if _, err := Compile(ZoneConfig{Origin: "example.test.", Records: records}); err == nil {
			t.Fatal("accepted an invalid application record")
		}
	}
	var output strings.Builder
	if err := WriteZone(&output, []dns.RR{missing}); err == nil {
		t.Fatal("accepted a missing export record")
	}
}

func TestOwnershipAndAtomicCatalog(t *testing.T) {
	server, zone, _ := fixtureServer(t, false)
	input := zone.Records()
	newZone, err := Compile(ZoneConfig{Origin: zone.Origin(), Records: input})
	if err != nil {
		t.Fatal(err)
	}
	for _, rr := range input {
		rr.Header().Name = "changed.test."
	}
	if err = server.Publish(newZone); err != nil {
		t.Fatal(err)
	}
	first := server.Answer(t.Context(), question("www.example.test.", dns.TypeA, false), Client{})
	first.Answer[0].Header().Name = "mutated.test."
	second := server.Answer(t.Context(), question("www.example.test.", dns.TypeA, false), Client{})
	if second.Answer[0].Header().Name != "www.example.test." {
		t.Fatal("answer aliases publication")
	}
	generation := server.Generation()
	if err = server.Replace(zone, zone); err == nil || server.Generation() != generation {
		t.Fatal("failed replacement changed generation")
	}
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			for range 100 {
				if publishErr := server.Publish(zone); publishErr != nil {
					t.Error(publishErr)
				}
				reply := server.Answer(t.Context(), question("alias.example.test.", dns.TypeA, false), Client{})
				if len(reply.Answer) != 2 {
					t.Error("incoherent generation")
				}
			}
		})
	}
	workers.Wait()
	if server.Generation() != generation+800 {
		t.Fatal("publication lost an update")
	}
}

func TestFastPathDifferential(t *testing.T) {
	fast, zone, clock := fixtureServer(t, false)
	general := New(Config{Clock: clock, DisableFast: true, DisableLimits: true})
	if err := general.Publish(zone); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"www.example.test.", "WWW.Example.Test.", "ns.example.test.", "missing.example.test.", `\119ww.example.test.`} {
		for _, typeID := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeANY} {
			for _, edns := range []bool{false, true} {
				query := question(name, typeID, edns)
				query.CheckingDisabled = true
				packet, err := query.Pack()
				if err != nil {
					t.Fatal(err)
				}
				prefix := []byte{1, 2, 3}
				actual, err := fast.AppendReply(t.Context(), append([]byte(nil), prefix...), packet, Client{})
				if err != nil {
					t.Fatal(err)
				}
				want, err := general.AppendReply(t.Context(), append([]byte(nil), prefix...), packet, Client{})
				if err != nil || !bytes.Equal(actual, want) {
					t.Fatalf("differential %s/%d EDNS=%t: %x != %x (%v)", name, typeID, edns, actual, want, err)
				}
			}
		}
	}
	if fast.Stats().Fast == 0 {
		t.Fatal("fast path unused")
	}
}

func TestTruncationAndEDNS(t *testing.T) {
	server, zone, _ := fixtureServer(t, false)
	records := zone.Records()
	for i := range 12 {
		text := fmt.Sprintf("large 60 IN TXT \"%03d%s\"", i, strings.Repeat("x", 180))
		records = append(records, recordsFor(t, text)...)
	}
	large, err := Compile(ZoneConfig{Origin: zone.Origin(), Records: records})
	if err != nil {
		t.Fatal(err)
	}
	if err = server.Publish(large); err != nil {
		t.Fatal(err)
	}
	for _, tcp := range []bool{false, true} {
		request := question("large.example.test.", dns.TypeTXT, false)
		request.SetEdns0(600, false)
		packet, packErr := request.Pack()
		if packErr != nil {
			t.Fatal(packErr)
		}
		wire, replyErr := server.AppendReply(t.Context(), nil, packet, Client{Transport: map[bool]Transport{true: TCP}[tcp]})
		if replyErr != nil {
			t.Fatal(replyErr)
		}
		var reply dns.Msg
		if unpackErr := reply.Unpack(wire); unpackErr != nil {
			t.Fatal(unpackErr)
		}
		if tcp && (reply.Truncated || len(reply.Answer) != 12) || !tcp && (!reply.Truncated || len(reply.Answer) != 0 || len(wire) > 600) {
			t.Fatalf("TCP=%v %s", tcp, &reply)
		}
	}
	badVersion := question("www.example.test.", dns.TypeA, true)
	badVersion.IsEdns0().SetVersion(1)
	badReply := server.Answer(t.Context(), badVersion, Client{})
	if opt := badReply.IsEdns0(); badReply.Rcode != dns.RcodeBadVers || opt == nil || opt.Version() != 0 {
		t.Fatalf("BADVERS: %s", badReply)
	}
}

func TestDynamicECSAndLease(t *testing.T) {
	server, zone, clock := fixtureServer(t, true)
	var seen Query
	resolver := ResolverFunc(func(_ context.Context, query Query) (DynamicAnswer, error) {
		seen = query
		return DynamicAnswer{Records: recordsFor(t, "www 60 IN A 192.0.2.9"), Scope: 24, ValidUntil: query.Now.Add(9 * time.Second)}, nil
	})
	dynamic, err := Compile(ZoneConfig{Origin: zone.Origin(), Records: fixtureRecords(t), Signer: zone.signer, Dynamic: []DynamicRRSet{{Name: "www", Type: dns.TypeA, Resolver: resolver}}, ValidUntil: clock.Now().Add(5 * time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	if err = server.Publish(dynamic); err != nil {
		t.Fatal(err)
	}
	request := question("alias.example.test.", dns.TypeA, true)
	requestOPT := request.IsEdns0()
	if requestOPT == nil {
		t.Fatal("missing request OPT")
	}
	requestOPT.Option = []dns.EDNS0{&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 16, Address: net.IPv4(198, 51, 0, 0)}}
	reply := server.Answer(t.Context(), request, Client{Address: netip.MustParseAddr("192.0.2.80")})
	if reply.Rcode != dns.RcodeSuccess || seen.Subnet.String() != "198.51.0.0/16" || seen.Name != "www.example.test." {
		t.Fatalf("query=%+v reply=%s", seen, reply)
	}
	replyOPT := reply.IsEdns0()
	if replyOPT == nil || len(replyOPT.Option) == 0 {
		t.Fatal("missing ECS")
	}
	ecs := replyOPT.Option[0].(*dns.EDNS0_SUBNET)
	if ecs.SourceScope != 24 || ecs.SourceNetmask != 16 {
		t.Fatalf("ECS scope %+v", ecs)
	}
	for _, rr := range reply.Answer {
		if rr.Header().Ttl > 5 {
			t.Fatal("lease not respected")
		}
	}
	clock.Advance(5 * time.Second)
	expired := server.Answer(t.Context(), request, Client{})
	expiredOPT := expired.IsEdns0()
	if expired.Rcode != dns.RcodeServerFailure || expiredOPT == nil || len(expiredOPT.Option) != 2 {
		t.Fatalf("expected SERVFAIL with ECS and EDE: %s", expired)
	}
	ede, ok := expiredOPT.Option[1].(*dns.EDNS0_EDE)
	if !ok || ede.InfoCode != dns.ExtendedErrorCodeNotReady {
		t.Fatalf("unexpected EDE for expired publication: %s", expired)
	}
	requestOPT.Option = append(requestOPT.Option, requestOPT.Option[0])
	if response := server.Answer(t.Context(), request, Client{}); response.Rcode != dns.RcodeFormatError {
		t.Fatal("duplicate ECS accepted")
	}
}

func TestSourceLimitsAndMalformedPackets(t *testing.T) {
	_, zone, clock := fixtureServer(t, false)
	server := New(Config{Clock: clock, Limits: Limits{PerPrefix: 2, Prefixes: 2}})
	if err := server.Publish(zone); err != nil {
		t.Fatal(err)
	}
	packet, err := question("www.example.test.", dns.TypeA, false).Pack()
	if err != nil {
		t.Fatal(err)
	}
	client := Client{Address: netip.MustParseAddr("192.0.2.1")}
	for i := range 3 {
		_, replyErr := server.AppendReply(t.Context(), nil, packet, client)
		if (i < 2 && replyErr != nil) || (i == 2 && !errors.Is(replyErr, ErrLimited)) {
			t.Fatalf("query %d: %v", i, replyErr)
		}
	}
	clock.Advance(time.Second)
	if _, err = server.AppendReply(t.Context(), nil, packet, client); err != nil {
		t.Fatal(err)
	}
	malformed := slices.Clone(packet)
	binary.BigEndian.PutUint16(malformed[4:6], 2)
	if _, err = server.AppendReply(t.Context(), nil, malformed, client); !errors.Is(err, ErrPacket) {
		t.Fatal("invalid envelope accepted")
	}
	stats := server.Stats()
	if stats.Limited != (LimitStats{Source: 1}) || stats.Malformed != 1 || stats.Responses != 3 {
		t.Fatalf("stats %+v", stats)
	}
}

func TestZoneFileRoundTrip(t *testing.T) {
	records := fixtureRecords(t)
	records = append(records, recordsFor(t, "@ 60 IN TXT \"$INCLUDE is text\"")...)
	var buffer bytes.Buffer
	if err := WriteZone(&buffer, records); err != nil {
		t.Fatal(err)
	}
	again, err := ParseZone(&buffer, "example.test.", ImportLimits{})
	if err != nil || len(again) != len(records) {
		t.Fatal(err)
	}
	for _, input := range []string{"$INCLUDE file\n", "$GENERATE 1-100 x$ A 192.0.2.1\n", "outside.test. 60 IN A 192.0.2.1\n"} {
		if _, err = ParseZone(strings.NewReader(input), "example.test.", ImportLimits{}); err == nil {
			t.Fatal("unsafe/outside import accepted")
		}
	}
	if _, err = ParseZone(strings.NewReader("large"), "example.test.", ImportLimits{Bytes: 2}); err == nil {
		t.Fatal("size bound ignored")
	}
}
