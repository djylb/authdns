package authdns

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/djylb/authdns/dnssec"
	"github.com/djylb/authdns/transfer"
	"github.com/miekg/dns"
)

func TestSignedZoneTransferSnapshot(t *testing.T) {
	_, zone, _ := fixtureServer(t, true)
	image, err := zone.ExportSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := transfer.NewSnapshot(zone.Origin(), image.Records)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Serial() != zone.Serial() || len(snapshot.Records()) != len(image.Records) {
		t.Fatal("signed image changed during transfer preparation")
	}
}

func signedWireReply(tb testing.TB, server *Server, request *dns.Msg) *dns.Msg {
	tb.Helper()
	packet, err := request.Pack()
	if err != nil {
		tb.Fatal(err)
	}
	wire, err := server.AppendReply(tb.Context(), nil, packet, Client{Transport: TCP, Address: netip.MustParseAddr("192.0.2.80")})
	if err != nil {
		tb.Fatal(err)
	}
	var reply dns.Msg
	if err := reply.Unpack(wire); err != nil {
		tb.Fatal(err)
	}
	if !reply.Response || reply.Id != request.Id || reply.RecursionAvailable || reply.AuthenticatedData || reply.Truncated {
		tb.Fatalf("unexpected authority header: %s", &reply)
	}
	return &reply
}

func trustFixtureKeys(tb testing.TB, server *Server, zone *Zone, now time.Time) []*dns.DNSKEY {
	tb.Helper()
	reply := signedWireReply(tb, server, question(zone.Origin(), dns.TypeDNSKEY, true))
	if reply.Rcode != dns.RcodeSuccess || !reply.Authoritative {
		tb.Fatalf("DNSKEY response: %s", reply)
	}
	var records []dns.RR
	var keys []*dns.DNSKEY
	for _, rr := range reply.Answer {
		if key, ok := rr.(*dns.DNSKEY); ok {
			keys = append(keys, key)
			records = append(records, rr)
		}
	}
	delegation, err := zone.signer.(*dnssec.Signer).DS(dns.SHA256)
	if err != nil || len(keys) == 0 {
		tb.Fatalf("DS/DNSKEY: %v", err)
	}
	verified := false
	for _, rr := range reply.Answer {
		sig, isSignature := rr.(*dns.RRSIG)
		if !isSignature || sig.TypeCovered != dns.TypeDNSKEY {
			continue
		}
		for _, key := range keys {
			for _, parentDS := range delegation {
				candidate := key.ToDS(parentDS.DigestType)
				if candidate != nil && candidate.KeyTag == parentDS.KeyTag &&
					candidate.Algorithm == parentDS.Algorithm && candidate.Digest == parentDS.Digest &&
					sig.ValidityPeriod(now) && sig.Verify(key, records) == nil {
					verified = true
				}
			}
		}
	}
	if !verified {
		tb.Fatal("DNSKEY RRset did not validate against the configured parent DS trust fixture")
	}
	return keys
}

func verifySignedRecords(tb testing.TB, records []dns.RR, keys []*dns.DNSKEY, now time.Time, unsigned map[rrkey]bool) {
	tb.Helper()
	sets := make(map[rrkey][]dns.RR)
	signatures := make(map[rrkey][]*dns.RRSIG)
	for _, rr := range records {
		if sig, ok := rr.(*dns.RRSIG); ok {
			key := rrkey{name: dns.CanonicalName(sig.Hdr.Name), typeID: sig.TypeCovered}
			signatures[key] = append(signatures[key], sig)
			continue
		}
		if rr.Header().Rrtype == dns.TypeOPT {
			continue
		}
		key := rrkey{name: dns.CanonicalName(rr.Header().Name), typeID: rr.Header().Rrtype}
		sets[key] = append(sets[key], rr)
	}
	for id, set := range sets {
		if unsigned[id] {
			if len(signatures[id]) != 0 {
				tb.Fatalf("signed delegation, glue or synthesized CNAME: %s/%d", id.name, id.typeID)
			}
			continue
		}
		verified := false
		for _, sig := range signatures[id] {
			for _, key := range keys {
				if sig.ValidityPeriod(now) && sig.Verify(key, set) == nil {
					verified = true
				}
			}
		}
		if !verified {
			tb.Fatalf("unsigned or invalid RRset %s/%d: %v", id.name, id.typeID, set)
		}
	}
	for id := range signatures {
		if len(sets[id]) == 0 {
			tb.Fatalf("signature has no corresponding RRset: %s/%d", id.name, id.typeID)
		}
	}
}

func sectionRecords(reply *dns.Msg) []dns.RR {
	result := slices.Clone(reply.Answer)
	result = append(result, reply.Ns...)
	return append(result, reply.Extra...)
}

func findNSEC(records []dns.RR, name string) *dns.NSEC {
	for _, rr := range records {
		if nsec, ok := rr.(*dns.NSEC); ok && strings.EqualFold(nsec.Hdr.Name, name) {
			return nsec
		}
	}
	return nil
}

func dnsOrderASCII(a, b string) int {
	left, right := dns.SplitDomainName(strings.ToLower(a)), dns.SplitDomainName(strings.ToLower(b))
	for i, j := len(left)-1, len(right)-1; i >= 0 && j >= 0; i, j = i-1, j-1 {
		if compare := strings.Compare(left[i], right[j]); compare != 0 {
			return compare
		}
	}
	if len(left) < len(right) {
		return -1
	}
	if len(left) > len(right) {
		return 1
	}
	return 0
}

func provesNameAbsent(records []dns.RR, name string) bool {
	for _, rr := range records {
		nsec, ok := rr.(*dns.NSEC)
		if !ok {
			continue
		}
		ownerToName := dnsOrderASCII(nsec.Hdr.Name, name)
		nameToNext := dnsOrderASCII(name, nsec.NextDomain)
		ownerToNext := dnsOrderASCII(nsec.Hdr.Name, nsec.NextDomain)
		if ownerToNext < 0 && ownerToName < 0 && nameToNext < 0 ||
			ownerToNext >= 0 && (ownerToName < 0 || nameToNext < 0) {
			return true
		}
	}
	return false
}

func TestDNSSECWirePositiveWildcardAndAliases(t *testing.T) {
	server, zone, clock := fixtureServer(t, true)
	keys := trustFixtureKeys(t, server, zone, clock.Now())
	for _, test := range []struct {
		name      string
		wildcard  bool
		wantAlias bool
	}{
		{"www.example.test.", false, false},
		{"WWW.Example.Test.", false, false},
		{"alias.example.test.", false, true},
		{"a.b.wild.example.test.", true, false},
		{"a.wcname.example.test.", true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			reply := signedWireReply(t, server, question(test.name, dns.TypeA, true))
			if reply.Rcode != dns.RcodeSuccess || !reply.Authoritative || len(reply.Answer) < 2 {
				t.Fatalf("positive response: %s", reply)
			}
			verifySignedRecords(t, sectionRecords(reply), keys, clock.Now(), nil)
			if test.wantAlias && reply.Answer[0].Header().Rrtype != dns.TypeCNAME {
				t.Fatal("missing CNAME")
			}
			if test.wildcard {
				if !provesNameAbsent(reply.Ns, test.name) {
					t.Fatalf("wildcard lacks no-exact-match proof: %s", reply)
				}
				if sig := reply.Answer[1].(*dns.RRSIG); sig.Labels != 3 {
					t.Fatalf("wildcard source labels: %s", sig)
				}
			}
		})
	}
}

func TestDNSSECWireNegativeProofs(t *testing.T) {
	server, zone, clock := fixtureServer(t, true)
	keys := trustFixtureKeys(t, server, zone, clock.Now())
	for _, test := range []struct {
		name       string
		kind       uint16
		code       int
		proofOwner string
		wildAbsent string
	}{
		{"missing.example.test.", dns.TypeA, dns.RcodeNameError, "", "*.example.test."},
		{"x.empty.wild.example.test.", dns.TypeA, dns.RcodeNameError, "", "*.empty.wild.example.test."},
		{"empty.wild.example.test.", dns.TypeA, dns.RcodeSuccess, "", ""},
		{"present.wild.example.test.", dns.TypeA, dns.RcodeSuccess, "present.wild.example.test.", ""},
		{"a.wild.example.test.", dns.TypeAAAA, dns.RcodeSuccess, "*.wild.example.test.", ""},
		{"child.example.test.", dns.TypeDS, dns.RcodeSuccess, "child.example.test.", ""},
	} {
		t.Run(test.name+"/"+strconv.Itoa(int(test.kind)), func(t *testing.T) {
			reply := signedWireReply(t, server, question(test.name, test.kind, true))
			if reply.Rcode != test.code || !reply.Authoritative || len(reply.Answer) != 0 {
				t.Fatalf("negative response: %s", reply)
			}
			verifySignedRecords(t, sectionRecords(reply), keys, clock.Now(), nil)
			if test.code == dns.RcodeSuccess && test.proofOwner == "" && !provesNameAbsent(reply.Ns, test.name) {
				t.Fatal(reply)
			}
			if test.proofOwner != "" {
				proof := findNSEC(reply.Ns, test.proofOwner)
				if proof == nil || slices.Contains(proof.TypeBitMap, test.kind) || slices.Contains(proof.TypeBitMap, dns.TypeCNAME) {
					t.Fatalf("missing type absence bitmap: %s", reply)
				}
			}
			if test.wildAbsent != "" && (!provesNameAbsent(reply.Ns, test.name) || !provesNameAbsent(reply.Ns, test.wildAbsent)) {
				t.Fatalf("incomplete NXDOMAIN proof: %s", reply)
			}
			if test.proofOwner == "*.wild.example.test." && !provesNameAbsent(reply.Ns, test.name) {
				t.Fatalf("wildcard NODATA lacks name absence proof: %s", reply)
			}
		})
	}
}

func TestDNSSECWireInsecureReferral(t *testing.T) {
	server, zone, clock := fixtureServer(t, true)
	keys := trustFixtureKeys(t, server, zone, clock.Now())
	reply := signedWireReply(t, server, question("x.child.example.test.", dns.TypeA, true))
	if reply.Rcode != dns.RcodeSuccess || reply.Authoritative || len(reply.Answer) != 0 {
		t.Fatalf("referral: %s", reply)
	}
	proof := findNSEC(reply.Ns, "child.example.test.")
	if proof == nil || slices.Contains(proof.TypeBitMap, dns.TypeDS) || !slices.Contains(proof.TypeBitMap, dns.TypeNS) {
		t.Fatalf("insecure delegation proof: %s", reply)
	}
	verifySignedRecords(t, sectionRecords(reply), keys, clock.Now(), map[rrkey]bool{
		{name: "child.example.test.", typeID: dns.TypeNS}:   true,
		{name: "ns.child.example.test.", typeID: dns.TypeA}: true,
	})
}

func TestDNSSECWireDirectMetadata(t *testing.T) {
	server, zone, clock := fixtureServer(t, true)
	keys := trustFixtureKeys(t, server, zone, clock.Now())
	for _, name := range []string{"www.example.test.", "alias.example.test."} {
		for _, do := range []bool{false, true} {
			t.Run(name+"/"+strconv.FormatBool(do), func(t *testing.T) {
				nsecReply := signedWireReply(t, server, question(name, dns.TypeNSEC, do))
				if nsecReply.Rcode != dns.RcodeSuccess || !nsecReply.Authoritative ||
					len(nsecReply.Answer) == 0 || findNSEC(nsecReply.Answer, name) == nil {
					t.Fatalf("direct NSEC query: %s", nsecReply)
				}
				if do {
					verifySignedRecords(t, sectionRecords(nsecReply), keys, clock.Now(), nil)
				} else if len(nsecReply.Answer) != 1 {
					t.Fatalf("DO-clear NSEC adds unsolicited signatures: %s", nsecReply)
				}
				sigReply := signedWireReply(t, server, question(name, dns.TypeRRSIG, do))
				if sigReply.Rcode != dns.RcodeSuccess || !sigReply.Authoritative || len(sigReply.Answer) == 0 {
					t.Fatalf("direct RRSIG query: %s", sigReply)
				}
				for _, rr := range sigReply.Answer {
					sig, ok := rr.(*dns.RRSIG)
					if !ok || !strings.EqualFold(rr.Header().Name, name) {
						t.Fatalf("RRSIG query followed alias: %s", sigReply)
					}
					set := zone.nodes[name][sig.TypeCovered]
					valid := false
					for _, key := range keys {
						valid = valid || sig.Verify(key, set) == nil
					}
					if !valid {
						t.Fatalf("direct signature does not verify: %s", sig)
					}
				}
			})
		}
	}
}

func TestDNSSECWireDNAME(t *testing.T) {
	server, zone, clock := fixtureServer(t, true)
	keys := trustFixtureKeys(t, server, zone, clock.Now())
	reply := signedWireReply(t, server, question("x.redirect.example.test.", dns.TypeA, true))
	if reply.Rcode != dns.RcodeSuccess || !reply.Authoritative || len(reply.Answer) != 3 {
		t.Fatalf("DNAME response: %s", reply)
	}
	alias, ok := reply.Answer[2].(*dns.CNAME)
	if !ok || alias.Target != "x.target.example.net." || alias.Hdr.Ttl != 60 {
		t.Fatalf("synthesized alias: %s", reply)
	}
	verifySignedRecords(t, sectionRecords(reply), keys, clock.Now(), map[rrkey]bool{
		{name: "x.redirect.example.test.", typeID: dns.TypeCNAME}: true,
	})
}

func TestDNSSECDynamicFailureAndSignedDefault(t *testing.T) {
	server, zone, clock := fixtureServer(t, true)
	keys := trustFixtureKeys(t, server, zone, clock.Now())
	available := false
	resolver := ResolverFunc(func(_ context.Context, query Query) (DynamicAnswer, error) {
		if !available {
			return DynamicAnswer{}, ErrUnavailable
		}
		return DynamicAnswer{Records: recordsFor(t, "www 60 IN A 192.0.2.99"), ValidUntil: query.Now.Add(9 * time.Second)}, nil
	})
	dynamic, err := Compile(ZoneConfig{
		Origin: zone.Origin(), Records: fixtureRecords(t), Signer: zone.signer,
		Dynamic:    []DynamicRRSet{{Name: "www", Type: dns.TypeA, Resolver: resolver}},
		ValidUntil: clock.Now().Add(5 * time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	if publishErr := server.Publish(dynamic); publishErr != nil {
		t.Fatal(publishErr)
	}
	failed := signedWireReply(t, server, question("www.example.test.", dns.TypeA, true))
	if failed.Rcode != dns.RcodeServerFailure || len(failed.Answer) != 0 || len(failed.Ns) != 0 {
		t.Fatalf("unavailable data became authenticated absence: %s", failed)
	}
	available = true
	reply := signedWireReply(t, server, question("www.example.test.", dns.TypeA, true))
	if reply.Rcode != dns.RcodeSuccess || !reply.Authoritative || len(reply.Answer) != 2 {
		t.Fatalf("dynamic response: %s", reply)
	}
	verifySignedRecords(t, sectionRecords(reply), keys, clock.Now(), nil)
	if rr := reply.Answer[0].(*dns.A); rr.A.String() != "192.0.2.99" || rr.Hdr.Ttl != 5 {
		t.Fatalf("dynamic address/lease: %s", rr)
	}
	exported, err := dynamic.ExportRecords()
	if err != nil {
		t.Fatal(err)
	}
	foundDefault := false
	for _, rr := range exported {
		if address, ok := rr.(*dns.A); ok && address.Hdr.Name == "www.example.test." {
			foundDefault = address.A.String() == "192.0.2.2"
		}
	}
	if !foundDefault {
		t.Fatal("dynamic answer leaked into default transfer view")
	}
	verifySignedRecords(t, exported, keys, clock.Now(), map[rrkey]bool{
		{name: "child.example.test.", typeID: dns.TypeNS}:   true,
		{name: "ns.child.example.test.", typeID: dns.TypeA}: true,
	})
}
