package dnssec

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

func testSigner(tb testing.TB, algorithm uint8, cache int) (*Signer, Key, *timeshim.Fake) {
	tb.Helper()
	key, err := Generate("example.", algorithm, 3600)
	if err != nil {
		tb.Fatal(err)
	}
	clock := timeshim.NewFake(time.Date(2026, time.December, 22, 0, 0, 0, 0, time.UTC))
	signer, err := New(Config{Keys: []Key{key}, Clock: clock, CacheEntries: cache})
	if err != nil {
		tb.Fatal(err)
	}
	return signer, key, clock
}

func parseRecords(tb testing.TB, lines ...string) []dns.RR {
	tb.Helper()
	records := make([]dns.RR, 0, len(lines))
	for _, line := range lines {
		rr, err := dns.NewRR(line)
		if err != nil {
			tb.Fatal(err)
		}
		records = append(records, rr)
	}
	return records
}

func baseRecords(tb testing.TB) []dns.RR {
	tb.Helper()
	return parseRecords(tb,
		"example. 300 IN SOA ns.example. hostmaster.example. 1 3600 600 86400 30",
		"example. 300 IN NS ns.example.",
		"ns.example. 300 IN A 192.0.2.53",
		"www.example. 60 IN A 192.0.2.1",
		"www.example. 60 IN A 192.0.2.2",
		"leaf.empty.example. 60 IN TXT \"present\"",
		"*.wild.example. 60 IN A 192.0.2.3",
		"child.example. 300 IN NS ns.child.example.",
		"ns.child.example. 300 IN A 192.0.2.54",
	)
}

func TestSignatureAlgorithmsAndDS(t *testing.T) {
	for _, algorithm := range []uint8{dns.ED25519, dns.ECDSAP256SHA256} {
		t.Run(strconv.FormatUint(uint64(algorithm), 10), func(t *testing.T) {
			signer, key, clock := testSigner(t, algorithm, 2)
			rrset := parseRecords(t, "WWW.example. 60 IN A 192.0.2.1", "WWW.example. 60 IN A 192.0.2.2")
			signatures, err := signer.Sign(rrset)
			if err != nil || len(signatures) != 1 {
				t.Fatalf("sign: %v, %v", signatures, err)
			}
			sig := signatures[0].(*dns.RRSIG)
			if err := sig.Verify(&key.DNSKEY, rrset); err != nil {
				t.Fatal(err)
			}
			if !sig.ValidityPeriod(clock.Now()) || sig.OrigTtl != 60 || sig.Hdr.Name != "WWW.example." {
				t.Fatalf("signature metadata: %+v", sig)
			}
			for _, digest := range []uint8{dns.SHA256, dns.SHA384} {
				ds, dsErr := signer.DS(digest)
				if dsErr != nil || len(ds) != 1 || ds[0].String() != key.DNSKEY.ToDS(digest).String() {
					t.Fatalf("DS: %v, %v", ds, dsErr)
				}
			}
			if _, err := signer.DS(dns.SHA1); !errors.Is(err, ErrConfig) {
				t.Fatalf("legacy digest: %v", err)
			}
		})
	}
}

func TestWildcardSignature(t *testing.T) {
	signer, key, _ := testSigner(t, dns.ED25519, 4)
	rrset := parseRecords(t, "a.b.wild.example. 60 IN A 192.0.2.3")
	signatures, err := signer.SignAtOwner(rrset, "*.wild.example.")
	if err != nil {
		t.Fatal(err)
	}
	sig := signatures[0].(*dns.RRSIG)
	if sig.Labels != 2 || sig.Hdr.Name != "a.b.wild.example." {
		t.Fatalf("wildcard labels: %s", sig)
	}
	if err := sig.Verify(&key.DNSKEY, rrset); err != nil {
		t.Fatal(err)
	}
	if _, err := signer.SignAtOwner(rrset, "*.outside."); !errors.Is(err, ErrRRset) {
		t.Fatalf("out of zone wildcard: %v", err)
	}
}

func TestEscapedOwnerForms(t *testing.T) {
	signer, key, _ := testSigner(t, dns.ED25519, 4)
	for _, name := range []string{"\\065.example.", "*ordinary.example.", "\\001.example."} {
		rrset := parseRecords(t, name+" 60 IN A 192.0.2.3")
		signatures, err := signer.Sign(rrset)
		if err != nil {
			t.Fatal(err)
		}
		sig := signatures[0].(*dns.RRSIG)
		if sig.Labels != 2 {
			t.Fatalf("ordinary owner lost label: %s", sig)
		}
		message := &dns.Msg{Answer: append(slices.Clone(rrset), sig)}
		wire, packErr := message.Pack()
		if packErr != nil {
			t.Fatal(packErr)
		}
		var decoded dns.Msg
		if unpackErr := decoded.Unpack(wire); unpackErr != nil {
			t.Fatal(unpackErr)
		}
		decodedSig := decoded.Answer[1].(*dns.RRSIG)
		if verifyErr := decodedSig.Verify(&key.DNSKEY, decoded.Answer[:1]); verifyErr != nil {
			t.Fatalf("owner %q: %v", name, verifyErr)
		}
	}
}

func TestEscapedTargetName(t *testing.T) {
	signer, key, _ := testSigner(t, dns.ED25519, 4)
	rrset := parseRecords(t, "www.example. 60 IN CNAME \\065.example.")
	signatures, err := signer.Sign(rrset)
	if err != nil {
		t.Fatal(err)
	}
	message := &dns.Msg{Answer: append(slices.Clone(rrset), signatures...)}
	wire, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	var decoded dns.Msg
	if err := decoded.Unpack(wire); err != nil {
		t.Fatal(err)
	}
	if verifyErr := decoded.Answer[1].(*dns.RRSIG).Verify(&key.DNSKEY, decoded.Answer[:1]); verifyErr != nil {
		t.Fatal(verifyErr)
	}
}

func TestCacheRefreshAndOwnership(t *testing.T) {
	signer, key, clock := testSigner(t, dns.ED25519, 2)
	rrset := parseRecords(t, "www.example. 60 IN A 192.0.2.1")
	first, err := signer.Sign(rrset)
	if err != nil {
		t.Fatal(err)
	}
	original := first[0].String()
	first[0].(*dns.RRSIG).Signature = "modified"
	second, err := signer.Sign(rrset)
	if err != nil || second[0].String() != original {
		t.Fatalf("cache alias: %v, %v", second, err)
	}
	if verifyErr := second[0].(*dns.RRSIG).Verify(&key.DNSKEY, rrset); verifyErr != nil {
		t.Fatal(verifyErr)
	}
	clock.Advance(23 * time.Hour)
	third, err := signer.Sign(rrset)
	if err != nil || third[0].String() == original {
		t.Fatalf("signature not refreshed: %v, %v", third, err)
	}
	for i := range 8 {
		_, err := signer.Sign(parseRecords(t, fmt.Sprintf("n%d.example. 60 IN A 192.0.2.1", i)))
		if err != nil {
			t.Fatal(err)
		}
	}
	stats := signer.Stats()
	if stats.Entries != 2 || stats.Hits != 1 || stats.Misses != 10 {
		t.Fatalf("cache stats: %+v", stats)
	}
	keys := signer.DNSKEYs()
	keys[0].(*dns.DNSKEY).PublicKey = "modified"
	if signer.DNSKEYs()[0].(*dns.DNSKEY).PublicKey == "modified" {
		t.Fatal("DNSKEY alias")
	}
}

func TestConcurrentSigning(t *testing.T) {
	signer, key, _ := testSigner(t, dns.ED25519, 8)
	rrset := parseRecords(t, "www.example. 60 IN A 192.0.2.1")
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			for range 20 {
				signatures, err := signer.Sign(rrset)
				if err != nil {
					t.Error(err)
					return
				}
				if err := signatures[0].(*dns.RRSIG).Verify(&key.DNSKEY, rrset); err != nil {
					t.Error(err)
				}
			}
		})
	}
	workers.Wait()
}

func TestKeyRotation(t *testing.T) {
	_, old, clock := testSigner(t, dns.ED25519, 8)
	next, err := Generate("example.", dns.ED25519, 3600)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := PlanRotation(clock.Now(), 3600, 86400, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	next.PublishAt, next.ActivateAt = plan.PublishNewAt, plan.ActivateNewAfter
	old.RetireAt, old.RemoveAt = plan.RetireOldAfter, plan.RemoveOldAfter
	if _, configErr := New(Config{Keys: []Key{old, next}, Clock: clock}); !errors.Is(configErr, ErrKey) {
		t.Fatalf("missing parent confirmation: %v", configErr)
	}
	old.ParentDSConfirmed = true
	signer, err := New(Config{Keys: []Key{old, next}, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	rrset := parseRecords(t, "www.example. 60 IN A 192.0.2.1")
	assertCount := func(want int) {
		t.Helper()
		signatures, signErr := signer.Sign(rrset)
		if signErr != nil || len(signatures) != want {
			t.Fatalf("signatures count=%d want=%d err=%v", len(signatures), want, signErr)
		}
	}
	if len(signer.DNSKEYs()) != 2 {
		t.Fatal("replacement is not prepublished")
	}
	assertCount(1)
	clock.AdvanceTo(plan.ActivateNewAfter)
	assertCount(2)
	clock.AdvanceTo(plan.RetireOldAfter)
	assertCount(1)
	clock.AdvanceTo(plan.RemoveOldAfter)
	assertCount(1)
	if len(signer.DNSKEYs()) != 2 {
		t.Fatal("published key set changed without snapshot publication")
	}
	rebuilt, err := New(Config{Keys: []Key{old, next}, Clock: clock})
	if err != nil || len(rebuilt.DNSKEYs()) != 1 {
		t.Fatalf("safe removal: %v", err)
	}
}

func TestKeyValidationAndRoles(t *testing.T) {
	_, combined, clock := testSigner(t, dns.ED25519, 8)
	keySigning := combined
	keySigning.Role = KeySigning
	zoneSigning, err := Generate("example.", dns.ED25519, 3600)
	if err != nil {
		t.Fatal(err)
	}
	zoneSigning.Role, zoneSigning.DNSKEY.Flags = ZoneSigning, 256
	signer, err := New(Config{Keys: []Key{keySigning, zoneSigning}, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := signer.Sign(signer.DNSKEYs())
	if err != nil || len(keys) != 1 || keys[0].(*dns.RRSIG).KeyTag != keySigning.DNSKEY.KeyTag() {
		t.Fatalf("KSK selection: %v, %v", keys, err)
	}
	data, err := signer.Sign(parseRecords(t, "www.example. 60 IN A 192.0.2.1"))
	if err != nil || len(data) != 1 || data[0].(*dns.RRSIG).KeyTag != zoneSigning.DNSKEY.KeyTag() {
		t.Fatalf("ZSK selection: %v, %v", data, err)
	}
	for _, mutate := range []func(*Key){
		func(k *Key) { k.Private = nil },
		func(k *Key) { k.DNSKEY.Flags = 0 },
		func(k *Key) { k.PublishAt = clock.Now().Add(time.Hour) },
		func(k *Key) { k.Private = zoneSigning.Private },
		func(k *Key) { k.PublishAt = clock.Now(); k.ActivateAt = clock.Now().Add(time.Second) },
	} {
		key := combined
		mutate(&key)
		if _, err := New(Config{Keys: []Key{key}, Clock: clock}); err == nil {
			t.Fatal("invalid key accepted")
		}
	}
}

func TestSerialTimeRollover(t *testing.T) {
	_, key, _ := testSigner(t, dns.ED25519, 8)
	clock := timeshim.NewFake(time.Unix(1<<32-3600, 0))
	signer, err := New(Config{Keys: []Key{key}, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	rrset := parseRecords(t, "www.example. 60 IN A 192.0.2.1")
	signatures, err := signer.Sign(rrset)
	if err != nil {
		t.Fatal(err)
	}
	sig := signatures[0].(*dns.RRSIG)
	span := sig.Expiration - sig.Inception
	since := dnsTime(clock.Now()) - sig.Inception
	if sig.Expiration >= sig.Inception || span != uint32((24*time.Hour+5*time.Minute)/time.Second) || since > span {
		t.Fatalf("serial rollover validity: %+v", sig)
	}
	if err := sig.Verify(&key.DNSKEY, rrset); err != nil {
		t.Fatal(err)
	}
}

func TestNSECChainAndDenials(t *testing.T) {
	signer, key, _ := testSigner(t, dns.ED25519, 8)
	records := append(baseRecords(t), signer.DNSKEYs()...)
	zone, err := Prepare(records[0].Header().Name, records, NSEC)
	if err != nil {
		t.Fatal(err)
	}
	chain := zone.DenialRecords()
	if len(chain) != 6 {
		t.Fatalf("chain entries: %d", len(chain))
	}
	for i, rr := range chain {
		nsec := rr.(*dns.NSEC)
		if nsec.NextDomain != chain[(i+1)%len(chain)].Header().Name || nsec.Hdr.Ttl != 30 {
			t.Fatalf("chain %d: %s", i, nsec)
		}
		if nsec.Hdr.Name == "ns.child.example." {
			t.Fatal("glue included in authoritative chain")
		}
		sigs, signErr := signer.Sign([]dns.RR{rr})
		if signErr != nil {
			t.Fatal(signErr)
		}
		if err := sigs[0].(*dns.RRSIG).Verify(&key.DNSKEY, []dns.RR{rr}); err != nil {
			t.Fatal(err)
		}
	}
	for _, test := range []struct {
		name  string
		kind  uint16
		proof bool
	}{
		{"absent.example.", dns.TypeA, true},
		{"www.example.", dns.TypeAAAA, true},
		{"www.example.", dns.TypeA, false},
		{"empty.example.", dns.TypeA, true},
		{"deep.wild.example.", dns.TypeAAAA, true},
		{"deep.wild.example.", dns.TypeA, false},
		{"child.example.", dns.TypeDS, true},
		{"child.example.", dns.TypeA, false},
		{"missing.child.example.", dns.TypeA, false},
		{"outside.", dns.TypeA, false},
	} {
		proof := zone.Denial(test.name, test.kind)
		if (len(proof) != 0) != test.proof {
			t.Errorf("denial %s %d: %v", test.name, test.kind, proof)
		}
	}
	proof := zone.ProofWildcard("a.b.wild.example.", "*.wild.example.")
	if len(proof) == 0 || len(zone.ProofWildcard("leaf.empty.example.", "*.wild.example.")) != 0 {
		t.Fatal("wildcard proof selection")
	}
	proof[0].(*dns.NSEC).NextDomain = "changed."
	if zone.ProofWildcard("a.b.wild.example.", "*.wild.example.")[0].(*dns.NSEC).NextDomain == "changed." {
		t.Fatal("proof aliases zone")
	}
}

func TestCanonicalOrdering(t *testing.T) {
	records := parseRecords(t,
		"example. 300 IN SOA ns.example. hostmaster.example. 1 3600 600 86400 30",
		"example. 300 IN NS ns.example.",
		"a.example. 60 IN TXT \"a\"",
		"yljkjljk.a.example. 60 IN TXT \"a\"",
		"Z.a.example. 60 IN TXT \"a\"",
		"zABC.a.example. 60 IN TXT \"a\"",
		"z.example. 60 IN TXT \"a\"",
		"\\001.z.example. 60 IN TXT \"a\"",
		"*.z.example. 60 IN TXT \"a\"",
		"\\200.z.example. 60 IN TXT \"a\"",
	)
	zone, err := Prepare(records[0].Header().Name, records, NSEC)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"example.", "a.example.", "yljkjljk.a.example.", "z.a.example.", "zabc.a.example.",
		"z.example.", "\\001.z.example.", "*.z.example.", "\\200.z.example."}
	got := make([]string, 0)
	for _, rr := range zone.DenialRecords() {
		got = append(got, rr.Header().Name)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("RFC 4034 canonical order\ngot: %v\nwant:%v", got, want)
	}
}

func TestSignedDefaultExport(t *testing.T) {
	signer, key, _ := testSigner(t, dns.ED25519, 32)
	zone, err := Prepare(key.DNSKEY.Hdr.Name, append(baseRecords(t), signer.DNSKEYs()...), NSEC)
	if err != nil {
		t.Fatal(err)
	}
	records, err := zone.Export(signer)
	if err != nil {
		t.Fatal(err)
	}
	sets := make(map[rrsetID][]dns.RR)
	signatures := make([]*dns.RRSIG, 0)
	for _, rr := range records {
		if sig, ok := rr.(*dns.RRSIG); ok {
			signatures = append(signatures, sig)
		} else {
			id := rrsetID{name: rr.Header().Name, kind: rr.Header().Rrtype}
			sets[id] = append(sets[id], rr)
		}
	}
	for _, sig := range signatures {
		if (sig.Hdr.Name == "child.example." && sig.TypeCovered == dns.TypeNS) ||
			sig.Hdr.Name == "ns.child.example." {
			t.Fatalf("signed delegation NS or glue: %s", sig)
		}
		if verifyErr := sig.Verify(&key.DNSKEY, sets[rrsetID{name: sig.Hdr.Name, kind: sig.TypeCovered}]); verifyErr != nil {
			t.Fatal(verifyErr)
		}
	}
	missingKey, err := Prepare(key.DNSKEY.Hdr.Name, baseRecords(t), NSEC)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := missingKey.Export(signer); !errors.Is(err, ErrKey) {
		t.Fatalf("missing published DNSKEY: %v", err)
	}
}

func TestExportRefreshDeadline(t *testing.T) {
	signer, key, clock := testSigner(t, dns.ED25519, 64)
	zone, err := Prepare(key.DNSKEY.Hdr.Name, append(baseRecords(t), signer.DNSKEYs()...), NSEC)
	if err != nil {
		t.Fatal(err)
	}
	first, err := zone.ExportSnapshot(signer)
	if err != nil {
		t.Fatal(err)
	}
	if !first.RefreshAt.Equal(clock.Now().Add(23 * time.Hour)) {
		t.Fatalf("initial refresh deadline: %s", first.RefreshAt)
	}
	clock.Advance(22 * time.Hour)
	cached, err := zone.ExportSnapshot(signer)
	if err != nil {
		t.Fatal(err)
	}
	if !cached.RefreshAt.Equal(first.RefreshAt) {
		t.Fatalf("cache use postponed required refresh: %s", cached.RefreshAt)
	}
	clock.Advance(time.Hour)
	refreshed, err := zone.ExportSnapshot(signer)
	if err != nil {
		t.Fatal(err)
	}
	if !refreshed.RefreshAt.Equal(clock.Now().Add(23 * time.Hour)) {
		t.Fatalf("signature refresh deadline: %s", refreshed.RefreshAt)
	}
}

func TestInvalidRRsets(t *testing.T) {
	signer, _, _ := testSigner(t, dns.ED25519, 8)
	for _, set := range [][]dns.RR{
		nil, {nil},
		parseRecords(t, "outside. 60 IN A 192.0.2.1"),
		parseRecords(t, "a.example. 60 IN A 192.0.2.1", "b.example. 60 IN A 192.0.2.2"),
		parseRecords(t, "a.example. 60 IN A 192.0.2.1", "a.example. 61 IN A 192.0.2.2"),
		parseRecords(t, "a.example. 60 IN A 192.0.2.1", "a.example. 60 IN TXT \"x\""),
	} {
		if _, err := signer.Sign(set); !errors.Is(err, ErrRRset) {
			t.Fatalf("invalid RRset: %v", err)
		}
	}
}

func FuzzCanonicalName(f *testing.F) {
	for _, seed := range []string{"example.", "a.example.", "*.example.", "\\065.example.", "\\000.example.", "."} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		name, err := canonicalName(input)
		if err != nil {
			return
		}
		again, err := canonicalName(name)
		if err != nil || name != again {
			t.Fatalf("canonicalization not idempotent: %q -> %q: %v", name, again, err)
		}
		labels, err := wireLabels(name, nil, nil)
		if err != nil || compareLabels(labels, labels) != 0 {
			t.Fatalf("canonical labels: %v", err)
		}
	})
}

func BenchmarkSignCacheHit(b *testing.B) {
	signer, _, _ := testSigner(b, dns.ED25519, 16)
	rrset := parseRecords(b, "www.example. 60 IN A 192.0.2.1", "www.example. 60 IN A 192.0.2.2")
	if _, err := signer.Sign(rrset); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := signer.Sign(rrset); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSignUncached(b *testing.B) {
	signer, _, _ := testSigner(b, dns.ED25519, -1)
	rrset := parseRecords(b, "www.example. 60 IN A 192.0.2.1")
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := signer.Sign(rrset); err != nil {
			b.Fatal(err)
		}
	}
}

func TestWireTimePrecision(t *testing.T) {
	_, key, clock := testSigner(t, dns.ED25519, 8)
	cfg := Config{Clock: clock, Keys: []Key{key}, Validity: 600 * time.Millisecond, RefreshBefore: 100 * time.Millisecond}
	if _, err := New(cfg); err == nil {
		t.Error("subsecond validity")
	}
	cfg.Validity = 2 * time.Second
	clock.Advance(999 * time.Millisecond)
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	sigs, err := s.Sign(s.DNSKEYs())
	if err != nil {
		t.Fatal(err)
	}
	at, err := s.RefreshAt(sigs)
	if err != nil || !at.Equal(clock.Now().Truncate(time.Second).Add(cfg.Validity-cfg.RefreshBefore)) {
		t.Error(at, err)
	}
}

func TestOptOutEncloser(t *testing.T) {
	records := baseRecords(t)
	origin := records[0].Header().Name
	var empty string
	for i, rr := range records {
		if v, ok := rr.(*dns.TXT); ok {
			empty = parentName(v.Hdr.Name)
			records[i] = &dns.NS{Hdr: dns.RR_Header{Name: v.Hdr.Name, Rrtype: dns.TypeNS, Class: dns.ClassINET}, Ns: records[0].(*dns.SOA).Ns}
		}
	}
	z, err := Prepare(origin, records, NSEC3OptOut)
	if err != nil {
		t.Fatal(err)
	}
	// Import a chain that omits an empty nonterminal derived solely from
	// an insecure delegation, as allowed by RFC 5155 section 7.1.
	proofs := slices.DeleteFunc(z.DenialRecords(), func(rr dns.RR) bool {
		n, ok := rr.(*dns.NSEC3)
		return ok && n.Match(empty)
	})
	for i, rr := range proofs[1:] {
		rr.(*dns.NSEC3).NextDomain = strings.ToUpper(dns.SplitDomainName(proofs[1+(i+1)%(len(proofs)-1)].Header().Name)[0])
	}
	z, err = ImportDenial(origin, records, proofs)
	if err != nil {
		t.Fatal(err)
	}
	if len(z.ProofNoData(empty, dns.TypeDS)) == 0 {
		t.Fatal("missing opt-out DS proof")
	}
	got := z.Denial("missing."+empty, dns.TypeA)
	for _, name := range []string{origin, empty, "*." + origin} {
		if !slices.ContainsFunc(got, func(rr dns.RR) bool {
			n := rr.(*dns.NSEC3)
			if name == origin {
				return n.Match(name)
			}
			return n.Cover(name)
		}) {
			t.Error("missing proof", name, got)
		}
	}
}

func TestWildcardNextCloser(t *testing.T) {
	records := baseRecords(t)
	z, err := Prepare(records[0].Header().Name, records, NSEC3)
	if err != nil {
		t.Fatal(err)
	}
	for _, rr := range records {
		wild := rr.Header().Name
		if strings.HasPrefix(wild, "*.") {
			next := "next." + parentName(wild)
			proof := z.ProofWildcard("query."+next, wild)
			if len(proof) != 1 || !proof[0].(*dns.NSEC3).Cover(next) {
				t.Fatal(proof)
			}
		}
	}
}
