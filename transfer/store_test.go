package transfer

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func testRecords(t *testing.T, serial uint32, count int) []dns.RR {
	t.Helper()
	texts := []string{
		fmt.Sprintf("example.test. 300 IN SOA ns.example.test. hostmaster.example.test. %d 3600 600 86400 30", serial),
		"example.test. 300 IN NS ns.example.test.",
		"ns.example.test. 300 IN A 192.0.2.53",
	}
	for i := range count {
		texts = append(texts, fmt.Sprintf("host%d.example.test. 60 IN A 192.0.2.%d", i, i%200+1))
	}
	records := make([]dns.RR, 0, len(texts))
	for _, text := range texts {
		rr, err := dns.NewRR(text)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, rr)
	}
	return records
}

func testSnapshot(t *testing.T, serial uint32, count int) *Snapshot {
	t.Helper()
	snapshot, err := NewSnapshot("example.test.", testRecords(t, serial, count))
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestSnapshotOwnsRecords(t *testing.T) {
	records := testRecords(t, 7, 2)
	snapshot, err := NewSnapshot("EXAMPLE.TEST", records)
	if err != nil {
		t.Fatal(err)
	}
	records[0].(*dns.SOA).Serial = 99
	copyRecords := snapshot.Records()
	copyRecords[0].(*dns.SOA).Serial = 88
	copyRecords[1].Header().Name = "other.test."
	if snapshot.Serial() != 7 || snapshot.Origin() != "example.test." || len(snapshot.Records()) != 5 {
		t.Fatal("snapshot ownership broken")
	}
	invalid := testRecords(t, 1, 0)
	invalid[2].Header().Name = "elsewhere.test."
	if _, err = NewSnapshot("example.test.", invalid); !errors.Is(err, ErrSnapshot) {
		t.Fatalf("outside-zone record: %v", err)
	}
	if _, err = NewSnapshot("example.test.", nil); !errors.Is(err, ErrSnapshot) {
		t.Fatalf("missing authority: %v", err)
	}
}

func TestSnapshotNormalizesOpaqueHex(t *testing.T) {
	records := testRecords(t, 1, 0)
	for _, text := range []string{"opaque.example.test. 60 IN TYPE65401 \\# 1 ab", "opaque.example.test. 60 IN TYPE65401 \\# 1 AB"} {
		record, err := dns.NewRR(text)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, record)
	}
	snapshot, err := NewSnapshot("example.test.", records)
	if err != nil {
		t.Fatal(err)
	}
	got := snapshot.Records()
	if len(got) != 4 || !dns.IsDuplicate(got[3], records[3]) ||
		records[4].(*dns.RFC3597).Rdata != "AB" {
		t.Fatalf("want one canonical copy, got %v", got)
	}
}

func TestSnapshotRecordBoundaries(t *testing.T) {
	var absent *dns.A
	cases := []struct {
		name   string
		record dns.RR
	}{
		{name: "missing"},
		{name: "typed nil", record: absent},
		{name: "inconsistent concrete type", record: &dns.NS{Hdr: dns.RR_Header{Name: "example.test.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300}, Ns: "ns.example.test."}},
		{name: "empty address", record: &dns.A{Hdr: dns.RR_Header{Name: "example.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			records := append(testRecords(t, 1, 0), test.record)
			if _, err := NewSnapshot("example.test.", records); !errors.Is(err, ErrSnapshot) {
				t.Fatalf("record validation: %v", err)
			}
		})
	}
	records := append(testRecords(t, 1, 0), &dns.RFC3597{Hdr: dns.RR_Header{Name: "example.test.", Rrtype: 65280, Class: dns.ClassINET, Ttl: 300}, Rdata: "1234"})
	if _, err := NewSnapshot("example.test.", records); err != nil {
		t.Fatalf("valid unknown record: %v", err)
	}
}

func TestSnapshotCanonicalNames(t *testing.T) {
	records := testRecords(t, 9, 0)
	records[0].Header().Name = `\069XAMPLE.test.`
	records[0].(*dns.SOA).Ns = `n\115.example.test.`
	records[0].(*dns.SOA).Mbox = `\104ostmaster.example.test.`
	records[1].Header().Name = `example.\116est.`
	records[1].(*dns.NS).Ns = `\110s.example.test.`
	records[2].Header().Name = `ns.\101xample.test.`
	snapshot, err := NewSnapshot(`\101xample.TEST`, records)
	if err != nil || snapshot.Origin() != "example.test." || snapshot.Records()[1].(*dns.NS).Ns != "ns.example.test." {
		t.Fatalf("canonical snapshot: %v", err)
	}
	store := NewStore(StoreOptions{})
	if err = store.Publish(snapshot); err != nil {
		t.Fatal(err)
	}
	loaded, ok := store.Load(`\069XAMPLE.test`)
	if !ok || loaded != snapshot || !store.Remove(`example.\116est.`) {
		t.Fatal("equivalent store keys were not normalized")
	}
	duplicate := dns.Copy(records[2])
	duplicate.Header().Name, duplicate.Header().Ttl = "ns.example.test.", 301
	if _, err = NewSnapshot("example.test.", append(records, duplicate)); !errors.Is(err, ErrSnapshot) {
		t.Fatalf("one canonical RRset must have one TTL: %v", err)
	}
	if records[0].Header().Name != `\069XAMPLE.test.` {
		t.Fatal("snapshot normalization changed caller records")
	}
}

func TestSerialAfter(t *testing.T) {
	tests := []struct {
		next, previous uint32
		want           bool
	}{
		{next: 1, previous: 0, want: true},
		{next: 0, previous: math.MaxUint32, want: true},
		{next: math.MaxUint32, previous: 0, want: false},
		{next: 0, previous: 0, want: false},
		{next: 1 << 31, previous: 0, want: false},
		{next: 0, previous: 1 << 31, want: false},
	}
	for _, tt := range tests {
		if got := SerialAfter(tt.next, tt.previous); got != tt.want {
			t.Fatalf("SerialAfter(%d, %d)=%v", tt.next, tt.previous, got)
		}
	}
}

func TestIXFRWrapAndFallback(t *testing.T) {
	store := NewStore(StoreOptions{HistoryEntries: 2})
	for _, serial := range []uint32{math.MaxUint32 - 1, math.MaxUint32, 0} {
		if err := store.Publish(testSnapshot(t, serial, 25)); err != nil {
			t.Fatal(err)
		}
	}
	view := store.view.Load()
	plan, ok := view.plan("example.test.", dns.TypeIXFR, math.MaxUint32-1)
	if !ok || len(plan.deltas) != 2 || plan.single {
		t.Fatal("wraparound IXFR was not retained")
	}
	var serials []uint32
	for rr := range plan.each {
		if soa, isSOA := rr.(*dns.SOA); isSOA {
			serials = append(serials, soa.Serial)
		}
	}
	want := []uint32{0, math.MaxUint32 - 1, math.MaxUint32, math.MaxUint32, 0, 0}
	if fmt.Sprint(serials) != fmt.Sprint(want) {
		t.Fatalf("IXFR SOA sequence: %v", serials)
	}
	if err := store.Publish(testSnapshot(t, 1, 26)); err != nil {
		t.Fatal(err)
	}
	plan, ok = store.view.Load().plan("example.test.", dns.TypeIXFR, math.MaxUint32-1)
	if !ok || len(plan.deltas) != 0 || plan.single {
		t.Fatal("journal gap did not fall back to AXFR")
	}
	for _, serial := range []uint32{1, 2} {
		plan, ok = store.view.Load().plan("example.test.", dns.TypeIXFR, serial)
		if !ok || !plan.single {
			t.Fatal("current or newer serial did not produce one SOA")
		}
	}
	if err := store.Publish(testSnapshot(t, 1, 7)); !errors.Is(err, ErrSerial) {
		t.Fatalf("unchanged serial accepted: %v", err)
	}
	// Changes that need more than the full image are not worth sending.
	if err := store.Publish(testSnapshot(t, 2, 40)); err != nil {
		t.Fatal(err)
	}
	if err := store.Publish(testSnapshot(t, 3, 2)); err != nil {
		t.Fatal(err)
	}
	h, clock := testHandler(t, 0, time.Unix(1700000000, 0))
	h.config.Store = store
	_, raw := signedRequest(t, dns.TypeIXFR, 2, clock.Now())
	got := collect(t, h, raw, testPeer())
	if len(got) != 1 || len(got[0].Answer) != 6 || got[0].Answer[1].Header().Rrtype == dns.TypeSOA {
		t.Fatal("changes larger than the zone")
	}
}

func TestJournalByteBoundAndRemove(t *testing.T) {
	store := NewStore(StoreOptions{HistoryEntries: -1, HistoryBytes: 1})
	for serial := uint32(1); serial < 3; serial++ {
		if err := store.Publish(testSnapshot(t, serial, 2)); err != nil {
			t.Fatal(err)
		}
	}
	if len(store.view.Load().history) != 0 || store.view.Load().bytes != 0 {
		t.Fatal("history exceeded bound")
	}
	if !store.Remove("EXAMPLE.TEST") || store.Remove("example.test.") {
		t.Fatal("remove result")
	}
	if _, ok := store.Load("example.test."); ok {
		t.Fatal("removed zone still visible")
	}
}

func TestStoreConcurrentPublication(t *testing.T) {
	store := NewStore(StoreOptions{})
	if err := store.Publish(testSnapshot(t, 1, 2)); err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	for range 4 {
		group.Go(func() {
			for range 100 {
				snapshot, ok := store.Load("example.test.")
				if !ok || snapshot.Serial() == 0 || len(snapshot.Records()) != 5 {
					t.Error("inconsistent snapshot")
					return
				}
			}
		})
	}
	for serial := uint32(2); serial <= 30; serial++ {
		if err := store.Publish(testSnapshot(t, serial, 2)); err != nil {
			t.Fatal(err)
		}
	}
	group.Wait()
}

func FuzzSerialOrdering(f *testing.F) {
	f.Add(uint32(0), uint32(math.MaxUint32))
	f.Add(uint32(1), uint32(0))
	f.Fuzz(func(t *testing.T, a, b uint32) {
		if SerialAfter(a, b) && SerialAfter(b, a) {
			t.Fatal("inconsistent serial ordering")
		}
		if a-b == 1<<31 && (SerialAfter(a, b) || SerialAfter(b, a)) {
			t.Fatal("half-range ordering must be undefined")
		}
	})
}

func BenchmarkDefaultSnapshot(b *testing.B) {
	records := testRecordsForBenchmark(b)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := NewSnapshot("example.test.", records); err != nil {
			b.Fatal(err)
		}
	}
}

func testRecordsForBenchmark(b *testing.B) []dns.RR {
	b.Helper()
	text := []string{"example.test. 300 IN SOA ns.example.test. hostmaster.example.test. 1 3600 600 86400 30", "example.test. 300 IN NS ns.example.test."}
	records := make([]dns.RR, 0, 1002)
	for _, value := range text {
		rr, err := dns.NewRR(value)
		if err != nil {
			b.Fatal(err)
		}
		records = append(records, rr)
	}
	for i := range 1000 {
		rr, err := dns.NewRR(fmt.Sprintf("host%d.example.test. 60 IN A 192.0.2.1", i))
		if err != nil {
			b.Fatal(err)
		}
		records = append(records, rr)
	}
	return records
}

func TestIXFRCanonicalRData(t *testing.T) {
	records := testRecords(t, 1, 0)
	soa := records[0].(*dns.SOA)
	mx := &dns.MX{Hdr: dns.RR_Header{Name: soa.Hdr.Name, Rrtype: dns.TypeMX, Class: dns.ClassINET}, Mx: soa.Ns}
	base, err := NewSnapshot(soa.Hdr.Name, append(records, mx))
	if err != nil {
		t.Fatal(err)
	}
	next := dns.Copy(soa).(*dns.SOA)
	next.Serial++
	mx.Mx = strings.ToUpper(mx.Mx)
	limits, err := FetchLimits{}.normalized()
	if err != nil {
		t.Fatal(err)
	}
	in := incoming{origin: base.Origin(), base: base, limits: limits}
	got, err := in.receive([]dns.RR{next, soa, mx, next, next}, 100)
	if err != nil || got == nil || len(got.body) != len(records)-1 {
		t.Fatal(err)
	}
}

func TestIXFRHistoryAcrossSerialWrap(t *testing.T) {
	store := NewStore(StoreOptions{})
	// Each step follows the one before (RFC 1982 section 3.2), and serial 1
	// names two versions with different content.
	for i, serial := range []uint32{1, 2, 1879048194, 3758096386, 1, 2} {
		if err := store.Publish(testSnapshot(t, serial, i/5)); err != nil {
			t.Fatal(serial, err)
		}
	}
	view := store.View()
	if plan, ok := view.plan("example.test.", dns.TypeIXFR, 1); !ok || plan.single || len(plan.deltas) != 0 {
		t.Fatal("ambiguous base serial got a difference", plan.deltas)
	}
	plan, ok := view.plan("example.test.", dns.TypeIXFR, 3758096386)
	if !ok || plan.single || len(plan.deltas) != 2 || plan.deltas[0].before.Serial != 3758096386 || len(plan.deltas[1].added) != 1 {
		t.Fatal("unique base serial", plan.deltas)
	}
}
