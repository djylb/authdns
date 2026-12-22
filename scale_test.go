//go:build scale

package authdns

import (
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func scaleZone(tb testing.TB, index, count int) *Zone {
	tb.Helper()
	origin := fmt.Sprintf("z%d.example.test.", index)
	var text strings.Builder
	if _, err := fmt.Fprintf(&text, "@ 300 IN SOA ns.%s hostmaster.%s 1 3600 600 86400 30\n@ 300 IN NS ns.%s\nns 300 IN A 192.0.2.53\n", origin, origin, origin); err != nil {
		tb.Fatal(err)
	}
	for i := range count {
		if _, err := fmt.Fprintf(&text, "host%d 60 IN A 192.0.2.1\n", i); err != nil {
			tb.Fatal(err)
		}
	}
	records, err := ParseZone(strings.NewReader(text.String()), origin, ImportLimits{})
	if err != nil {
		tb.Fatal(err)
	}
	zone, err := Compile(ZoneConfig{Origin: origin, Records: records})
	if err != nil {
		tb.Fatal(err)
	}
	return zone
}

func TestScale3000Zones(t *testing.T) {
	const zoneCount, addresses = 3000, 100
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	server := New(Config{DisableLimits: true})
	zones := make([]*Zone, 0, zoneCount)
	for index := range zoneCount {
		zones = append(zones, scaleZone(t, index, addresses))
	}
	if err := server.Replace(zones...); err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	bytes := after.HeapAlloc - before.HeapAlloc
	textRecords := zoneCount * (addresses + 3)
	t.Logf("zones=%d records=%d live_heap_delta_bytes=%d bytes_per_record=%.2f heap_objects_delta=%d", zoneCount, textRecords, bytes, float64(bytes)/float64(textRecords), after.HeapObjects-before.HeapObjects)
	for _, index := range []int{0, 1499, 2999} {
		name := fmt.Sprintf("host99.z%d.example.test.", index)
		reply := server.Answer(t.Context(), question(name, dns.TypeA, false), Client{})
		if len(reply.Answer) != 1 || !reply.Authoritative {
			t.Fatal("scale query failed")
		}
	}
	previous := server.view.Load().zones[zones[0].Origin()]
	if err := server.Publish(scaleZone(t, 2999, addresses+1)); err != nil {
		t.Fatal(err)
	}
	if server.view.Load().zones[zones[0].Origin()] != previous {
		t.Fatal("unrelated zone was copied")
	}
	runtime.KeepAlive(server)
	runtime.KeepAlive(zones)
}

func BenchmarkPublish3000Zones(b *testing.B) {
	server := New(Config{DisableLimits: true})
	zones := make([]*Zone, 0, 3000)
	for index := range 3000 {
		zones = append(zones, scaleZone(b, index, 100))
	}
	if err := server.Replace(zones...); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := server.Publish(zones[0]); err != nil {
			b.Fatal(err)
		}
	}
}
