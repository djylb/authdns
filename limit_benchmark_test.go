package authdns

import (
	"net/netip"
	"testing"

	"github.com/miekg/dns"
)

// BenchmarkSourceLimits measures the UDP path including source accounting,
// with sources spread over more prefixes than one second usually sees.
func BenchmarkSourceLimits(b *testing.B) {
	_, zone, clock := fixtureServer(b, false)
	server := New(Config{Clock: clock, Limits: Limits{QueriesPerSecond: 1 << 30, PerPrefix: 1 << 30, BytesPerSecond: 1<<31 - 1}})
	if err := server.Publish(zone); err != nil {
		b.Fatal(err)
	}
	packet, err := question("www.example.test.", dns.TypeA, false).Pack()
	if err != nil {
		b.Fatal(err)
	}
	clients := make([]Client, 1024)
	for i := range clients {
		clients[i].Address = netip.AddrFrom4([4]byte{198, byte(18 + i>>8), byte(i), 1})
	}
	buffer := make([]byte, 0, 4096)
	i := 0
	b.ReportAllocs()
	for b.Loop() {
		buffer, err = server.AppendReply(b.Context(), buffer[:0], packet, clients[i%len(clients)])
		if err != nil {
			b.Fatal(err)
		}
		i++
	}
}
