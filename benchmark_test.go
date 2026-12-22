package authdns

import (
	"context"
	"fmt"
	"strconv"
	"testing"

	"github.com/miekg/dns"
)

func BenchmarkQuery(b *testing.B) {
	for _, config := range []struct {
		name   string
		query  string
		qtype  uint16
		fast   bool
		edns   bool
		signed bool
	}{
		{name: "StaticFast", query: "www.example.test.", fast: true},
		{name: "StaticFastAAAA", query: "www.example.test.", fast: true, qtype: dns.TypeAAAA},
		{name: "StaticGeneral", query: "www.example.test."},
		{name: "StaticEDNS", query: "www.example.test.", edns: true},
		{name: "NXDOMAIN", query: "missing.example.test.", edns: true},
		{name: "Wildcard", query: "x.wild.example.test.", edns: true},
		{name: "SignedCached", query: "www.example.test.", edns: true, signed: true},
		{name: "SignedNegative", query: "missing.example.test.", edns: true, signed: true},
	} {
		b.Run(config.name, func(b *testing.B) {
			server, _, _ := fixtureServer(b, config.signed)
			server.fastOff = !config.fast
			qtype := config.qtype
			if qtype == 0 {
				qtype = dns.TypeA
			}
			request := question(config.query, qtype, config.edns)
			packet, err := request.Pack()
			if err != nil {
				b.Fatal(err)
			}
			buffer := make([]byte, 0, 4096)
			client := Client{Transport: TCP}
			ctx := b.Context()
			if _, err = server.AppendReply(ctx, buffer, packet, client); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				buffer, err = server.AppendReply(ctx, buffer[:0], packet, client)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkCompile(b *testing.B) {
	for _, count := range []int{100, 1000, 10000} {
		b.Run(strconv.Itoa(count), func(b *testing.B) {
			records := fixtureRecords(b)
			for i := range count {
				records = append(records, recordsFor(b, fmt.Sprintf("host%d 60 IN A 192.0.2.1", i))...)
			}
			config := ZoneConfig{Origin: "example.test.", Records: records}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := Compile(config); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkDynamic(b *testing.B) {
	server, zone, _ := fixtureServer(b, false)
	borrowed := recordsFor(b, "www 60 IN A 192.0.2.8")
	dynamic, err := Compile(ZoneConfig{Origin: zone.Origin(), Records: zone.Records(), Dynamic: []DynamicRRSet{{Name: "www", Type: dns.TypeA, Resolver: ResolverFunc(func(_ context.Context, _ Query) (DynamicAnswer, error) {
		return DynamicAnswer{Records: borrowed}, nil
	})}}})
	if err != nil {
		b.Fatal(err)
	}
	if err = server.Publish(dynamic); err != nil {
		b.Fatal(err)
	}
	packet, err := question("www.example.test.", dns.TypeA, true).Pack()
	if err != nil {
		b.Fatal(err)
	}
	buffer := make([]byte, 0, 1232)
	ctx := b.Context()
	b.ReportAllocs()
	for b.Loop() {
		buffer, err = server.AppendReply(ctx, buffer[:0], packet, Client{Transport: TCP})
		if err != nil {
			b.Fatal(err)
		}
	}
}

func benchmarkSet(b *testing.B, n int) []dns.RR {
	b.Helper()
	records := make([]dns.RR, n)
	for i := range records {
		records[i] = &dns.A{Hdr: dns.RR_Header{Name: "bulk.example.test.", Class: dns.ClassINET, Rrtype: dns.TypeA, Ttl: 60}, A: []byte{192, 0, byte(i >> 8), byte(i)}}
	}
	return records
}

func BenchmarkCompileSingleRRset(b *testing.B) {
	for _, n := range []int{100, 200, 400, 800, 1600} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			cfg := ZoneConfig{Origin: "example.test.", Records: append(fixtureRecords(b), benchmarkSet(b, n)...)}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := Compile(cfg); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkBatchUpdate(b *testing.B) {
	for _, n := range []int{100, 200, 400, 800, 1600} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			ops := benchmarkSet(b, n)
			b.ReportAllocs()
			for b.Loop() {
				applyEdits(nil, "example.test.", ops)
			}
		})
	}
}
