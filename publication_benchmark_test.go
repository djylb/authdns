package authdns

import (
	"context"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/djylb/authdns/dnssec"
	"github.com/miekg/dns"
)

type benchmarkLog struct{ entries []Entry }

func (m *benchmarkLog) Read(_ context.Context, after uint64) ([]Entry, error) {
	return m.entries[after:], nil
}
func (m *benchmarkLog) Append(_ context.Context, e Entry) error {
	m.entries = append(m.entries, e)
	return nil
}

func BenchmarkPublication(b *testing.B) {
	for _, n := range []int{1, 1000, 10000} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			ctx := b.Context()
			store := new(benchmarkLog)
			cfg := ZoneConfig{Origin: "example.test.", Records: fixtureRecords(b)}
			key, err := dnssec.Generate(cfg.Origin, dns.ED25519, 60)
			if err != nil {
				b.Fatal(err)
			}
			signer, err := dnssec.New(dnssec.Config{Keys: []dnssec.Key{key}})
			if err != nil {
				b.Fatal(err)
			}
			trust, err := signer.DS(0)
			if err != nil {
				b.Fatal(err)
			}
			policy := func(_ context.Context, name string) (SigningPolicy, error) {
				if name == cfg.Origin {
					return SigningPolicy{Signer: signer, Trust: trust}, nil
				}
				return SigningPolicy{}, nil
			}
			for i := 1; i < n; i++ {
				name := fmt.Sprintf("zone%d.test.", i)
				soa := &dns.SOA{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeSOA, Class: 1}, Ns: "ns.example.", Mbox: "hostmaster.example.", Serial: 1}
				ns := &dns.NS{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeNS, Class: 1}, Ns: soa.Ns}
				m := &dns.Msg{Answer: []dns.RR{soa, ns}}
				raw, e := m.Pack()
				if e != nil {
					b.Fatal(e)
				}
				store.entries = append(store.entries, Entry{Revision: uint64(i), Origin: name, Wire: raw[12:], At: time.Now()})
			}
			writer, err := Open(ctx, Config{}, DatabaseOptions{Store: store, Policy: policy})
			if err != nil {
				b.Fatal(err)
			}
			if err = writer.Commit(ctx, writer.Revision(), "seed", cfg); err != nil {
				b.Fatal(err)
			}
			reader, err := Open(ctx, Config{}, DatabaseOptions{Store: store, Policy: policy})
			if err != nil {
				b.Fatal(err)
			}
			b.Run("ResignAndSync", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if e := writer.Resign(ctx, writer.Revision(), "sign", cfg.Origin); e != nil {
						b.Fatal(e)
					}
					if e := reader.Sync(ctx); e != nil {
						b.Fatal(e)
					}
				}
			})
		})
	}
}
