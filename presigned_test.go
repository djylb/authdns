package authdns

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/djylb/authdns/dnssec"
	"github.com/miekg/dns"
)

func TestReadOnlySignedImage(t *testing.T) {
	for _, mode := range []dnssec.DenialMode{dnssec.NSEC, dnssec.NSEC3, dnssec.NSEC3OptOut} {
		_, source, clock := fixtureServer(t, true)
		zone, err := Compile(ZoneConfig{Origin: source.origin, Records: fixtureRecords(t), Signer: source.signer, Denial: mode})
		if err != nil {
			t.Fatal(err)
		}
		image, err := zone.ExportSnapshot()
		if err != nil {
			t.Fatal(err)
		}
		ds, err := source.signer.(*dnssec.Signer).DS(0)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := (&dns.Msg{Answer: image.Records}).Pack()
		if err != nil {
			t.Fatal(err)
		}
		var decoded dns.Msg
		if err = decoded.Unpack(wire); err != nil {
			t.Fatal(err)
		}
		config := SignedZoneConfig{Now: clock.Now(), Trust: ds, Origin: zone.origin, Records: decoded.Answer}
		offline, err := CompileSigned(config)
		if err != nil {
			t.Fatalf("mode %d: %v", mode, err)
		}
		server := New(Config{Clock: clock})
		if err = server.Publish(offline); err != nil {
			t.Fatal(err)
		}
		for _, q := range []*dns.Msg{question("www.example.test.", dns.TypeA, true), question("x.wild.example.test.", dns.TypeA, true), question("missing.example.test.", dns.TypeA, true), question("child.example.test.", dns.TypeDS, true)} {
			reply := signedWireReply(t, server, q)
			if reply.Rcode == dns.RcodeServerFailure || len(reply.Answer)+len(reply.Ns) < 2 {
				t.Fatalf("mode %d: %v", mode, reply)
			}
			if mode != dnssec.NSEC && len(reply.Ns) > 0 {
				found := false
				for _, rr := range reply.Ns {
					if n, ok := rr.(*dns.NSEC3); ok {
						found = true
						if mode == dnssec.NSEC3OptOut && n.Flags != 1 {
							t.Fatal("missing opt-out flag")
						}
					}
				}
				if !found {
					t.Fatalf("missing proof: %v", reply)
				}
			}
		}
		for _, rr := range config.Records {
			if n, ok := rr.(*dns.NSEC3); ok {
				msg := signedWireReply(t, server, question(n.Hdr.Name, dns.TypeNSEC3, true))
				if msg.Rcode != dns.RcodeNameError || len(msg.Answer) != 0 {
					t.Fatal("NSEC3-only owner visible", msg)
				}
				break
			}
		}
		config.Records = config.Records[:len(config.Records)-1]
		if _, err = CompileSigned(config); err == nil {
			t.Fatal("accepted missing signature")
		}
		clock.Advance(24 * time.Hour)
		if got := server.Answer(t.Context(), question("www.example.test.", dns.TypeA, false), Client{}); got.Rcode != dns.RcodeServerFailure {
			t.Fatal("served an expired image")
		}
	}
}

func TestRequireCompleteAlgorithmCoverage(t *testing.T) {
	_, zone, clock := fixtureServer(t, false)
	var keys []dnssec.Key
	for _, algorithm := range []uint8{dns.ED25519, dns.ECDSAP256SHA256} {
		key, err := dnssec.Generate(zone.origin, algorithm, 300)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}
	signer, err := dnssec.New(dnssec.Config{Clock: clock, Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := Compile(ZoneConfig{Origin: zone.origin, Records: zone.Records(), Signer: signer})
	if err != nil {
		t.Fatal(err)
	}
	records, err := signed.ExportRecords()
	if err != nil {
		t.Fatal(err)
	}
	input := SignedZoneConfig{Origin: zone.origin, Records: records, Now: clock.Now(), Trust: []*dns.DS{keys[0].DNSKEY.ToDS(dns.SHA256)}}
	if _, err = CompileSigned(input); err != nil {
		t.Fatal(err)
	}
	input.Records = slices.DeleteFunc(records, func(rr dns.RR) bool {
		sig, ok := rr.(*dns.RRSIG)
		return ok && sig.Algorithm == dns.ECDSAP256SHA256 && sig.TypeCovered == dns.TypeA
	})
	if _, err = CompileSigned(input); !errors.Is(err, dnssec.ErrRRset) {
		t.Fatal(err)
	}
}

func TestAlgorithmMigrationImport(t *testing.T) {
	_, source, clock := fixtureServer(t, false)
	plan, err := dnssec.PlanRotation(clock.Now(), 3600, 86400, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var keys []dnssec.Key
	for _, a := range []uint8{dns.RSASHA256, dns.RSASHA512, dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.ED25519, dns.ED448} {
		k, e := dnssec.Generate(source.origin, a, 0)
		if e != nil {
			t.Fatal(e)
		}
		keys = append(keys, k)
	}
	for i, old := range keys {
		for _, next := range keys {
			if old.DNSKEY.Algorithm == next.DNSKEY.Algorithm {
				continue
			}
			r := dnssec.Rollover{Old: old, Next: next, Plan: plan}
			active, _, e := r.Keys(clock.Now())
			if e != nil || len(active) != 2 {
				t.Fatal(e)
			}
			signer, e := dnssec.New(dnssec.Config{Clock: clock, Keys: active})
			if e != nil {
				t.Fatal(e)
			}
			set := signer.DNSKEYs()
			sigs, e := signer.Sign(set)
			if e != nil || len(sigs) != 2 {
				t.Fatal(e)
			}
			for _, rr := range sigs {
				sig := rr.(*dns.RRSIG)
				key := old.DNSKEY
				if sig.Algorithm == next.DNSKEY.Algorithm {
					key = next.DNSKEY
				}
				if e = dnssec.Verify(sig, &key, set); e != nil {
					t.Fatal(e)
				}
				sig.Expiration++
				if dnssec.Verify(sig, &key, set) == nil {
					t.Fatal("accepted modified signature metadata")
				}
			}
		}
		signer, e := dnssec.New(dnssec.Config{Clock: clock, Keys: keys[i : i+1]})
		if e != nil {
			t.Fatal(e)
		}
		z, e := Compile(ZoneConfig{Origin: source.origin, Records: fixtureRecords(t), Signer: signer})
		if e != nil {
			t.Fatal(e)
		}
		image, e := z.ExportSnapshot()
		if e != nil {
			t.Fatal(e)
		}
		anchors, e := signer.DS(0)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = CompileSigned(SignedZoneConfig{Now: clock.Now(), Origin: source.origin, Records: image.Records, Trust: anchors}); e != nil {
			t.Fatalf("algorithm %d: %v", old.DNSKEY.Algorithm, e)
		}
	}
}

func TestImportedDenials(t *testing.T) {
	_, z, clock := fixtureServer(t, true)
	signer := z.signer.(*dnssec.Signer)
	ds, err := signer.DS(0)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []dnssec.DenialMode{dnssec.NSEC, dnssec.NSEC3} {
		records := append(fixtureRecords(t), signer.DNSKEYs()...)
		records = append(records, recordsFor(t, "svc 30 IN HTTPS 1 TaRget alpn=h2\nsvc 30 IN SVCB 1 TaRget")...)
		records[0].Header().Ttl = 10
		chain, e := dnssec.Prepare(z.origin, records, mode)
		if e != nil {
			t.Fatal(e)
		}
		image, e := chain.Export(signer)
		if e != nil {
			t.Fatal(e)
		}
		for _, rr := range image {
			switch v := rr.(type) {
			case *dns.NSEC:
				if v.Hdr.Name == "empty.wild.example.test." {
					t.Error("empty nonterminal in chain")
				}
				if v.Hdr.Ttl != 10 {
					t.Error("NSEC TTL", v.Hdr.Ttl)
				}
			case *dns.NSEC3:
				if v.Hdr.Ttl != 10 {
					t.Error("NSEC3 TTL", v.Hdr.Ttl)
				}
			}
		}
		cfg := SignedZoneConfig{Origin: z.origin, Now: clock.Now(), Trust: ds, Records: image}
		if _, e = CompileSigned(cfg); e != nil {
			t.Error("mixed case import", e)
		}
		if mode == dnssec.NSEC3 {
			hashes := make(map[string]string)
			hashes[strings.ToLower(dns.HashName("svc.example.test.", 1, 0, ""))] = dns.HashName("svc.example.test.", 1, 3, "ABCD")
			for name := range z.nodes {
				hashes[strings.ToLower(dns.HashName(name, 1, 0, ""))] = dns.HashName(name, 1, 3, "ABCD")
			}
			var chain3 []*dns.NSEC3
			cfg.Records = slices.DeleteFunc(image, func(rr dns.RR) bool {
				switch v := rr.(type) {
				case *dns.RRSIG:
					return v.TypeCovered == dns.TypeNSEC3 || v.TypeCovered == dns.TypeNSEC3PARAM
				case *dns.NSEC3:
					hash := hashes[strings.Split(v.Hdr.Name, ".")[0]]
					v.Hdr.Name = strings.ToLower(hash) + "." + z.origin
					v.Iterations, v.Salt, v.SaltLength = 3, "ABCD", 2
					chain3 = append(chain3, v)
				case *dns.NSEC3PARAM:
					v.Iterations, v.Salt, v.SaltLength = 3, "ABCD", 2
				}
				return false
			})
			slices.SortFunc(chain3, func(a, b *dns.NSEC3) int { return strings.Compare(a.Hdr.Name, b.Hdr.Name) })
			for i, n := range chain3 {
				n.NextDomain = strings.ToUpper(strings.Split(chain3[(i+1)%len(chain3)].Hdr.Name, ".")[0])
			}
			for _, rr := range cfg.Records {
				if rr.Header().Rrtype == dns.TypeNSEC3 || rr.Header().Rrtype == dns.TypeNSEC3PARAM {
					sigs, err := signer.Sign([]dns.RR{rr})
					if err != nil {
						t.Fatal(err)
					}
					cfg.Records = append(cfg.Records, sigs...)
				}
			}
			offline, err := CompileSigned(cfg)
			if err != nil {
				t.Fatal("salted chain", err)
			}
			proof := offline.proofs.Denial("www.example.test.", dns.TypeTXT)
			if len(proof) != 1 || !proof[0].(*dns.NSEC3).Match("www.example.test.") {
				t.Fatal(proof)
			}
		}
	}
}

func TestDigestIdentity(t *testing.T) {
	_, z, _ := fixtureServer(t, true)
	image, err := z.ExportRecords()
	if err != nil {
		t.Fatal(err)
	}
	for _, alg := range []uint8{1, 2} {
		md, e := ZoneDigest(z.origin, image, alg)
		if e != nil {
			t.Fatal(e)
		}
		for _, r := range image {
			if v, ok := r.(*dns.RRSIG); ok {
				v.SignerName = strings.ToUpper(z.origin)
			}
		}
		if VerifyZoneDigest(z.origin, append(slices.Clone(image), md)) != nil {
			t.Error("case", alg)
		}
		duplicate := dns.Copy(image[1])
		duplicate.Header().Ttl++
		if _, e = ZoneDigest(z.origin, append(slices.Clone(image), duplicate), alg); e == nil {
			t.Error("conflicting TTL")
		}
	}
}

type onlineSigner struct{ dnssec.ZoneSigner }
type scheduledSigner struct{ dnssec.Publisher }

func TestSignerResponsibilities(t *testing.T) {
	s, z, clock := fixtureServer(t, true)
	cfg := ZoneConfig{Origin: z.origin, Records: fixtureRecords(t), Signer: onlineSigner{z.signer}}
	online, err := Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Publish(online); err != nil {
		t.Fatal(err)
	}
	if r := s.Answer(t.Context(), question("www.example.test.", dns.TypeA, true), Client{}); len(r.Answer) != 2 {
		t.Fatal(r)
	}
	if _, err = online.ExportRecords(); err != nil {
		t.Fatal(err)
	}
	if _, err = online.ExportSnapshot(); !errors.Is(err, dnssec.ErrConfig) {
		t.Fatal(err)
	}
	signer := z.signer.(*dnssec.Signer)
	trust, err := signer.DS(0)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := Open(t.Context(), Config{Clock: clock}, DatabaseOptions{Store: new(memoryEntries), Policy: func(context.Context, string) (SigningPolicy, error) {
		return SigningPolicy{Signer: scheduledSigner{signer}, Trust: trust}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Signer = nil
	if err = writer.Commit(t.Context(), 0, "seed", cfg); err != nil {
		t.Fatal(err)
	}
}
