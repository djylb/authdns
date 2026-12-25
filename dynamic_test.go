package authdns

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/djylb/authdns/dnssec"
	"github.com/miekg/dns"
)

// dynamicServer has the given resolvers answer for the types of www.
func dynamicServer(t *testing.T, signed bool, sets map[uint16]ResolverFunc) *Server {
	t.Helper()
	server, zone, _ := fixtureServer(t, signed)
	config := ZoneConfig{Origin: zone.Origin(), Signer: zone.signer, Records: append(fixtureRecords(t), recordsFor(t, `
@ 300 IN MX 10 www.example.test.
www 60 IN TXT "text"`)...)}
	for typeID, resolver := range sets {
		config.Dynamic = append(config.Dynamic, DynamicRRSet{Name: "www", Type: typeID, Resolver: resolver})
	}
	dynamic, err := Compile(config)
	if err != nil {
		t.Fatal(err)
	}
	if err = server.Publish(dynamic); err != nil {
		t.Fatal(err)
	}
	return server
}

func answers(answer DynamicAnswer) ResolverFunc {
	return func(context.Context, Query) (DynamicAnswer, error) { return answer, nil }
}

// askFrom asks with a client subnet and returns the reply with its ECS scope.
func askFrom(t *testing.T, server *Server, name string, typeID uint16, subnet string) (*dns.Msg, uint8) {
	t.Helper()
	request := question(name, typeID, false)
	request.SetEdns0(1232, false)
	prefix := netip.MustParsePrefix(subnet)
	request.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: uint8(prefix.Bits()), Address: net.IP(prefix.Addr().AsSlice())}}
	reply := server.Answer(t.Context(), request, Client{Address: netip.MustParseAddr("192.0.2.80")})
	opt := reply.IsEdns0()
	if opt == nil || len(opt.Option) == 0 {
		t.Fatalf("reply without ECS: %s", reply)
	}
	ecs, ok := opt.Option[0].(*dns.EDNS0_SUBNET)
	if !ok {
		t.Fatalf("reply without ECS: %s", reply)
	}
	return reply, ecs.SourceScope
}

func isNoData(reply *dns.Msg, aliases int, ttl uint32) bool {
	if reply.Rcode != dns.RcodeSuccess || !reply.Authoritative || len(reply.Answer) != aliases || len(reply.Ns) != 1 {
		return false
	}
	soa, ok := reply.Ns[0].(*dns.SOA)
	return ok && soa.Hdr.Ttl == ttl
}

func TestDynamicNoData(t *testing.T) {
	inside := netip.MustParsePrefix("198.51.100.0/24")
	addresses := func(_ context.Context, query Query) (DynamicAnswer, error) {
		if query.Subnet.IsValid() && inside.Contains(query.Subnet.Addr()) {
			return DynamicAnswer{Records: recordsFor(t, "www 60 IN A 192.0.2.99"), Scope: 24}, nil
		}
		return DynamicAnswer{NoData: true, Scope: 20, ValidUntil: query.Now.Add(9 * time.Second)}, nil
	}
	server := dynamicServer(t, false, map[uint16]ResolverFunc{dns.TypeA: addresses})

	for range 2 { // no answer to one asker shows up at the other
		if reply, scope := askFrom(t, server, "www.example.test.", dns.TypeA, "203.0.113.0/24"); !isNoData(reply, 0, 9) || scope != 20 {
			t.Fatalf("scope %d, %s", scope, reply)
		}
		if reply, scope := askFrom(t, server, "www.example.test.", dns.TypeA, "198.51.100.0/24"); len(reply.Answer) != 1 || scope != 24 {
			t.Fatalf("scope %d, %s", scope, reply)
		}
	}
	reply, scope := askFrom(t, server, "alias.example.test.", dns.TypeA, "203.0.113.0/24")
	if !isNoData(reply, 1, 9) || reply.Answer[0].Header().Rrtype != dns.TypeCNAME || reply.Answer[0].Header().Ttl != 60 || scope != 20 {
		t.Fatalf("alias: scope %d, %s", scope, reply)
	}
	if reply := server.Answer(t.Context(), question("www.example.test.", dns.TypeA, false), Client{}); !isNoData(reply, 0, 9) {
		t.Fatalf("without EDNS: %s", reply)
	}
	explained := server.Explain(t.Context(), question("www.example.test.", dns.TypeA, false), Client{})
	if explained.Match != "nodata" {
		t.Fatalf("explained as %q", explained.Match)
	}
	// The address of a target that depends on the asker is left out, whatever it is.
	if reply := server.Answer(t.Context(), question("example.test.", dns.TypeMX, false), Client{}); len(reply.Answer) != 1 || len(reply.Extra) != 1 || reply.Extra[0].Header().Rrtype != dns.TypeAAAA {
		t.Fatalf("additional records: %s", reply)
	}
}

// The usual negative lifetime holds, but no longer than the declared RRset.
func TestDynamicNoDataTTL(t *testing.T) {
	for _, test := range []struct {
		name  string
		valid time.Duration
		want  uint32
	}{{"zone", 0, 30}, {"longer", time.Hour, 30}, {"shorter", 7 * time.Second, 7}} {
		t.Run(test.name, func(t *testing.T) {
			server := dynamicServer(t, false, map[uint16]ResolverFunc{dns.TypeA: func(_ context.Context, query Query) (DynamicAnswer, error) {
				answer := DynamicAnswer{NoData: true}
				if test.valid != 0 {
					answer.ValidUntil = query.Now.Add(test.valid)
				}
				return answer, nil
			}})
			if reply := server.Answer(t.Context(), question("www.example.test.", dns.TypeA, false), Client{}); !isNoData(reply, 0, test.want) {
				t.Fatalf("want TTL %d: %s", test.want, reply)
			}
		})
	}
}

// ANY takes the first type that the asker has.
func TestDynamicNoDataANY(t *testing.T) {
	none := answers(DynamicAnswer{NoData: true, Scope: 24})
	server := dynamicServer(t, false, map[uint16]ResolverFunc{dns.TypeA: none})
	if reply, scope := askFrom(t, server, "www.example.test.", dns.TypeANY, "203.0.113.0/24"); len(reply.Answer) != 1 || reply.Answer[0].Header().Rrtype != dns.TypeTXT || scope != 24 {
		t.Fatalf("scope %d, %s", scope, reply)
	}
	server = dynamicServer(t, false, map[uint16]ResolverFunc{dns.TypeA: none, dns.TypeAAAA: none, dns.TypeTXT: none})
	if reply, scope := askFrom(t, server, "www.example.test.", dns.TypeANY, "203.0.113.0/24"); !isNoData(reply, 0, 30) || scope != 24 {
		t.Fatalf("scope %d, %s", scope, reply)
	}
}

func TestDynamicUnavailable(t *testing.T) {
	records := recordsFor(t, "www 60 IN A 192.0.2.99")
	for _, test := range []struct {
		name   string
		answer DynamicAnswer
		typeID uint16
	}{
		{name: "empty", typeID: dns.TypeA},
		{name: "records and no data", answer: DynamicAnswer{NoData: true, Records: records}, typeID: dns.TypeA},
		{name: "expired", answer: DynamicAnswer{NoData: true, ValidUntil: time.Unix(1, 0)}, typeID: dns.TypeA},
		{name: "scope", answer: DynamicAnswer{NoData: true, Scope: 33}, typeID: dns.TypeA},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := dynamicServer(t, false, map[uint16]ResolverFunc{dns.TypeA: answers(test.answer)})
			reply, scope := askFrom(t, server, "www.example.test.", test.typeID, "203.0.113.0/24")
			if reply.Rcode != dns.RcodeServerFailure || len(reply.Answer)+len(reply.Ns) != 0 || scope != 0 {
				t.Fatalf("scope %d, %s", scope, reply)
			}
		})
	}
}

// A transfer has the declared default, whatever askers get.
func TestDynamicNoDataTransfer(t *testing.T) {
	server := dynamicServer(t, false, map[uint16]ResolverFunc{dns.TypeA: answers(DynamicAnswer{NoData: true})})
	for _, record := range server.view.Load().zones["example.test."].Records() {
		if a, ok := record.(*dns.A); ok && a.Hdr.Name == "www.example.test." {
			return
		}
	}
	t.Fatal("the declared default is missing")
}

// The denial made for one asker is signed and lacks only the denied type.
func TestDynamicNoDataSigned(t *testing.T) {
	for _, denial := range []dnssec.DenialMode{dnssec.NSEC, dnssec.NSEC3, dnssec.NSEC3OptOut} {
		server, zone, _ := fixtureServer(t, true)
		none := answers(DynamicAnswer{NoData: true})
		dynamic, err := Compile(ZoneConfig{Origin: zone.Origin(), Signer: zone.signer, Denial: denial,
			Records: append(fixtureRecords(t), recordsFor(t, "*.any 60 IN A 192.0.2.1\n*.any 60 IN TXT text")...),
			Dynamic: []DynamicRRSet{{Name: "www", Type: dns.TypeA, Resolver: none}, {Name: "*.any", Type: dns.TypeA, Resolver: none}}})
		if err != nil {
			t.Fatal(err)
		}
		if err = server.Publish(dynamic); err != nil {
			t.Fatal(err)
		}
		var keys []*dns.DNSKEY
		for _, rr := range zone.signer.KeyRecords() {
			if key, ok := rr.(*dns.DNSKEY); ok {
				keys = append(keys, key)
			}
		}
		for name, other := range map[string]uint16{"www.example.test.": dns.TypeAAAA, "x.any.example.test.": dns.TypeTXT} {
			reply := server.Answer(t.Context(), question(name, dns.TypeA, true), Client{})
			if reply.Rcode != dns.RcodeSuccess || len(reply.Answer) != 0 {
				t.Fatalf("%s", reply)
			}
			verifySignedRecords(t, reply.Ns, keys, zone.signer.Now(), nil)
			proven := false
			for _, rr := range reply.Ns {
				var types []uint16
				switch rr := rr.(type) {
				case *dns.NSEC:
					types = rr.TypeBitMap
				case *dns.NSEC3:
					types = rr.TypeBitMap
				default:
				}
				if slices.Contains(types, dns.TypeA) {
					t.Fatalf("a proof has the denied type: %s", reply)
				}
				proven = proven || slices.Contains(types, other)
			}
			if !proven {
				t.Fatalf("no proof with the other type: %s", reply)
			}
		}
		if reply := server.Answer(t.Context(), question("www.example.test.", dns.TypeRRSIG, true), Client{}); reply.Rcode != dns.RcodeSuccess {
			t.Fatalf("signatures: %s", reply)
		}
	}
}
