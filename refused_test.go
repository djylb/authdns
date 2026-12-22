package authdns

import (
	"net/netip"
	"testing"

	"github.com/miekg/dns"
)

func TestRefusedName(t *testing.T) {
	server := New(Config{DisableLimits: true})
	records := append(fixtureRecords(t), recordsFor(t, `
* 60 IN A 192.0.2.7
host.closed 60 IN A 192.0.2.8
into 60 IN CNAME host.closed.example.test.
service 60 IN MX 10 host.closed.example.test.
service 60 IN MX 20 www.example.test.
cut 300 IN NS ns.cut.example.test.
ns.cut 300 IN A 192.0.2.9
`)...)
	parent, err := Compile(ZoneConfig{Origin: "example.test.", Records: records})
	if err != nil {
		t.Fatal(err)
	}
	inner, err := Compile(ZoneConfig{Origin: "open.closed.example.test.", Records: retargeted(t, "open.closed.example.test.")})
	if err != nil {
		t.Fatal(err)
	}
	zones := []*Zone{parent, inner}
	for _, name := range []string{"CLOSED.example.test", "cut.example.test."} {
		refused, refuseErr := RefusedZone(name)
		if refuseErr != nil {
			t.Fatal(refuseErr)
		}
		if refused.Serial() != 0 || len(refused.Records()) != 0 {
			t.Fatal("refused name has content")
		}
		if _, exportErr := refused.ExportRecords(); exportErr == nil {
			t.Fatal("exported a refused name")
		}
		zones = append(zones, refused)
	}
	if err = server.Replace(zones...); err != nil {
		t.Fatal(err)
	}
	// Use the packet path to include the fast static replies.
	ask := func(name string, kind uint16) *dns.Msg {
		t.Helper()
		var reply dns.Msg
		packet, packErr := question(name, kind, false).Pack()
		if packErr != nil {
			t.Fatal(packErr)
		}
		wire, replyErr := server.AppendReply(t.Context(), nil, packet, Client{Address: netip.MustParseAddr("192.0.2.80")})
		if replyErr != nil || reply.Unpack(wire) != nil {
			t.Fatal(replyErr)
		}
		return &reply
	}
	for name, kinds := range map[string][]uint16{
		"closed.example.test.":           {dns.TypeA, dns.TypeSOA, dns.TypeDS},
		"host.closed.example.test.":      {dns.TypeA, dns.TypeTXT},
		"any.thing.closed.example.test.": {dns.TypeA, dns.TypeANY},
		"cut.example.test.":              {dns.TypeDS, dns.TypeNS},
		"below.cut.example.test.":        {dns.TypeA},
	} {
		for _, kind := range kinds {
			if reply := ask(name, kind); reply.Rcode != dns.RcodeRefused || reply.Authoritative || len(reply.Answer)+len(reply.Ns) != 0 {
				t.Errorf("%s/%d: %s", name, kind, reply)
			}
		}
	}
	if reply := ask("other.example.test.", dns.TypeA); len(reply.Answer) != 1 {
		t.Error("wildcard outside the refused range", reply)
	}
	if reply := ask("www.open.closed.example.test.", dns.TypeA); len(reply.Answer) != 1 {
		t.Error("more specific zone", reply)
	}
	if reply := ask("into.example.test.", dns.TypeA); len(reply.Answer) != 1 || reply.Rcode != dns.RcodeSuccess {
		t.Error("alias followed into a refused name", reply)
	}
	if reply := ask("service.example.test.", dns.TypeMX); len(reply.Answer) != 2 || len(reply.Extra) != 2 {
		t.Error("additional data of a refused name", reply)
	}
	if server.Ready(0, 0, "closed.example.test.") {
		t.Error("a refused name is ready")
	}
	if err = server.Remove("closed.example.test."); err != nil {
		t.Fatal(err)
	}
	if reply := ask("host.closed.example.test.", dns.TypeA); len(reply.Answer) != 1 {
		t.Error("removal did not restore the enclosing zone", reply)
	}
	if err = server.Publish(new(Zone)); err == nil {
		t.Error("published an empty zone")
	}
}

func retargeted(t *testing.T, origin string) []dns.RR {
	t.Helper()
	records := recordsFor(t, "@ 300 IN SOA ns.other.test. hostmaster.other.test. 1 3600 600 86400 30\n@ 300 IN NS ns.other.test.\nwww 60 IN A 192.0.2.2\n")
	for _, rr := range records {
		if rr.Header().Name == "example.test." {
			rr.Header().Name = origin
		} else {
			rr.Header().Name = "www." + origin
		}
	}
	return records
}
