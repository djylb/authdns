package authdns

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/djylb/authdns/dnssec"
	"github.com/djylb/authdns/transfer"
	"github.com/miekg/dns"
)

func TestRefusedName(t *testing.T) {
	server := New(Config{Limits: noLimits})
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
		refused, refuseErr := Compile(ZoneConfig{Origin: name, Refused: true})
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

// Refused names survive a restart, reach replicas and give way to a normal zone.
// A validating resolver follows the chain through a refused name, also if it asks
// for the DS records of every label.
func TestRefusedNameKeepsChain(t *testing.T) {
	for _, denial := range []dnssec.DenialMode{dnssec.NSEC, dnssec.NSEC3} {
		_, inner, clock := fixtureServer(t, true)
		signer := inner.signer.(*dnssec.Signer)
		delegated := recordsFor(t, "open.closed 300 IN NS ns.other.test.\nplain.closed 300 IN NS ns.other.test.")
		ds := anchor(t, signer)
		ds.Hdr = dns.RR_Header{Name: "open.closed.example.test.", Rrtype: dns.TypeDS, Class: dns.ClassINET, Ttl: 300}
		outer, err := Compile(ZoneConfig{Origin: "example.test.", Records: append(fixtureRecords(t), append(delegated, ds)...), Signer: signer, Denial: denial})
		if err != nil {
			t.Fatal(err)
		}
		zones := []*Zone{outer}
		for _, config := range []ZoneConfig{
			{Origin: "closed.example.test.", Refused: true},
			{Origin: "open.closed.example.test.", Records: retargeted(t, "open.closed.example.test.")},
			{Origin: "undelegated.closed.example.test.", Records: retargeted(t, "undelegated.closed.example.test.")},
		} {
			zone, compileErr := Compile(config)
			if compileErr != nil {
				t.Fatal(compileErr)
			}
			zones = append(zones, zone)
		}
		server := New(Config{Clock: clock, Limits: noLimits})
		if err = server.Replace(zones...); err != nil {
			t.Fatal(err)
		}
		keys := trustFixtureKeys(t, server, outer, clock.Now())
		for name, answers := range map[string]int{"open.closed.example.test.": 2, "closed.example.test.": 0} {
			reply := signedWireReply(t, server, question(name, dns.TypeDS, true))
			if reply.Rcode != dns.RcodeSuccess || !reply.Authoritative || len(reply.Answer) != answers || answers == 0 && len(reply.Ns) < 4 {
				t.Fatal(denial, name, reply)
			}
			verifySignedRecords(t, sectionRecords(reply), keys, clock.Now(), nil)
		}
		for _, name := range []string{"plain.closed.example.test.", "undelegated.closed.example.test.", "other.closed.example.test."} {
			if reply := signedWireReply(t, server, question(name, dns.TypeDS, true)); reply.Rcode != dns.RcodeRefused {
				t.Error(denial, name, reply)
			}
		}
	}
}

func TestRefusedNameTransactional(t *testing.T) {
	log := new(memoryEntries)
	open := func() *Server {
		s, err := Open(t.Context(), Config{Limits: noLimits}, DatabaseOptions{Store: log})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	writer, replica := open(), open()
	const closed = "closed.example.test."
	revision := uint64(0)
	commit := func(config ZoneConfig) {
		t.Helper()
		if err := writer.Commit(t.Context(), revision, "", config); err != nil {
			t.Fatal(err)
		}
		revision++
	}
	check := func(refused bool) {
		t.Helper()
		if err := replica.Sync(t.Context()); err != nil {
			t.Fatal(err)
		}
		for i, s := range []*Server{writer, replica, open()} {
			reply := s.Answer(t.Context(), question("www."+closed, dns.TypeA, false), Client{})
			if (reply.Rcode == dns.RcodeRefused) != refused || (len(reply.Answer) == 1) == refused {
				t.Fatal("server", i, reply)
			}
		}
	}
	commit(ZoneConfig{Origin: "example.test.", Records: append(fixtureRecords(t), recordsFor(t, "* 60 IN A 192.0.2.7\n")...)})
	check(false)
	for _, bad := range []ZoneConfig{
		{Origin: closed, Refused: true, Records: retargeted(t, closed)},
		{Origin: closed, Refused: true, MaxAliasHops: 1},
		{Origin: closed, Refused: true, Transfer: true},
	} {
		if err := writer.Commit(t.Context(), revision, "", bad); !errors.Is(err, ErrZone) {
			t.Fatal("refused name with content", err)
		}
	}
	commit(ZoneConfig{Origin: closed, Refused: true})
	check(true)
	zones, at := replica.Zones()
	if at != revision || !slices.Equal(zones, []ZoneInfo{{Origin: closed, Refused: true}, {Origin: "example.test."}}) {
		t.Fatal(zones, at)
	}
	if input, _, found := replica.ZoneInput(closed); !found || !input.Refused || len(input.Records) != 0 {
		t.Fatal(input, found)
	}
	if err := writer.CommitUpdate(t.Context(), UpdateRequest{Origin: closed}); !errors.Is(err, UpdateError(dns.RcodeNotAuth)) {
		t.Fatal(err)
	}
	if _, err := (Secondary{Server: writer, Fetcher: new(transfer.Fetcher), Origin: closed}).Refresh(t.Context()); !errors.Is(err, ErrZone) {
		t.Fatal(err)
	}
	if replica.TransferView(closed) != nil || writer.Resign(t.Context(), revision, "", closed) == nil {
		t.Fatal("refused name offered or signed")
	}
	commit(ZoneConfig{Origin: closed, Records: retargeted(t, closed)})
	check(false)
	commit(ZoneConfig{Origin: closed, Refused: true})
	check(true)
	if err := writer.Delete(t.Context(), revision, "", closed); err != nil {
		t.Fatal(err)
	}
	revision++
	check(false)
	if err := writer.Delete(t.Context(), revision, "", closed); !errors.Is(err, ErrZone) {
		t.Fatal("removed twice", err)
	}
	// Any renewal or content of a refused name is a damaged journal.
	for _, e := range []Entry{
		{Renew: true, ValidUntil: time.Unix(100, 0)},
		{Refused: true, Wire: []byte{1}},
		{Refused: true, Remove: true},
	} {
		e.Origin, e.Revision = closed, 2
		damaged := &memoryEntries{entries: []Entry{{Origin: closed, Revision: 1, Refused: true}, e}}
		if _, err := Open(t.Context(), Config{}, DatabaseOptions{Store: damaged}); err == nil {
			t.Errorf("accepted %+v", e)
		}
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
