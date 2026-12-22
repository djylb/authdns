package authdns

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/djylb/authdns/dnssec"
	"github.com/miekg/dns"
)

// Earlier versions took apex CDS and CDNSKEY records from the input of a signed
// zone and stored them with it. Such a zone keeps answering. Its writer
// learns at the first attempt, and not when the signatures run out, why it
// cannot sign the zone again, and both ways of removing the records work.
func TestStoredSignalInput(t *testing.T) {
	_, zone, clock := fixtureServer(t, false)
	key, err := dnssec.Generate(zone.origin, dns.ED25519, 300)
	if err != nil {
		t.Fatal(err)
	}
	signals, err := dnssec.ChildSignals([]dnssec.Key{key}, 0)
	if err != nil {
		t.Fatal(err)
	}
	stored := func(t *testing.T) *Server {
		t.Helper()
		published := signals
		policy := func(context.Context, string) (SigningPolicy, error) {
			signer, e := dnssec.New(dnssec.Config{Clock: clock, Keys: []dnssec.Key{key}, Signals: published})
			return SigningPolicy{Signer: signer, Trust: []*dns.DS{key.DNSKEY.ToDS(dns.SHA256)}}, e
		}
		log := new(memoryEntries)
		writer, e := Open(t.Context(), Config{Clock: clock}, DatabaseOptions{Store: log, Policy: policy})
		if e != nil {
			t.Fatal(e)
		}
		records := zone.Records()
		if e = writer.Commit(t.Context(), 0, "", ZoneConfig{Origin: zone.origin, Records: records}); e != nil {
			t.Fatal(e)
		}
		// The signed image is the same. The earlier version had the signals
		// in the input, and its signer had none.
		if log.entries[0].Input, e = packRecords(append(slices.Clone(records), signals...)); e != nil {
			t.Fatal(e)
		}
		published = nil
		s, e := Open(t.Context(), Config{Clock: clock}, DatabaseOptions{Store: log, Policy: policy})
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	answers := func(s *Server) int {
		return len(s.Answer(t.Context(), question(zone.origin, dns.TypeCDS, true), Client{}).Answer)
	}
	update := func(t *testing.T, s *Server, change func(*dns.Msg)) error {
		t.Helper()
		m := new(dns.Msg).SetUpdate(zone.origin)
		change(m)
		r, code := parseUpdate(m)
		if code != 0 {
			t.Fatal(code)
		}
		return s.CommitUpdate(t.Context(), r)
	}
	other := &dns.TXT{Hdr: dns.RR_Header{Name: "new." + zone.origin, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{"x"}}
	refused := func(t *testing.T, s *Server) {
		t.Helper()
		if answers(s) == 0 {
			t.Fatal("the stored zone does not answer")
		}
		if e := s.Resign(t.Context(), s.Revision(), "", zone.origin); !errors.Is(e, ErrSignalInput) {
			t.Fatal("Resign", e)
		}
		// The deadline of the signatures is far away, and nothing waits for it.
		done, cancel := context.WithCancel(t.Context())
		cancel()
		if e := s.RunSigner(done, zone.origin); !errors.Is(e, ErrSignalInput) {
			t.Fatal("RunSigner", e)
		}
		if e := update(t, s, func(m *dns.Msg) { m.Insert([]dns.RR{other}) }); !errors.Is(e, ErrSignalInput) {
			t.Fatal("update", e)
		}
		if s.Revision() != 1 {
			t.Fatal("published", s.Revision())
		}
	}
	signed := func(t *testing.T, s *Server) {
		t.Helper()
		if e := s.Resign(t.Context(), s.Revision(), "", zone.origin); e != nil {
			t.Fatal(e)
		}
		if e := update(t, s, func(m *dns.Msg) { m.Insert([]dns.RR{other}) }); e != nil {
			t.Fatal(e)
		}
		if answers(s) != 0 || s.Revision() != 4 {
			t.Fatal("signals of the input are still published", s.Revision())
		}
	}
	t.Run("commit", func(t *testing.T) {
		s := stored(t)
		refused(t, s)
		input, revision, ok := s.ZoneInput(zone.origin)
		if !ok {
			t.Fatal("no input")
		}
		input.Records = slices.DeleteFunc(input.Records, isSignal)
		for _, record := range input.Records {
			if soa, isSOA := record.(*dns.SOA); isSOA {
				soa.Serial++
			}
		}
		if e := s.Commit(t.Context(), revision, "", input); e != nil {
			t.Fatal(e)
		}
		signed(t, s)
	})
	t.Run("update", func(t *testing.T) {
		s := stored(t)
		refused(t, s)
		if e := update(t, s, func(m *dns.Msg) { m.RemoveRRset(signals) }); e != nil {
			t.Fatal(e)
		}
		signed(t, s)
	})
}
