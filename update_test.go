package authdns

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/djylb/authdns/dnssec"
	"github.com/djylb/authdns/transfer"
	"github.com/miekg/dns"
)

func TestUpdateNetTTL(t *testing.T) {
	for _, tc := range []struct {
		name   string
		other  bool
		serial uint32
	}{
		{"only restored RRset", false, 1},
		{"another RRset changes", true, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			records := fixtureRecords(t)
			first := records[len(records)-1].(*dns.MX)
			second := dns.Copy(first).(*dns.MX)
			second.Preference++
			records = append(records, second)
			op := dns.Copy(first)
			op.Header().Ttl = 10
			r := UpdateRequest{Origin: records[0].Header().Name, Changes: []dns.RR{op, second}}
			if tc.other {
				other := dns.Copy(records[1])
				other.Header().Ttl++
				r.Changes = append(r.Changes, other)
			}
			got, changed, err := r.Apply(records)
			if err != nil || changed != tc.other {
				t.Fatal(err, changed)
			}
			for _, rr := range got {
				if rr.Header().Rrtype == dns.TypeMX && rr.Header().Ttl != 60 {
					t.Fatal(rr)
				}
			}
			if _, err = Compile(ZoneConfig{Origin: r.Origin, Records: got}); err != nil {
				t.Fatal(err)
			}
			image, err := transfer.NewSnapshot(r.Origin, got)
			if err != nil || image.Serial() != tc.serial {
				t.Fatal(err, image)
			}
			s, err := Open(t.Context(), Config{}, DatabaseOptions{Store: new(memoryEntries)})
			if err != nil {
				t.Fatal(err)
			}
			if err = s.Commit(t.Context(), 0, "", ZoneConfig{Origin: r.Origin, Records: records}); err != nil {
				t.Fatal(err)
			}
			if err = s.CommitUpdate(t.Context(), r); err != nil {
				t.Fatal(err)
			}
			published, ok := s.view.Load().journal.Load(r.Origin)
			if !ok || published.Serial() != tc.serial || s.Revision() != uint64(tc.serial) {
				t.Fatal(s.Revision(), published)
			}
		})
	}
}

func TestUpdatePublishedPrerequisites(t *testing.T) {
	t.Run("NSEC", func(t *testing.T) {
		testPublishedPrerequisites(t, dnssec.NSEC, []uint16{dns.TypeZONEMD, dns.TypeCDS, dns.TypeCDNSKEY, dns.TypeDNSKEY, dns.TypeRRSIG, dns.TypeNSEC})
	})
	t.Run("NSEC3", func(t *testing.T) {
		testPublishedPrerequisites(t, dnssec.NSEC3, []uint16{dns.TypeNSEC3, dns.TypeNSEC3PARAM})
	})
}

func testPublishedPrerequisites(t *testing.T, mode dnssec.DenialMode, kinds []uint16) {
	t.Helper()
	_, z, clock := fixtureServer(t, false)
	key, err := dnssec.Generate(z.origin, dns.ED25519, 300)
	if err != nil {
		t.Fatal(err)
	}
	signals, err := dnssec.ChildSignals([]dnssec.Key{key}, 0)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := dnssec.New(dnssec.Config{Clock: clock, Keys: []dnssec.Key{key}, Signals: signals})
	if err != nil {
		t.Fatal(err)
	}
	trust, err := signer.DS(0)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Open(t.Context(), Config{Clock: clock}, DatabaseOptions{Store: new(memoryEntries), Policy: func(context.Context, string) (SigningPolicy, error) {
		return SigningPolicy{Signer: signer, Trust: trust, Denial: mode, ZoneMD: []uint8{dns.ZoneMDHashAlgSHA384}}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	records := fixtureRecords(t)
	if err = s.Commit(t.Context(), 0, "", ZoneConfig{Origin: z.origin, Records: records}); err != nil {
		t.Fatal(err)
	}
	image, ok := s.view.Load().journal.Load(z.origin)
	if !ok {
		t.Fatal("no publication")
	}
	published := image.Records()
	for _, kind := range []uint16{dns.TypeOPT, dns.TypeAXFR, dns.TypeTSIG} {
		t.Run(dns.TypeToString[kind], func(t *testing.T) {
			m := new(dns.Msg).SetUpdate(z.origin)
			m.RRsetNotUsed([]dns.RR{&dns.ANY{Hdr: dns.RR_Header{Name: z.origin, Rrtype: kind}}})
			r := UpdateRequest{Origin: z.origin, Prerequisites: m.Answer}
			_, code := parseUpdate(m)
			want := UpdateError(dns.RcodeFormatError)
			if check, commit := r.Check(published), s.CommitUpdate(t.Context(), r); code != int(want) || !errors.Is(check, want) || !errors.Is(commit, want) {
				t.Fatal(code, check, commit)
			}
		})
	}
	for _, kind := range kinds {
		var set []dns.RR
		owner := z.origin
		for _, rr := range published {
			if kind == dns.TypeNSEC3 && rr.Header().Rrtype == kind && len(set) == 0 {
				owner = rr.Header().Name
			}
			if rr.Header().Rrtype == kind && rr.Header().Name == owner {
				set = append(set, dns.Copy(rr))
			}
		}
		if len(set) == 0 {
			t.Fatal("missing", dns.TypeToString[kind])
		}
		for _, tc := range []struct {
			name string
			add  func(*dns.Msg, []dns.RR)
			want error
		}{
			{"exists", (*dns.Msg).RRsetUsed, nil},
			{"exact", (*dns.Msg).Used, nil},
			{"absent", (*dns.Msg).RRsetNotUsed, UpdateError(dns.RcodeYXRrset)},
		} {
			t.Run(dns.TypeToString[kind]+"/"+tc.name, func(t *testing.T) {
				m := new(dns.Msg).SetUpdate(z.origin)
				tc.add(m, set)
				wire, e := m.Pack()
				var decoded dns.Msg
				if e != nil || decoded.Unpack(wire) != nil {
					t.Fatal(e)
				}
				r, code := parseUpdate(&decoded)
				if code != 0 {
					t.Fatal(dns.RcodeToString[code])
				}
				if check, commit := r.Check(published), s.CommitUpdate(t.Context(), r); !errors.Is(check, tc.want) || !errors.Is(commit, tc.want) {
					t.Fatal(check, commit)
				}
			})
		}
	}
	m := new(dns.Msg).SetUpdate(z.origin)
	m.RRsetUsed([]dns.RR{signals[0]})
	m.Insert([]dns.RR{dns.Copy(records[1])})
	m.Ns[0].Header().Ttl++
	r, code := parseUpdate(m)
	if code != 0 {
		t.Fatal(code)
	}
	if err = s.CommitUpdate(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	input, rev, ok := s.ZoneInput(z.origin)
	if !ok || rev != 2 || len(input.Records) != len(records) {
		t.Fatal(rev, len(input.Records))
	}
	// The policy owns these apex RRsets: no update can add to, replace or
	// delete them, nor store a record that a later policy would publish.
	if mode != dnssec.NSEC {
		return
	}
	removal, err := dnssec.DeleteSignals(z.origin, 300)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []uint16{dns.TypeCDS, dns.TypeCDNSKEY, dns.TypeZONEMD} {
		same := slices.IndexFunc(published, func(rr dns.RR) bool { return rr.Header().Rrtype == kind })
		other := dns.RR(&dns.ZONEMD{Hdr: dns.RR_Header{Name: z.origin, Rrtype: kind, Class: dns.ClassINET, Ttl: 60}, Serial: 9, Scheme: 1, Hash: 1, Digest: strings.Repeat("00", 48)})
		if i := slices.IndexFunc(removal, func(rr dns.RR) bool { return rr.Header().Rrtype == kind }); i >= 0 {
			other = removal[i]
		}
		for name, change := range map[string]func(*dns.Msg){
			"same":   func(m *dns.Msg) { m.Insert([]dns.RR{dns.Copy(published[same])}) },
			"other":  func(m *dns.Msg) { m.Insert([]dns.RR{dns.Copy(other)}) },
			"delete": func(m *dns.Msg) { m.RemoveRRset([]dns.RR{dns.Copy(other)}) },
		} {
			t.Run("generated/"+dns.TypeToString[kind]+"/"+name, func(t *testing.T) {
				m := new(dns.Msg).SetUpdate(z.origin)
				change(m)
				r, code := parseUpdate(m)
				if code != 0 {
					t.Fatal(code)
				}
				if err := s.CommitUpdate(t.Context(), r); !errors.Is(err, UpdateError(dns.RcodeRefused)) {
					t.Fatal(err)
				}
				if input, rev, _ := s.ZoneInput(z.origin); rev != 2 || len(input.Records) != len(records) {
					t.Fatal("stored", rev, len(input.Records))
				}
			})
		}
	}
	if err = s.Commit(t.Context(), 2, "", ZoneConfig{Origin: z.origin, Records: append(slices.Clone(records), removal[0])}); !errors.Is(err, ErrZone) {
		t.Fatal("signal in the input of a signed zone", err)
	}
}

func TestUpdatePrerequisiteOrder(t *testing.T) {
	records := fixtureRecords(t)
	origin := records[0].Header().Name
	soa := dns.Copy(records[0]).(*dns.SOA)
	soa.Serial += 5
	m := new(dns.Msg).SetUpdate(origin)
	m.Used([]dns.RR{soa})
	m.NameNotUsed([]dns.RR{records[0]})
	r, code := parseUpdate(m)
	// RFC 2136 section 3.2.5 compares RRset values after all other checks.
	if err := r.Check(records); code != 0 || !errors.Is(err, UpdateError(dns.RcodeYXDomain)) {
		t.Fatal(code, err)
	}
	r.Prerequisites = r.Prerequisites[:1]
	if err := r.Check(records); !errors.Is(err, UpdateError(dns.RcodeNXRrset)) {
		t.Fatal(err)
	}
}

func TestUpdateSerialSteps(t *testing.T) {
	records := fixtureRecords(t)
	origin := records[0].Header().Name
	start := records[0].(*dns.SOA).Serial
	step := func(serial uint32) dns.RR {
		soa := dns.Copy(records[0]).(*dns.SOA)
		soa.Serial = serial
		return soa
	}
	r := UpdateRequest{Origin: origin, Changes: []dns.RR{step(start + 1<<30), step(start + 1<<31), step(start + 1<<31 - 1)}}
	got, changed, err := r.Apply(records)
	if err != nil || !changed {
		t.Fatal(err, changed)
	}
	// The second step follows the first, but not the serial of the zone.
	if serial := got[0].(*dns.SOA).Serial; serial != start+1<<31-1 || !transfer.SerialAfter(serial, start) {
		t.Fatal(serial)
	}
}
