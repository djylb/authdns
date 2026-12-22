package catalogzone

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/djylb/authdns"
	"github.com/djylb/authdns/transfer"
	"github.com/miekg/dns"
)

func authority(name string, serial uint32) []dns.RR {
	return []dns.RR{
		&dns.SOA{Hdr: dns.RR_Header{Name: name, Class: dns.ClassINET, Rrtype: dns.TypeSOA}, Ns: "ns.example.net.", Mbox: "admin.example.", Serial: serial},
		&dns.NS{Hdr: dns.RR_Header{Name: name, Class: dns.ClassINET, Rrtype: dns.TypeNS}, Ns: "ns.example.net."},
	}
}

func TestMigration(t *testing.T) {
	c := new(Consumer)
	server := authdns.New(authdns.Config{})
	member := Member{ID: "unique", Origin: dns.CanonicalName(t.Name()), Groups: [][]string{{"blue"}, {"we", "st"}, {"west"}}}
	build := func(name string, serial uint32) *transfer.Snapshot {
		snap, err := Build(name, authority(name, serial), []Member{member})
		if err != nil {
			t.Fatal(err)
		}
		return snap
	}
	var got string
	var reset bool
	load := func(ctx context.Context, name string, m Member, fresh bool) (*authdns.Zone, error) {
		if !slices.EqualFunc(m.Groups, member.Groups, slices.Equal[[]string]) {
			t.Fatal(m)
		}
		m.Groups[0][0] = "changed"
		got, reset = name, fresh
		return authdns.Compile(authdns.ZoneConfig{Origin: m.Origin, Records: authority(m.Origin, 1)})
	}
	a := build("a.", 1)
	b := build("b.", ^uint32(0))
	if _, err := c.Apply(t.Context(), 1, []*transfer.Snapshot{a}, load); err != nil || !reset {
		t.Fatal(err)
	}
	if clashes, err := c.Apply(t.Context(), 2, []*transfer.Snapshot{b, a}, load); err != nil || got != "a." || len(clashes) != 1 || reset {
		t.Fatal(err)
	}
	member.TransferTo = "b."
	if _, err := c.Apply(t.Context(), 3, []*transfer.Snapshot{build("a.", 1), b}, load); err == nil {
		t.Fatal("changed members without advancing serial")
	}
	if _, err := c.Apply(t.Context(), 3, []*transfer.Snapshot{build("a.", 2), b}, load); err != nil || got != "a." || reset {
		t.Fatal(err)
	}
	a = build("a.", 2)
	restored, e := Restore(t.Context(), c.Checkpoint(), []*transfer.Snapshot{a, b}, load)
	if e != nil || got != "a." {
		t.Fatal(e, got)
	}
	c = restored
	member.TransferTo = ""
	b = build("b.", 0)
	if _, err := c.Apply(t.Context(), 4, []*transfer.Snapshot{a, b}, load); err != nil || got != "b." || reset {
		t.Fatal(err, got)
	}
	bad, err := transfer.NewSnapshot("b.", authority("b.", 2))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Apply(t.Context(), 5, []*transfer.Snapshot{bad}, load); err == nil {
		t.Fatal("accepted missing version")
	}
	if err = server.Reload(t.Context(), c); err != nil || server.Revision() != 4 {
		t.Fatal(err)
	}
	member.ID = "changed"
	member.TransferTo = ""
	if _, err = c.Apply(t.Context(), 5, []*transfer.Snapshot{build("b.", 3)}, load); err != nil || !reset {
		t.Fatal(err)
	}
	if _, err = c.Apply(t.Context(), 6, nil, load); err != nil {
		t.Fatal(err)
	}
	if err = server.Reload(t.Context(), c); err != nil || server.Revision() != 6 {
		t.Fatal(err)
	}
}

func TestMissingLoader(t *testing.T) {
	if _, err := new(Consumer).Apply(t.Context(), 1, nil, nil); err == nil || errors.Is(err, authdns.ErrRevision) {
		t.Fatal(err)
	}
}
