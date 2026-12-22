package authdns

import (
	"bytes"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func FuzzReply(f *testing.F) {
	server, _, _ := fixtureServer(f, false)
	for _, name := range []string{"www.example.test.", "x.wild.example.test.", "child.example.test."} {
		packet, err := question(name, dns.TypeA, true).Pack()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(packet)
	}
	f.Add([]byte{0})
	f.Fuzz(func(t *testing.T, packet []byte) {
		if len(packet) > 4096 {
			return
		}
		wire, err := server.AppendReply(t.Context(), nil, packet, Client{})
		if err != nil {
			return
		}
		var reply dns.Msg
		if err = reply.Unpack(wire); err != nil || !reply.Response || len(wire) > 1232 {
			t.Fatalf("invalid output: %v", err)
		}
	})
}

func FuzzFastDifferential(f *testing.F) {
	fast, zone, clock := fixtureServer(f, false)
	general := New(Config{Clock: clock, DisableFast: true, DisableLimits: true})
	if err := general.Publish(zone); err != nil {
		f.Fatal(err)
	}
	f.Add("www.example.test.", dns.TypeA, false)
	f.Add("WWW.Example.Test.", dns.TypeAAAA, true)
	f.Fuzz(func(t *testing.T, name string, typeID uint16, edns bool) {
		if len(name) > 255 {
			return
		}
		q := question(name, typeID, edns)
		packet, err := q.Pack()
		if err != nil {
			return
		}
		got, gotErr := fast.AppendReply(t.Context(), nil, packet, Client{})
		want, wantErr := general.AppendReply(t.Context(), nil, packet, Client{})
		if (gotErr == nil) != (wantErr == nil) || !bytes.Equal(got, want) {
			t.Fatalf("fast/general disagree: %v/%v", gotErr, wantErr)
		}
	})
}

func FuzzZoneImport(f *testing.F) {
	f.Add("@ 60 IN TXT \"test\"\n")
	f.Add("$ORIGIN example.test.\nwww 60 IN A 192.0.2.1\n")
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 4096 {
			return
		}
		records, err := ParseZone(strings.NewReader(input), "example.test.", ImportLimits{Bytes: 4096, Records: 128})
		if err != nil {
			return
		}
		var out bytes.Buffer
		if err = WriteZone(&out, records); err != nil {
			t.Fatal(err)
		}
		if _, err = ParseZone(&out, "example.test.", ImportLimits{}); err != nil {
			t.Fatal(err)
		}
	})
}
