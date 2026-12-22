package authdns

import (
	"errors"
	"testing"
	"time"

	"github.com/djylb/authdns/dnssec"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

// Fake advances monotonically. Offset only the wall clock read by the server.
type signingClock struct {
	*timeshim.Fake
	offset time.Duration
}

func (c *signingClock) Now() time.Time { return c.Fake.Now().Add(c.offset) }

func checkServingWindow(t *testing.T, server *Server, zone *Zone, active bool) {
	t.Helper()
	if server.Ready(0, 0, zone.origin) != active || server.Ready(0, time.Hour, zone.origin) != active {
		t.Errorf("readiness, want active=%v", active)
	}
	if (server.TransferView(zone.origin) != nil) != active {
		t.Errorf("transfer, want active=%v", active)
	}
	for _, do := range []bool{false, true} {
		for _, name := range []string{"www.example.test.", "alias.other.example.test."} {
			reply := server.Answer(t.Context(), question(name, dns.TypeA, do), Client{})
			if active && (reply.Rcode != dns.RcodeSuccess || len(reply.Answer) == 0) ||
				!active && (reply.Rcode != dns.RcodeServerFailure || len(reply.Answer) != 0) {
				t.Errorf("active=%v, DO=%v, reply %s", active, do, reply)
			}
		}
	}
	_, recordsErr := zone.ExportRecords()
	_, snapshotErr := zone.ExportSnapshot()
	for _, err := range []error{recordsErr, snapshotErr} {
		if active && err != nil || !active && !errors.Is(err, dnssec.ErrInactive) {
			t.Errorf("active=%v, export error %v", active, err)
		}
	}
}

func exerciseWindow(t *testing.T, zone *Zone, clock *signingClock) {
	t.Helper()
	alias, err := Compile(ZoneConfig{Origin: "other.example.test.", Records: recordsFor(t, `
other.example.test. 300 IN SOA ns.example.test. hostmaster.other.example.test. 1 3600 600 86400 30
other.example.test. 300 IN NS ns.example.test.
alias.other.example.test. 60 IN CNAME www.example.test.
`)})
	if err != nil {
		t.Fatal(err)
	}
	server := New(Config{Clock: clock, Limits: noLimits})
	if err = server.Replace(zone, alias); err != nil {
		t.Fatal(err)
	}
	checkServingWindow(t, server, zone, false)
	clock.Advance(time.Hour)
	checkServingWindow(t, server, zone, true)
	t.Run("clock moves backwards after readiness", func(t *testing.T) {
		clock.offset = -time.Second
		checkServingWindow(t, server, zone, false)
		clock.offset = 0
		checkServingWindow(t, server, zone, true)
	})
	clock.Advance(40 * 24 * time.Hour)
	checkServingWindow(t, server, zone, false)
}

func TestExternalKeySetOneHourEarly(t *testing.T) {
	_, source, now := fixtureServer(t, false)
	clock := &signingClock{Fake: now}
	ksk, err := dnssec.GenerateRole(source.origin, dns.ED25519, 300, dnssec.KeySigning)
	if err != nil {
		t.Fatal(err)
	}
	zsk, err := dnssec.GenerateRole(source.origin, dns.ED25519, 300, dnssec.ZoneSigning)
	if err != nil {
		t.Fatal(err)
	}
	holder := timeshim.NewFake(clock.Now().Add(time.Hour + 5*time.Minute))
	keys, err := dnssec.SignKeySet(dnssec.Config{Clock: holder, Keys: []dnssec.Key{ksk, zsk}})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := dnssec.New(dnssec.Config{Clock: clock, Keys: []dnssec.Key{zsk}, SignedKeys: keys.Records})
	if err != nil {
		t.Fatal(err)
	}
	zone, err := Compile(ZoneConfig{Origin: source.origin, Records: source.Records(), Signer: signer, Transfer: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = signer.Sign(signer.KeyRecords()); !errors.Is(err, dnssec.ErrInactive) {
		t.Fatal("future key set", err)
	}
	exerciseWindow(t, zone, clock)
	t.Run("expired key set refuses signing and export", func(t *testing.T) {
		if _, err := signer.Sign(signer.KeyRecords()); !errors.Is(err, dnssec.ErrInactive) {
			t.Fatal(err)
		}
		if _, err := zone.ExportRecords(); !errors.Is(err, dnssec.ErrInactive) {
			t.Fatal(err)
		}
	})
}

func TestPreSignedOneHourEarly(t *testing.T) {
	_, source, now := fixtureServer(t, true)
	image, err := source.ExportRecords()
	if err != nil {
		t.Fatal(err)
	}
	clock := &signingClock{Fake: timeshim.NewFake(now.Now().Add(-time.Hour - 5*time.Minute))}
	cfg := SignedZoneConfig{Origin: source.origin, Records: image, Trust: []*dns.DS{anchor(t, source.signer.(*dnssec.Signer))}, Clock: clock, Transfer: true}
	if _, err = CompileSigned(cfg); err != nil {
		t.Fatal("offline load before inception", err)
	}
	cfg.Now = now.Now()
	zone, err := CompileSigned(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !zone.image.Expired(clock.Now()) || zone.image.Expired(now.Now()) {
		t.Fatal("transfer snapshot ignored inception")
	}
	exerciseWindow(t, zone, clock)
	cfg.Now = time.Time{}
	if _, err = CompileSigned(cfg); err != nil {
		t.Fatal("offline load of expired image", err)
	}
}
