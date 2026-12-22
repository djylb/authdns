package dnssec

import (
	"crypto"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestRolloverPhases(t *testing.T) {
	_, old, clock := testSigner(t, dns.ED25519, 8)
	next, err := GenerateRole("example.", dns.ED25519, 3600, Combined)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := PlanRotation(clock.Now(), 3600, 86400, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	r := Rollover{Old: old, Next: next, Plan: plan}
	for _, at := range []time.Time{plan.PublishNewAt, plan.ActivateNewAfter, plan.RetireOldAfter} {
		clock.AdvanceTo(at)
		keys, _, keyErr := r.Keys(at)
		if keyErr != nil || len(keys) != 2 || !keys[0].RetireAt.IsZero() {
			t.Fatal("early retirement", keyErr)
		}
		if _, err = New(Config{Keys: keys, Clock: clock}); err != nil {
			t.Fatal(err)
		}
	}
	r.ParentConfirmedAt = plan.ActivateNewAfter
	keys, deadline, err := r.Keys(plan.RetireOldAfter)
	if err != nil || !deadline.Equal(plan.RemoveOldAfter) || keys[0].active(plan.RetireOldAfter, dns.TypeDNSKEY) {
		t.Fatal("retirement", err)
	}
	keys, _, err = r.Keys(plan.RemoveOldAfter)
	if err != nil || len(keys) != 1 {
		t.Fatal("removal", err)
	}
	signals, err := ChildSignals(keys, 0)
	if err != nil || len(signals) != 2 || signals[0].(*dns.CDS).KeyTag != next.DNSKEY.KeyTag() {
		t.Fatal("signals", err)
	}
}

func TestAlgorithmMigration(t *testing.T) {
	_, _, clock := testSigner(t, dns.ED25519, 8)
	plan, err := PlanRotation(clock.Now(), 300, 86400, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var rolls []Rollover
	for _, role := range []Role{KeySigning, ZoneSigning} {
		old, e := GenerateRole("example.", dns.ED25519, 300, role)
		if e != nil {
			t.Fatal(e)
		}
		next, e := GenerateRole("example.", dns.ECDSAP256SHA256, 300, role)
		if e != nil {
			t.Fatal(e)
		}
		store := NewMemoryKeys(map[string]crypto.Signer{"next": next.Private})
		next.Private = nil
		next, e = OpenKey(t.Context(), store, "next", next)
		if e != nil {
			t.Fatal(e)
		}
		rolls = append(rolls, Rollover{Old: old, Next: next, Plan: plan})
	}
	cfg := Config{Clock: clock}
	signer, err := NewRotating(cfg, rolls...)
	if err != nil {
		t.Fatal(err)
	}
	data := parseRecords(t, "www.example. 60 IN A 192.0.2.10")
	for _, set := range [][]dns.RR{data, signer.DNSKEYs()} {
		sigs, e := signer.Sign(set)
		if e != nil || len(sigs) != 2 || sigs[0].(*dns.RRSIG).Algorithm == sigs[1].(*dns.RRSIG).Algorithm {
			t.Fatal(sigs, e)
		}
		if at, e := signer.RefreshAt(sigs); e != nil || !at.Equal(plan.ActivateNewAfter) {
			t.Fatal(at, e)
		}
	}
	clock.AdvanceTo(plan.RemoveOldAfter)
	signer, err = NewRotating(cfg, rolls...)
	if err != nil || len(signer.DNSKEYs()) != 4 {
		t.Fatal("removed before parent confirmation", err)
	}
	for i := range rolls {
		rolls[i].ParentConfirmedAt = plan.ActivateNewAfter
	}
	signer, err = NewRotating(cfg, rolls...)
	if err != nil || len(signer.DNSKEYs()) != 2 {
		t.Fatal("failed migration", err)
	}
	if _, e := New(Config{Clock: clock, Keys: []Key{rolls[0].Old, rolls[1].Next}}); e == nil {
		t.Fatal("partial algorithm coverage")
	}
}

func TestDeleteSignals(t *testing.T) {
	records, err := DeleteSignals("EXAMPLE.", 300)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 {
		t.Fatal(records)
	}
	for i, text := range []string{"example. 300 IN CDS 0 0 0 00", "example. 300 IN CDNSKEY 0 3 0 AA=="} {
		want, parseErr := dns.NewRR(text)
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		if records[i].String() != want.String() {
			t.Fatalf("got %s, want %s", records[i], want)
		}
	}
}
