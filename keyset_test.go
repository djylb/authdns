package authdns

import (
	"crypto"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/djylb/authdns/dnssec"
	"github.com/djylb/authdns/transfer"
	"github.com/miekg/dns"
)

// A server that holds only the zone-signing key must answer so that a resolver
// can validate from the parent DS record.
func TestZoneSigningKeyOnly(t *testing.T) {
	server, _, clock := fixtureServer(t, false)
	ksk, err := dnssec.GenerateRole("example.test.", dns.ECDSAP256SHA256, 300, dnssec.KeySigning)
	if err != nil {
		t.Fatal(err)
	}
	zsk, err := dnssec.GenerateRole("example.test.", dns.ECDSAP256SHA256, 300, dnssec.ZoneSigning)
	if err != nil {
		t.Fatal(err)
	}
	signals, err := dnssec.ChildSignals([]dnssec.Key{ksk}, 0)
	if err != nil {
		t.Fatal(err)
	}
	public := zsk
	public.Private = nil
	set, err := dnssec.SignKeySet(dnssec.Config{Clock: clock, Keys: []dnssec.Key{ksk, public}, Signals: signals, Validity: 30 * 24 * time.Hour, RefreshBefore: 15 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	signing := dnssec.Config{Clock: clock, Keys: []dnssec.Key{zsk}, SignedKeys: set.Records}
	signer, err := dnssec.New(signing)
	if err != nil {
		t.Fatal(err)
	}
	// The signer is the only source of the signals.
	records := append(fixtureRecords(t), signals[0])
	if _, err = Compile(ZoneConfig{Origin: "example.test.", Records: records, Signer: signer, Denial: dnssec.NSEC3, Transfer: true}); !errors.Is(err, ErrZone) {
		t.Fatal(err)
	}
	zone, err := Compile(ZoneConfig{Origin: "example.test.", Records: records[:len(records)-1], Signer: signer, Denial: dnssec.NSEC3, Transfer: true})
	if err != nil {
		t.Fatal(err)
	}
	if err = server.Publish(zone); err != nil {
		t.Fatal(err)
	}
	if trust := ksk.DNSKEY.ToDS(dns.SHA256); !dns.IsDuplicate(trust, anchor(t, signer)) {
		t.Fatal("the trust anchor is not the key-signing key")
	}
	keys := trustFixtureKeys(t, server, zone, clock.Now())
	for _, q := range []*dns.Msg{
		question("www.example.test.", dns.TypeA, true), question("any.wild.example.test.", dns.TypeA, true),
		question("missing.example.test.", dns.TypeA, true), question("www.example.test.", dns.TypeTXT, true),
		question("example.test.", dns.TypeCDS, true), question("example.test.", dns.TypeCDNSKEY, true),
	} {
		reply := signedWireReply(t, server, q)
		verifySignedRecords(t, sectionRecords(reply), keys, clock.Now(), nil)
	}
	trust, err := signer.DS(0)
	if err != nil {
		t.Fatal(err)
	}
	image, err := zone.ExportRecords()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = CompileSigned(SignedZoneConfig{Origin: zone.origin, Records: image, Now: clock.Now(), Trust: trust}); err != nil {
		t.Fatal("exported image", err)
	}
	if server.TransferView(zone.origin) == nil || !server.RefreshAt(zone.origin).Equal(clock.Now().Add(23*time.Hour)) {
		t.Fatal("transfer image", server.RefreshAt(zone.origin))
	}

	_, _, until := signer.KeyLifetime()
	if !server.Ready(0, until.Sub(clock.Now())-time.Second, zone.origin) || server.Ready(0, until.Sub(clock.Now()), zone.origin) {
		t.Fatal("readiness ignores the key set lifetime")
	}
	clock.Advance(25 * time.Hour)
	if server.TransferView(zone.origin) != nil {
		t.Fatal("offered expired signatures")
	}
	// The end of the key set ends the zone, before and after a restart.
	clock.AdvanceTo(until)
	restarted, err := dnssec.New(signing)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Compile(ZoneConfig{Origin: zone.origin, Records: fixtureRecords(t), Signer: restarted, Transfer: true})
	if err != nil {
		t.Fatal(err)
	}
	second := New(Config{Clock: clock, Limits: noLimits})
	if err = second.Publish(again); err != nil {
		t.Fatal(err)
	}
	for _, s := range []*Server{server, second} {
		for _, kind := range []uint16{dns.TypeDNSKEY, dns.TypeSOA} {
			if reply := signedWireReply(t, s, question(zone.origin, kind, true)); reply.Rcode != dns.RcodeServerFailure {
				t.Fatal("served an expired zone", reply)
			}
		}
		if s.TransferView(zone.origin) != nil || s.Ready(0, 0, zone.origin) {
			t.Fatal("offered an expired zone")
		}
	}
}

// Secondaries keep the image of a serial, so other signing keys need a new one.
func TestSigningKeysNeedSerial(t *testing.T) {
	server, _, clock := fixtureServer(t, false)
	first, err := dnssec.Generate("example.test.", dns.ED25519, 300)
	if err != nil {
		t.Fatal(err)
	}
	second, err := dnssec.Generate("example.test.", dns.ED25519, 300)
	if err != nil {
		t.Fatal(err)
	}
	publish := func(active, idle dnssec.Key) error {
		idle.Role = dnssec.Standby
		signer, signerErr := dnssec.New(dnssec.Config{Clock: clock, Keys: []dnssec.Key{active, idle}})
		if signerErr != nil {
			t.Fatal(signerErr)
		}
		zone, compileErr := Compile(ZoneConfig{Origin: "example.test.", Records: fixtureRecords(t), Signer: signer, Transfer: true})
		if compileErr != nil {
			t.Fatal(compileErr)
		}
		return server.Publish(zone)
	}
	if err = publish(first, second); err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Hour)
	if err = publish(first, second); err != nil {
		t.Fatal("renewed signatures", err)
	}
	if err = publish(second, first); !errors.Is(err, transfer.ErrSerial) {
		t.Fatal("other signing key", err)
	}
}

func anchor(t *testing.T, signer *dnssec.Signer) *dns.DS {
	t.Helper()
	ds, err := signer.DS(0)
	if err != nil || len(ds) != 1 {
		t.Fatal(ds, err)
	}
	return ds[0]
}

// Every step of a key change must validate from the DS set the parent holds
// then, with answers from servers of the current and the previous step.
func TestKeyChangeEndToEnd(t *testing.T) {
	_, _, clock := fixtureServer(t, false)
	handles := make(map[string]crypto.Signer)
	generate := func(algorithm uint8, role dnssec.Role) dnssec.Key {
		key, err := dnssec.GenerateRole("example.test.", algorithm, 300, role)
		if err != nil {
			t.Fatal(err)
		}
		handles[key.DNSKEY.PublicKey] = key.Private
		return key
	}
	var state dnssec.State
	var parent []*dns.DS
	previous := New(Config{Clock: clock, Limits: noLimits})
	publish := func() {
		t.Helper()
		config := ZoneConfig{Origin: "example.test.", Records: fixtureRecords(t)}
		if len(state.Keys) != 0 {
			signals, err := state.Signals(0)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := dnssec.New(dnssec.Config{Clock: clock, Signals: signals, Keys: state.SignerKeys(func(key dns.DNSKEY) crypto.Signer { return handles[key.PublicKey] })})
			if err != nil {
				t.Fatal(err)
			}
			config.Signer = signer
		}
		zone, err := Compile(config)
		if err != nil {
			t.Fatal(err)
		}
		server := New(Config{Clock: clock, Limits: noLimits})
		if err = server.Publish(zone); err != nil {
			t.Fatal(err)
		}
		if len(parent) != 0 {
			validateChain(t, server, server, parent, clock.Now())
			validateChain(t, server, previous, parent, clock.Now())
			validateChain(t, previous, server, parent, clock.Now())
		}
		previous = server
	}
	settle := func() {
		t.Helper()
		publish()
		for state.Phase != dnssec.Stable {
			step := state.Step
			observed := make([]dns.DS, len(parent))
			for i, ds := range parent {
				observed[i] = *ds
			}
			var wait dnssec.Wait
			var advanceErr error
			state, wait, advanceErr = state.Advance(dnssec.Observation{Now: clock.Now(), Applied: step, Parent: []dnssec.ParentServer{{Known: true, DS: observed}}}, dnssec.Timing{})
			if advanceErr != nil {
				t.Fatal(advanceErr)
			}
			if state.Step != step {
				publish()
			}
			switch wait.For {
			case dnssec.WaitCaches:
				clock.AdvanceTo(wait.Until)
			case dnssec.WaitParent:
				var err error
				if parent, err = state.ParentDS(0); err != nil {
					t.Fatal(err)
				}
				if len(parent) != 0 {
					validateChain(t, previous, previous, parent, clock.Now())
				}
			default:
			}
		}
	}
	ksk := generate(dns.ED25519, dnssec.KeySigning)
	for _, keys := range [][]dnssec.Key{
		{ksk, generate(dns.ED25519, dnssec.ZoneSigning)},
		{ksk, generate(dns.ED25519, dnssec.ZoneSigning)},
		{generate(dns.ED25519, dnssec.Combined)},
		{generate(dns.ECDSAP256SHA256, dnssec.KeySigning), generate(dns.ECDSAP256SHA256, dnssec.ZoneSigning)},
	} {
		var err error
		if state, err = state.Change(keys); err != nil {
			t.Fatal(err)
		}
		settle()
		if len(state.Keys) != len(keys) || len(parent) != 1 {
			t.Fatal(state, parent)
		}
	}
	state = state.Disable()
	settle()
	if len(state.Keys) != 0 || len(parent) != 0 {
		t.Fatal("still signed")
	}
}

// validateChain takes the key set from one server and the data from another.
func validateChain(t *testing.T, keyServer, dataServer *Server, trust []*dns.DS, now time.Time) {
	t.Helper()
	collect := func(server *Server, name string, kind uint16) ([]dns.RR, []*dns.RRSIG) {
		var set []dns.RR
		var signatures []*dns.RRSIG
		for _, rr := range signedWireReply(t, server, question(name, kind, true)).Answer {
			if sig, ok := rr.(*dns.RRSIG); ok {
				signatures = append(signatures, sig)
			} else {
				set = append(set, rr)
			}
		}
		return set, signatures
	}
	verified := func(set []dns.RR, signatures []*dns.RRSIG, key *dns.DNSKEY) bool {
		return slices.ContainsFunc(signatures, func(sig *dns.RRSIG) bool {
			return sig.ValidityPeriod(now) && dnssec.Verify(sig, key, set) == nil
		})
	}
	keys, keySignatures := collect(keyServer, "example.test.", dns.TypeDNSKEY)
	data, dataSignatures := collect(dataServer, "www.example.test.", dns.TypeA)
	trusted, signed := false, false
	for _, rr := range keys {
		key := rr.(*dns.DNSKEY)
		trusted = trusted || trustedDNSKEY(key, trust) && verified(keys, keySignatures, key)
		signed = signed || verified(data, dataSignatures, key)
	}
	if !trusted || !signed {
		t.Fatalf("no chain from the DS: keys %t, data %t", trusted, signed)
	}
}
