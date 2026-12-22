package dnssec

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

func splitKeys(t *testing.T, algorithm uint8) (Key, Key) {
	t.Helper()
	ksk, err := GenerateRole("example.", algorithm, 3600, KeySigning)
	if err != nil {
		t.Fatal(err)
	}
	zsk, err := GenerateRole("example.", algorithm, 3600, ZoneSigning)
	if err != nil {
		t.Fatal(err)
	}
	return ksk, zsk
}

func publicOnly(keys ...Key) []Key {
	keys = slices.Clone(keys)
	for i := range keys {
		keys[i].Private = nil
	}
	return keys
}

func TestSignedKeySet(t *testing.T) {
	clock := timeshim.NewFake(time.Date(2026, time.December, 22, 0, 0, 0, 0, time.UTC))
	ksk, zsk := splitKeys(t, dns.ED25519)
	signals, err := ChildSignals([]Key{ksk}, 0)
	if err != nil {
		t.Fatal(err)
	}
	holder := Config{Clock: clock, Keys: append(publicOnly(zsk), ksk), Signals: signals, Validity: 30 * 24 * time.Hour, RefreshBefore: 15 * 24 * time.Hour}
	set, err := SignKeySet(holder)
	if err != nil {
		t.Fatal(err)
	}
	if want := clock.Now().Add(15 * 24 * time.Hour); len(set.Records) != 7 || !set.RefreshAt.Equal(want) {
		t.Fatal(len(set.Records), set.RefreshAt)
	}
	config := Config{Clock: clock, Keys: []Key{zsk}, SignedKeys: set.Records}
	server, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	ds, err := server.DS(0)
	if err != nil || len(ds) != 1 || ds[0].KeyTag != ksk.DNSKEY.KeyTag() {
		t.Fatal(ds, err)
	}
	for _, records := range splitKeyRecords(server.KeyRecords()) {
		signatures, signErr := server.Sign(records)
		if signErr != nil || len(signatures) != 1 || Verify(signatures[0].(*dns.RRSIG), &ksk.DNSKEY, records) != nil {
			t.Fatal(records, signErr)
		}
	}
	data := parseRecords(t, "www.example. 60 IN A 192.0.2.1")
	signatures, err := server.Sign(data)
	if err != nil || len(signatures) != 1 || Verify(signatures[0].(*dns.RRSIG), &zsk.DNSKEY, data) != nil {
		t.Fatal(err)
	}
	other := []dns.RR{&dns.DNSKEY{Hdr: ksk.DNSKEY.Hdr, Flags: 257, Protocol: 3, Algorithm: ksk.DNSKEY.Algorithm, PublicKey: ksk.DNSKEY.PublicKey}}
	if _, err = server.Sign(other); !errors.Is(err, ErrRRset) {
		t.Fatal("a different key set got the imported signature", err)
	}

	// The refresh deadline first follows the server's own signatures, then the
	// imported ones.
	if at, e := server.RefreshAt(nil); e != nil || !at.Equal(clock.Now().Add(23*time.Hour)) {
		t.Fatal(at, e)
	}
	refresh, _, until := server.KeyLifetime()
	if want := clock.Now().Add(30 * 24 * time.Hour); !until.Equal(want) || !refresh.Equal(want.Add(-time.Hour)) {
		t.Fatal(refresh, until)
	}
	config.NextChange = clock.Now().Add(time.Hour)
	if server, err = New(config); err != nil {
		t.Fatal(err)
	}
	if at, e := server.RefreshAt(nil); e != nil || !at.Equal(config.NextChange) {
		t.Fatal(at, e)
	}
	clock.AdvanceTo(until)
	// Any clock can load the set and learns the same lifetime.
	for _, now := range []time.Time{until, until.Add(24 * time.Hour), until.Add(-31 * 24 * time.Hour)} {
		config.Clock = timeshim.NewFake(now)
		if server, err = New(config); err != nil {
			t.Fatal(now, err)
		}
		if _, _, end := server.KeyLifetime(); !end.Equal(until) {
			t.Fatal(now, end)
		}
	}
}

func TestSignedKeySetValidation(t *testing.T) {
	clock := timeshim.NewFake(time.Date(2026, time.December, 22, 0, 0, 0, 0, time.UTC))
	ksk, zsk := splitKeys(t, dns.ED25519)
	_, foreign := splitKeys(t, dns.ED25519)
	set, err := SignKeySet(Config{Clock: clock, Keys: append(publicOnly(zsk), ksk)})
	if err != nil {
		t.Fatal(err)
	}
	signals, err := ChildSignals([]Key{ksk}, 0)
	if err != nil {
		t.Fatal(err)
	}
	valid := Config{Clock: clock, Keys: []Key{zsk}, SignedKeys: set.Records}
	for name, mutate := range map[string]func(*Config){
		"local key-signing key": func(c *Config) { c.Keys = []Key{ksk, zsk} },
		"signals":               func(c *Config) { c.Signals = signals },
		"key outside the set":   func(c *Config) { c.Keys = []Key{foreign} },
		"no local signer":       func(c *Config) { zsk := zsk; zsk.Role = Standby; c.Keys = []Key{zsk} },
		"public-only signer":    func(c *Config) { c.Keys = publicOnly(zsk) },
		"missing signature":     func(c *Config) { c.SignedKeys = c.SignedKeys[:2] },
		"missing key":           func(c *Config) { c.SignedKeys = c.SignedKeys[1:] },
		"unsigned signal":       func(c *Config) { c.SignedKeys = append(c.SignedKeys, signals[0]) },
		"foreign type":          func(c *Config) { c.SignedKeys = append(c.SignedKeys, parseRecords(t, "example. 60 IN A 192.0.2.1")...) },
		"foreign owner": func(c *Config) {
			for _, rr := range c.SignedKeys {
				rr.Header().Name = "other."
			}
		},
	} {
		config := valid
		config.SignedKeys = make([]dns.RR, len(set.Records))
		for i, rr := range set.Records {
			config.SignedKeys[i] = dns.Copy(rr)
		}
		mutate(&config)
		if _, err = New(config); err == nil {
			t.Error("accepted", name)
		}
	}
	if _, err = New(valid); err != nil {
		t.Fatal(err)
	}
	if _, err = SignKeySet(Config{Clock: clock, Keys: publicOnly(ksk, zsk)}); !errors.Is(err, ErrKey) {
		t.Fatal(err)
	}
}

func TestStandbyKey(t *testing.T) {
	_, active, clock := testSigner(t, dns.ED25519, 8)
	standby := publicOnly(active)[0]
	next, err := Generate("example.", dns.ED25519, 3600)
	if err != nil {
		t.Fatal(err)
	}
	standby.DNSKEY.PublicKey, standby.Role = next.DNSKEY.PublicKey, Standby
	signer, err := New(Config{Clock: clock, Keys: []Key{active, standby}})
	if err != nil {
		t.Fatal(err)
	}
	signatures, err := signer.Sign(signer.KeyRecords())
	if err != nil || len(signer.KeyRecords()) != 2 || len(signatures) != 1 {
		t.Fatal(signatures, err)
	}
	foreign, err := Generate("example.", dns.ECDSAP256SHA256, 3600)
	if err != nil {
		t.Fatal(err)
	}
	foreign.Role = Standby
	if _, err = New(Config{Clock: clock, Keys: []Key{active, foreign}}); !errors.Is(err, ErrInactive) {
		t.Fatal("published an algorithm that signs nothing", err)
	}
}

func TestSignedKeySetWindowAcrossWrap(t *testing.T) {
	// DNSKEY expires first. A later CDS signature sets the start of service.
	wrap := time.Unix(1<<32, 0)
	holder := timeshim.NewFake(wrap.Add(-2 * time.Hour))
	ksk, zsk := splitKeys(t, dns.ED25519)
	signals, err := ChildSignals([]Key{ksk}, 0)
	if err != nil {
		t.Fatal(err)
	}
	config := Config{Clock: holder, Keys: append(publicOnly(zsk), ksk), Signals: signals, Validity: 3 * time.Hour}
	first, err := SignKeySet(config)
	if err != nil {
		t.Fatal(err)
	}
	holder.AdvanceTo(wrap.Add(5 * time.Minute))
	second, err := SignKeySet(config)
	if err != nil {
		t.Fatal(err)
	}
	for i, rr := range second.Records {
		if sig, ok := rr.(*dns.RRSIG); ok && sig.TypeCovered == dns.TypeCDS {
			first.Records[i] = sig
		}
	}
	clock := timeshim.NewFake(wrap.Add(-time.Second))
	signer, err := New(Config{Clock: clock, Keys: []Key{zsk}, SignedKeys: first.Records, RefreshBefore: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	refresh, from, until := signer.KeyLifetime()
	if !from.Equal(wrap) || !until.Equal(wrap.Add(time.Hour)) || !refresh.Equal(until.Add(-time.Minute)) {
		t.Fatal(refresh, from, until)
	}
	prepared, err := signer.PrepareSet(baseRecords(t)[:1])
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{wrap.Add(-time.Second), wrap, until} {
		clock.AdvanceTo(at)
		_, signErr := prepared.Sign(ksk.DNSKEY.Hdr.Name)
		_, refreshErr := signer.RefreshAt(first.Records)
		if at.Equal(wrap) {
			if signErr != nil || refreshErr != nil {
				t.Fatal(at, signErr, refreshErr)
			}
		} else if !errors.Is(signErr, ErrInactive) || !errors.Is(refreshErr, ErrInactive) {
			t.Fatal(at, signErr, refreshErr)
		}
	}
}
