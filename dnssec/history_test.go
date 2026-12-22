package dnssec

import (
	"errors"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// restore replaces the state by an older one, as from a backup, and adopts what
// the servers and the parent have. Steps that no server got are lost with it.
func (m *zoneModel) restore(backup State) {
	m.t.Helper()
	o := Observation{Now: m.clock.Now()}
	var keys []Key
	for i := range m.servers {
		n := &m.servers[i]
		if !n.expires.IsZero() {
			return
		}
		o.Latest = max(o.Latest, n.step)
		for _, key := range m.contents[n.step] {
			j := slices.IndexFunc(keys, func(k Key) bool { return samePublicKey(&k.DNSKEY, &key.DNSKEY) })
			if j < 0 {
				keys = append(keys, key)
				continue
			}
			known := keys[j].Role
			keys[j].Role = roleOf(known.signsKeys() || key.Role.signsKeys(), known.signsData() || key.Role.signsData())
		}
	}
	if len(keys) == 0 || slices.ContainsFunc(keys, func(k Key) bool { return m.state.dropped(&k.DNSKEY) }) {
		return
	}
	for i := range m.parents {
		o.Parent = append(o.Parent, ParentServer{Known: true, DS: m.parents[i].ds})
	}
	if backup.Step < o.Latest {
		if same, wait := backup.Advance(o, m.timing); wait.For != WaitAdopt || same.Step != backup.Step {
			m.t.Fatal("an outdated state continued", wait)
		}
	}
	adopted, err := backup.Adopt(keys, o, m.timing)
	if err != nil {
		m.t.Fatal(err)
	}
	if adopted.Step <= o.Latest || adopted.Phase != Stable {
		m.t.Fatalf("%+v", adopted)
	}
	delete(m.contents, adopted.Step)
	m.adopt(adopted)
}

// misdate changes recorded times as if the clock had been far ahead.
func (m *zoneModel) misdate() {
	state := m.state.corrected(m.clock.Now(), m.timing)
	times := []*time.Time{&state.AppliedAt, &state.ConfirmedAt}
	for i := range state.Keys {
		times = append(times, &state.Keys[i].HeldFrom)
	}
	for i := range state.Dropped {
		times = append(times, &state.Dropped[i].ReplacedAt, &state.Dropped[i].GoneAt)
	}
	for _, at := range times {
		if !at.IsZero() {
			*at = at.AddDate(20, 0, 0)
		}
	}
	m.state = state
}

// Every operation can follow every other one at any moment. Answers validate
// except during the reported times, and the zone always settles.
func TestStateHistory(t *testing.T) {
	const (
		change = iota
		replaceData
		disable
		drop
		misdate
		isolate
		restore
		operations
	)
	done := make(map[int]int)
	for seed := range modelSeeds(60) {
		t.Run(strconv.FormatUint(seed, 10), func(t *testing.T) {
			m := newZoneModel(t, seed, modelTiming())
			m.drops.central = m.random.IntN(2) == 0
			m.silent = 2 * m.random.IntN(3)
			pick := func() []Key {
				algorithm := []uint8{dns.ED25519, dns.ECDSAP256SHA256}[m.random.IntN(2)]
				if m.random.IntN(3) == 0 {
					return []Key{m.key(algorithm, Combined)}
				}
				keys := []Key{m.key(algorithm, KeySigning), m.key(algorithm, ZoneSigning)}
				if m.random.IntN(3) == 0 {
					keys = append(keys, m.key(algorithm, KeySigning))
				}
				return keys
			}
			m.change(pick()...)
			backup := m.state
			for range 8 {
				m.run(m.random.IntN(70))
				operation := m.random.IntN(operations)
				switch operation {
				case change, replaceData:
					next := pick()
					if operation == replaceData {
						var kept []Key
						for _, k := range m.state.Keys {
							if k.Role == KeySigning && k.Target {
								kept = append(kept, Key{DNSKEY: k.DNSKEY, Role: KeySigning})
							}
						}
						if len(kept) != 0 {
							next = []Key{kept[0], m.key(kept[0].DNSKEY.Algorithm, ZoneSigning)}
						}
					}
					state, err := m.state.Change(next)
					if errors.Is(err, ErrBusy) {
						continue
					}
					if err != nil {
						t.Fatal(err)
					}
					m.adopt(state)
				case disable:
					m.adopt(m.state.Disable())
				case drop:
					if len(m.state.Keys) == 0 {
						continue
					}
					chosen := m.state.Keys[m.random.IntN(len(m.state.Keys))]
					key := chosen.DNSKEY
					if chosen.Role == Standby {
						// An adopted key without a job needs no successor.
						if _, err := m.drop(m.compromise(key, false)); err != nil {
							t.Fatal(err)
						}
						continue
					}
					_, err := m.drop(m.compromise(key, m.random.IntN(2) == 0))
					if errors.Is(err, ErrInactive) {
						_, err = m.drop(m.compromise(key, true))
					}
					if err != nil {
						t.Fatal(err)
					}
				case misdate:
					m.misdate()
				case isolate:
					n := &m.servers[0]
					if !n.expires.IsZero() {
						// It gets the current step before it answers again.
						n.expires, n.step = time.Time{}, m.state.Step
					}
					if !m.drops.central || len(m.contents[n.step]) == 0 {
						continue
					}
					// Its key set expires like the last copy of it.
					n.expires = m.clock.Now()
					if until, signed := m.drops.keySets[n.step]; signed {
						n.expires = until
					}
				case restore:
					if len(m.drops.keys) == 0 {
						m.restore(backup)
						backup = m.state
					} else {
						m.restore(State{Step: m.state.Step, Dropped: m.state.Dropped})
					}
				}
				done[operation]++
				t.Logf("%v operation %d: step %d, %v, %d keys", m.clock.Now().Format(time.TimeOnly), operation, m.state.Step, m.state.Phase, len(m.state.Keys))
			}
			m.settle()
			m.forget()
		})
	}
	if len(done) != operations {
		t.Fatal("untested operation", done)
	}
}

// Signing can move to this package with the keys in use, and a zone without a
// DS record first waits for the caches.
func TestAdopt(t *testing.T) {
	now := time.Date(2026, time.December, 22, 0, 0, 0, 0, time.UTC)
	timing := Timing{MaxTTL: 7200, DSTTL: 500}
	ksk, zsk, idle, stolen := testKey(t, KeySigning), testKey(t, ZoneSigning), testKey(t, ZoneSigning), testKey(t, KeySigning)
	idle.Role = Standby
	keys := []Key{ksk, zsk, idle}
	ds := []dns.DS{*ksk.DNSKEY.ToDS(dns.SHA256)}
	foreign := []dns.DS{*stolen.DNSKEY.ToDS(dns.SHA256)}
	for name, tc := range map[string]struct {
		keys   []Key
		parent []ParentServer
		want   error
	}{
		"no keys":        {nil, heldBy(ds), ErrConfig},
		"unknown parent": {keys, nil, ErrConfig},
		"silent server":  {keys, append(heldBy(ds), ParentServer{}), ErrConfig},
		"no signer":      {[]Key{ksk, idle}, heldBy(ds), ErrInactive},
	} {
		if _, err := (State{}).Adopt(tc.keys, Observation{Now: now, Parent: tc.parent}, timing); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := (State{Dropped: []DroppedKey{{DNSKEY: zsk.DNSKEY}}}).Adopt(keys, Observation{Now: now, Parent: heldBy(ds)}, timing); !errors.Is(err, ErrKey) {
		t.Error("adopted a dropped key", err)
	}
	for _, tc := range []struct {
		name          string
		parent        []ParentServer
		requested     int
		held, waiting bool
	}{
		{"delegated", heldBy(ds, ds), 1, true, false},
		{"partly delegated", heldBy(ds, nil), 1, false, true},
		{"not delegated", heldBy(nil, nil), 0, false, true},
		{"unknown key", heldBy(foreign), 1, false, true},
	} {
		state, err := State{Step: 3}.Adopt(keys, Observation{Now: now, Latest: 12, Parent: tc.parent}, timing)
		if err != nil || state.Step != 13 || state.Phase != Stable {
			t.Fatal(tc.name, state.Phase, err)
		}
		if requested, dsErr := state.ParentDS(0); dsErr != nil || len(requested) != tc.requested || state.Keys[0].HeldFrom.IsZero() == tc.held {
			t.Error(tc.name, requested, dsErr)
		}
		// The standby key can have signed data that is still cached.
		next, err := state.Change([]Key{ksk, zsk})
		if err != nil || next.Phase != Introduced || !next.Full {
			t.Error(tc.name, next.Phase, err)
		}
		state, wait := state.Advance(Observation{Now: now, Applied: 13}, timing)
		if wait != (Wait{}) {
			t.Error(tc.name, wait)
		}
		later := Observation{Now: now.Add(2 * time.Hour), Applied: 13}
		if state, wait = state.Advance(later, timing); wait != (Wait{}) || state.Keys[1].Cached != CachedAll || state.Keys[2].Cached != CachedNone {
			t.Error(tc.name, wait, state.Keys)
		}
		if next, err = state.Change(keys[:2]); err != nil || (next.Phase == Stable) == tc.waiting || len(next.Keys) == 3 && !tc.waiting {
			t.Error(tc.name, next.Phase, err)
		}
	}
}

// Caches can hold a DS record that the parent withdrew shortly before Adopt, also
// for longer than the zone data.
func TestAdoptWithdrawnDelegation(t *testing.T) {
	now := time.Date(2026, time.December, 22, 0, 0, 0, 0, time.UTC)
	timing := Timing{MaxTTL: 300, DSTTL: 7200}
	ksk, zsk, next := testKey(t, KeySigning), testKey(t, ZoneSigning), testKey(t, KeySigning)
	adopted, err := State{}.Adopt([]Key{ksk, zsk}, Observation{Now: now, Parent: heldBy(nil)}, timing)
	if err != nil {
		t.Fatal(err)
	}
	if _, exposure, dropErr := adopted.Drop([]Compromise{{Key: ksk.DNSKEY, Successor: &next}}, Observation{Now: now}, timing); dropErr != nil || exposure.FailUntil.Before(now.Add(2*time.Hour)) {
		t.Error(exposure, dropErr)
	}
	state, err := adopted.Change([]Key{next, zsk})
	if err != nil {
		t.Fatal(err)
	}
	until := now.Add(2 * time.Hour)
	if state, wait := state.Advance(Observation{Now: until.Add(-time.Second), Applied: state.Step}, timing); wait != (Wait{For: WaitCaches, Until: until.Add(299 * time.Second)}) || len(state.Keys) != 3 {
		t.Error("the caches were ignored", wait)
	}
	state, _ = state.Advance(Observation{Now: now, Applied: state.Step}, timing)
	if _, wait := state.Advance(Observation{Now: now.Add(time.Hour), Applied: state.Step}, timing); wait != (Wait{For: WaitCaches, Until: until}) {
		t.Error("the caches were ignored", wait)
	}
	if state, _ = state.Advance(Observation{Now: until, Applied: state.Step}, timing); state.Phase == Introduced || !state.AdoptedUntil.IsZero() {
		t.Error("the wait did not end", state.Phase)
	}
}

// The successor of a key that no DS record named gets one only after caches have
// the new key set.
func TestDropBeforeDelegation(t *testing.T) {
	now := time.Date(2026, time.December, 22, 0, 0, 0, 0, time.UTC)
	timing := Timing{MaxTTL: 300, DSTTL: 200}
	ksk, zsk, next := testKey(t, KeySigning), testKey(t, ZoneSigning), testKey(t, KeySigning)
	idle := testKey(t, KeySigning)
	adopted, err := State{}.Adopt([]Key{ksk, zsk, idle}, Observation{Now: now, Parent: heldBy([]dns.DS{*ksk.DNSKEY.ToDS(dns.SHA256)})}, timing)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	adopted, _ = adopted.Advance(Observation{Now: now, Applied: adopted.Step}, timing)
	now = now.Add(time.Hour)
	adopted, _ = adopted.Advance(Observation{Now: now, Applied: adopted.Step}, timing)
	state, exposure, err := adopted.Drop([]Compromise{{Key: idle.DNSKEY, Successor: &next}}, Observation{Now: now}, timing)
	if err != nil || state.Phase != Introduced || !exposure.FailUntil.IsZero() {
		t.Fatal(state.Phase, exposure, err)
	}
	if ds, dsErr := state.ParentDS(0); dsErr != nil || len(ds) != 1 || !identifies(ds[0], &ksk.DNSKEY) {
		t.Error("premature DS record", ds, dsErr)
	}
}

// An emergency replacement of the key-signing key keeps its request through
// every later change.
func TestDropKeepsDelegation(t *testing.T) {
	now := time.Date(2026, time.December, 22, 0, 0, 0, 0, time.UTC)
	ksk, zsk, successor := testKey(t, KeySigning), testKey(t, ZoneSigning), testKey(t, KeySigning)
	stable, err := State{}.Adopt([]Key{ksk, zsk}, Observation{Now: now, Parent: heldBy([]dns.DS{*ksk.DNSKEY.ToDS(dns.SHA256)})}, Timing{})
	if err != nil {
		t.Fatal(err)
	}
	dropped, _, err := stable.Drop([]Compromise{{Key: ksk.DNSKEY, Successor: &successor}}, Observation{Now: now}, Timing{})
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []State{dropped, dropped.Disable()} {
		state, err = state.Change([]Key{successor, testKey(t, ZoneSigning)})
		if err != nil || state.Phase != Introduced {
			t.Fatal(state.Phase, err)
		}
		ds, dsErr := state.ParentDS(0)
		signals, signalErr := state.Signals(0)
		if dsErr != nil || signalErr != nil || len(ds) != 1 || !identifies(ds[0], &successor.DNSKEY) || len(signals) != 2 {
			t.Fatal(ds, signals, dsErr, signalErr)
		}
	}
	if _, _, err = dropped.Drop([]Compromise{{Key: successor.DNSKEY}}, Observation{Now: now, Latest: dropped.Step + 1}, Timing{}); !errors.Is(err, ErrOutdated) {
		t.Fatal("changed an outdated state", err)
	}
}
