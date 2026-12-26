package dnssec

import (
	"errors"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// restore replaces the state by an older one, as from a backup, and adopts what
// the servers and the parent have. The coordinator also retains the highest issued step.
func (m *whiteBox) restore(backup State) {
	m.t.Helper()
	o := Observation{Now: m.clock.Now(), Epoch: m.epoch}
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
	o.Latest = max(o.Latest, m.state.Step)
	if backup.Step < o.Latest {
		if same, wait := advanceState(m.t, backup, o, m.timing); wait.For != WaitAdopt || same.Step != backup.Step {
			m.t.Fatal("an outdated state continued", wait)
		}
	}
	adopted, _, err := backup.Adopt(keys, o, m.timing)
	if err != nil {
		m.t.Fatal(err)
	}
	if adopted.Step < o.Latest || adopted.Phase != Stable {
		m.t.Fatalf("%+v", adopted)
	}
	m.checkTimes(adopted, adopted.ObservedAt)
	m.adopt(adopted)
}

// misdate changes recorded times as if the clock had been far ahead and was
// then corrected.
func (m *whiteBox) misdate() {
	m.epoch++
	state := m.state
	state.Keys = slices.Clone(state.Keys)
	state.Dropped = slices.Clone(state.Dropped)
	times := []*time.Time{&state.AppliedAt, &state.ConfirmedAt, &state.ObservedAt, &state.ParentAt, &state.ParentThrough, &state.CleanAt, &state.AdoptedAt}
	for i := range state.Keys {
		times = append(times, &state.Keys[i].PresentAt, &state.Keys[i].AbsentAt)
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
func TestWhiteBoxStateHistory(t *testing.T) {
	const (
		change = iota
		replaceData
		disable
		drop
		misdate
		isolate
		restore
		parentChange
		clockJump
		replay
	)
	const operations = replay + 1
	var done [operations]atomic.Bool
	run := func(t *testing.T, seed uint64) {
		t.Helper()
		m := newWhiteBox(t, seed, modelTiming())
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
			m.run(1 + m.random.IntN(70))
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
				switch m.random.IntN(3) {
				case 0:
					m.observed.Parent = nil
				case 1:
					m.observed = m.older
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
			case parentChange:
				m.changeParent()
			case clockJump:
				// One observation by a wrong clock, between two corrections.
				o := m.observed
				o.Now = o.Now.Add(24 * time.Hour)
				if m.random.IntN(2) == 0 {
					o.Now = m.clock.Now().Add(-24 * time.Hour)
				}
				m.epoch++
				o.Epoch = m.epoch
				m.epoch++
				next, _ := advanceState(t, m.state, o, m.timing)
				m.checkObservation(next, o)
				m.adopt(next)
			case replay:
				// Lose the last write and retry the same observation.
				next, _ := advanceState(t, m.previous, m.observed, m.timing)
				if next.Step != m.state.Step {
					t.Fatal("retry changed step")
				}
				m.adopt(next)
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
			done[operation].Store(true)
			t.Logf("%v operation %d: step %d, %v, %d keys", m.clock.Now().Format(time.TimeOnly), operation, m.state.Step, m.state.Phase, len(m.state.Keys))
		}
		m.settle()
		m.forget()
	}
	t.Run("random", func(t *testing.T) {
		modelRuns(t, 0, 60, run)
		for i := range done {
			if !done[i].Load() {
				t.Fatal("untested operation", i)
			}
		}
	})
	// A drop promotes a combined key (94730) or a standby data signer
	// (34395), or follows a denial while the DS request is pending (83516).
	for _, seed := range []uint64{94730, 34395, 83516} {
		t.Run(strconv.FormatUint(seed, 10), func(t *testing.T) { run(t, seed) })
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
		"unknown parent": {keys, nil, ErrConfig},
		"silent server":  {keys, append(heldBy(ds), ParentServer{}), ErrConfig},
		"no signer":      {[]Key{ksk, idle}, heldBy(ds), ErrInactive},
	} {
		if _, _, err := (State{}).Adopt(tc.keys, Observation{Now: now, Parent: tc.parent}, timing); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, err := (State{Dropped: []DroppedKey{{DNSKEY: zsk.DNSKEY}}}).Adopt(keys, Observation{Now: now, Parent: heldBy(ds)}, timing); !errors.Is(err, ErrKey) {
		t.Error("adopted a dropped key", err)
	}
	for _, tc := range []struct {
		name      string
		parent    []ParentServer
		requested int
		present   bool
	}{
		{"delegated", heldBy(ds, ds), 1, true},
		{"partly delegated", heldBy(ds, nil), 1, false},
		{"not delegated", heldBy(nil, nil), 0, false},
		{"unknown key", heldBy(foreign), 1, false},
	} {
		state, _, err := State{Step: 3}.Adopt(keys, Observation{Now: now, Latest: 12, Parent: tc.parent}, timing)
		if err != nil {
			t.Fatal(tc.name, err)
		}
		if state.Step != 13 || state.Phase != Stable {
			t.Fatal(tc.name, state.Step, state.Phase)
		}
		if requested, dsErr := state.ParentDS(0); dsErr != nil || len(requested) != tc.requested || !state.Keys[0].PresentAt.IsZero() {
			t.Error(tc.name, requested, dsErr)
		}
		// The standby key can have signed data that is still cached.
		next, err := state.Change([]Key{ksk, zsk})
		if err != nil {
			t.Fatal(tc.name, err)
		}
		if next.Phase != Introduced || !next.Full {
			t.Error(tc.name, next.Phase)
		}
		// The parent counts once the servers publish the adopted step.
		state, wait := advanceState(t, state, Observation{Now: now, Applied: 13, Parent: tc.parent}, timing)
		if state.Keys[0].PresentAt.IsZero() == tc.present {
			t.Error(tc.name, state.Keys[0].PresentAt)
		}
		want := WaitParent
		if tc.present || tc.requested == 0 {
			want = WaitNothing
		}
		if wait.For != want {
			t.Error(tc.name, wait)
		}
		later := Observation{Now: now.Add(2 * time.Hour), Applied: 13}
		if state, wait = advanceState(t, state, later, timing); wait.For != WaitParent || state.Keys[1].cached(later.Now, state.deadlines()) != CachedAll || state.Keys[2].cached(later.Now, state.deadlines()) != CachedNone {
			t.Error(tc.name, wait, state.Keys)
		}
		if next, err = state.Change(keys[:2]); err != nil {
			t.Fatal(tc.name, err)
		}
		if next.Phase == Stable || len(next.Keys) != 3 {
			t.Error(tc.name, next.Phase, len(next.Keys))
		}
	}
}

// Caches can hold a DS record that the parent withdrew shortly before Adopt, also
// for longer than the zone data.
func TestAdoptWithdrawnDelegation(t *testing.T) {
	now := time.Date(2026, time.December, 22, 0, 0, 0, 0, time.UTC)
	timing := Timing{MaxTTL: 300, DSTTL: 7200}
	ksk, zsk, next := testKey(t, KeySigning), testKey(t, ZoneSigning), testKey(t, KeySigning)
	adopted, _, err := State{}.Adopt([]Key{ksk, zsk}, Observation{Now: now, Parent: heldBy(nil)}, timing)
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
	// The key set stays in caches for its own TTL of an hour, which is more
	// than MaxTTL.
	if state, wait := advanceState(t, state, Observation{Now: until.Add(-time.Second), Applied: state.Step}, timing); wait != (Wait{For: WaitCaches, Until: until.Add(3599 * time.Second)}) || len(state.Keys) != 3 {
		t.Error("the caches were ignored", wait)
	}
	state, _ = advanceState(t, state, Observation{Now: now, Applied: state.Step}, timing)
	if _, wait := advanceState(t, state, Observation{Now: now.Add(time.Hour), Applied: state.Step}, timing); wait != (Wait{For: WaitCaches, Until: until}) {
		t.Error("the caches were ignored", wait)
	}
	if state, _ = advanceState(t, state, Observation{Now: until, Applied: state.Step}, timing); state.Phase == Introduced || until.Before(state.adoptionDeadline()) {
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
	parent := heldBy([]dns.DS{*ksk.DNSKEY.ToDS(dns.SHA256)})
	adopted, _, err := State{}.Adopt([]Key{ksk, zsk, idle}, Observation{Now: now, Parent: heldBy([]dns.DS{*ksk.DNSKEY.ToDS(dns.SHA256)})}, timing)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	adopted, _ = advanceState(t, adopted, Observation{Now: now, Applied: adopted.Step, Parent: parent}, timing)
	now = now.Add(time.Hour)
	adopted, _ = advanceState(t, adopted, Observation{Now: now, Applied: adopted.Step, Parent: parent}, timing)
	state, exposure, err := adopted.Drop([]Compromise{{Key: idle.DNSKEY, Successor: &next}}, Observation{Now: now, Parent: parent}, timing)
	if err != nil {
		t.Fatal(err)
	}
	if state.Phase != Introduced || !exposure.FailUntil.IsZero() {
		t.Fatal(state.Phase, exposure)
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
	stable, _, err := State{}.Adopt([]Key{ksk, zsk}, Observation{Now: now, Parent: heldBy([]dns.DS{*ksk.DNSKEY.ToDS(dns.SHA256)})}, Timing{})
	if err != nil {
		t.Fatal(err)
	}
	dropped, _, err := stable.Drop([]Compromise{{Key: ksk.DNSKEY, Successor: &successor}}, Observation{Now: now}, Timing{})
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []State{dropped, dropped.Disable()} {
		state, err = state.Change([]Key{successor, testKey(t, ZoneSigning)})
		if err != nil {
			t.Fatal(err)
		}
		if state.Phase != Introduced {
			t.Fatal(state.Phase)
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

// changeParent edits one server independently. The parent may revoke its
// delegation, restore a previous key or add an unusable DS. It must preserve
// validation of answers already in circulation.
func (m *whiteBox) changeParent() {
	m.t.Helper()
	i := m.random.IntN(len(m.parents))
	n := &m.parents[i]
	var records []dns.DS
	if len(m.state.Keys) > 0 && m.random.IntN(4) != 0 {
		key := m.state.Keys[m.random.IntN(len(m.state.Keys))]
		ds := *key.DNSKEY.ToDS(dns.SHA256)
		ds.Hdr.Ttl = modelDSTTL
		if m.random.IntN(3) == 0 {
			ds.DigestType = 255
		}
		records = append(slices.Clone(n.ds), ds)
		for published := range m.keyCache {
			for signed := range m.data {
				if !validators(records, m.contents[published], m.contents[signed]) {
					return
				}
			}
		}
	}
	n.ds, n.delay = records, 1+m.random.IntN(modelDSTTL/int(modelTick/time.Second))
	// Report the edit from this server alone, then resume lossy polls.
	// A change wholly between observations is invisible to the coordinator.
	o := m.observed
	o.Parent = make([]ParentServer, len(m.parents))
	o.Parent[i] = ParentServer{Known: true, DS: records}
	next, _ := advanceState(m.t, m.state, o, m.timing)
	m.checkObservation(next, o)
	m.adopt(next)
	m.tick()
}

// One known parent can undo a previous confirmation even in a Drop that
// replaces only a data signer.
func TestWhiteBoxDropRefutesDisable(t *testing.T) {
	m := newWhiteBox(t, 1, modelTiming())
	ksk, zsk := m.key(dns.ED25519, KeySigning), m.key(dns.ED25519, ZoneSigning)
	m.change(ksk, zsk)
	m.settle()
	m.adopt(m.state.Disable())
	o := Observation{Now: m.clock.Now(), Applied: m.state.Step, Parent: heldBy(nil, nil)}
	state, wait := advanceState(t, m.state, o, m.timing)
	if wait.For != WaitCaches || state.ConfirmedAt.IsZero() {
		t.Fatal(wait)
	}
	o.Parent = append(heldBy([]dns.DS{*ksk.DNSKEY.ToDS(dns.SHA256)}), ParentServer{})
	next, _, err := state.Drop([]Compromise{m.compromise(zsk.DNSKEY, true)}, o, m.timing)
	if err != nil || !next.ConfirmedAt.IsZero() {
		t.Fatal("revived DS ignored", err)
	}
	o.Applied, o.Parent = next.Step, nil
	o.Now = wait.Until.Add(time.Second)
	next, wait = advanceState(t, next, o, m.timing)
	if wait.For != WaitParent || len(next.Keys) != 2 {
		t.Fatal(wait)
	}
	o.Parent = heldBy(nil, nil)
	_, wait = advanceState(t, next, o, m.timing)
	if wait.For != WaitCaches || wait.Until != o.Now.Add(modelDSTTL*time.Second) {
		t.Fatal(wait)
	}
}

func TestWhiteBoxStateDetectsIgnoredContraryObservation(t *testing.T) {
	m := newWhiteBox(t, 2, modelTiming())
	first, second := m.key(dns.ED25519, Combined), m.key(dns.ED25519, Combined)
	both := []dns.DS{*first.DNSKEY.ToDS(dns.SHA256), *second.DNSKEY.ToDS(dns.SHA256)}
	o := Observation{Now: m.clock.Now(), Parent: heldBy(both, both)}
	state, _, err := (State{}).Adopt([]Key{first, second}, o, m.timing)
	if err != nil {
		t.Fatal(err)
	}
	o.Applied = state.Step
	state, _ = advanceState(t, state, o, m.timing)
	m.clock.Advance(modelMaxTTL * time.Second / 2)
	o.Now = m.clock.Now()
	state, _ = advanceState(t, state, o, m.timing)
	m.clock.Advance(modelMaxTTL * time.Second / 2)
	o.Now = m.clock.Now()
	state, _ = advanceState(t, state, o, m.timing)
	if !state.confirmed(state.Keys[1].PresentAt) {
		t.Fatal("missing baseline")
	}
	partial := Observation{Now: o.Now.Add(modelTick), Applied: state.Step, Parent: append(heldBy(both), ParentServer{})}
	unchanged, _ := advanceState(t, state, partial, m.timing)
	if unchanged.ParentAt != state.ParentAt || unchanged.Keys[1].PresentAt != state.Keys[1].PresentAt {
		t.Fatal("missing answer changed evidence for the backup key")
	}
	c := []Compromise{{Key: first.DNSKEY}}
	// Mutation: hide the change from the coordinator alone. A resolver can
	// still have the DS set with only the first key.
	mutant, report, err := state.Drop(c, o, m.timing)
	if err != nil || report.Parent != ParentAlso || !report.FailUntil.IsZero() {
		t.Fatal(report, err)
	}
	m.allowGap = true
	m.adopt(mutant)
	m.parents[0].ds, m.parents[0].delay = both[:1], 1
	m.tick()
	if m.gaps == 0 {
		t.Fatal("model missed a broken chain")
	}
	o.Parent = append(heldBy(both[:1]), ParentServer{})
	next, e, err := state.Drop(c, o, m.timing)
	if err != nil || e.Parent != ParentFirst || !e.FailUntil.After(o.Now) || next.confirmed(next.Keys[0].PresentAt) {
		t.Fatal(e, err)
	}
	refuted, _ := advanceState(t, state, o, m.timing)
	o.Parent = heldBy(both, both)
	refuted, _ = advanceState(t, refuted, o, m.timing)
	if refuted.confirmed(refuted.Keys[1].PresentAt) {
		t.Fatal("skipped renewed cache wait")
	}
	o.Now, o.Parent = o.Now.Add((modelDSTTL+1)*time.Second), nil
	_, e, err = state.Drop(c, o, m.timing)
	if err != nil || e.Parent != ParentFirst || !e.FailUntil.After(o.Now) {
		t.Fatal("stale backing", e, err)
	}
}

func TestWhiteBoxStateUnverifiableDelegation(t *testing.T) {
	m := newWhiteBox(t, 3, modelTiming())
	ksk, zsk, spare := m.key(dns.ED25519, KeySigning), m.key(dns.ED25519, ZoneSigning), m.key(dns.ED25519, KeySigning)
	spare.Role = Standby
	ds := *ksk.DNSKEY.ToDS(dns.SHA256)
	unknown := ds
	unknown.DigestType = 255
	o := Observation{Now: m.clock.Now(), Parent: heldBy([]dns.DS{unknown})}
	state, _, err := (State{}).Adopt([]Key{ksk, zsk, spare}, o, m.timing)
	if err != nil {
		t.Fatal(err)
	}
	o.Applied = state.Step
	state, wait := advanceState(t, state, o, m.timing)
	if wait.For != WaitParent || !state.ConfirmedAt.IsZero() || !state.Keys[0].PresentAt.IsZero() || !state.anchored(state.Keys[0]) {
		t.Fatal(wait)
	}
	for _, bad := range []Key{zsk, spare} {
		extra := *bad.DNSKEY.ToDS(dns.SHA256)
		o.Parent = heldBy([]dns.DS{ds, extra})
		adopted, _, adoptErr := (State{}).Adopt([]Key{ksk, zsk, spare}, o, m.timing)
		if adoptErr != nil {
			t.Fatal(adoptErr)
		}
		m.adopt(adopted)
		if len(m.signals[adopted.Step]) != 2 || len(m.parentDS[adopted.Step]) != 1 || !adopted.unverified() {
			t.Fatal("unusable DS published")
		}
		c := m.compromise(bad.DNSKEY, bad.Role != Standby)
		dropped, _, dropErr := adopted.Drop([]Compromise{c}, o, m.timing)
		if dropErr != nil || !dropped.Dropped[0].Delegated {
			t.Fatal(dropErr)
		}
		clean := Observation{Applied: dropped.Step, Now: o.Now, Parent: heldBy([]dns.DS{ds})}
		dropped, wait = advanceState(t, dropped, clean, m.timing)
		if dropped.Dropped[0].GoneAt != clean.Now || wait.For != WaitParent {
			t.Fatal("absence not recorded", wait)
		}
		extra.DigestType = 255
		again := clean
		again.Parent = append(heldBy([]dns.DS{ds, extra}), ParentServer{})
		dropped, wait = advanceState(t, dropped, again, m.timing)
		if !dropped.Dropped[0].GoneAt.IsZero() || wait.For != WaitParent {
			t.Fatal("ignored possible DS", wait)
		}
		dropped, _ = advanceState(t, dropped, clean, m.timing)
		partial := clean
		partial.Now = partial.Now.Add(modelTick)
		partial.Parent = append(heldBy([]dns.DS{ds}), ParentServer{})
		dropped, _ = advanceState(t, dropped, partial, m.timing)
		if dropped.CleanAt != clean.Now || dropped.Dropped[0].GoneAt != clean.Now || dropped.ParentAt != clean.Now {
			t.Fatal("missing answer interrupted an absence confirmation")
		}
		clean.Now = clean.Now.Add(modelDSTTL * time.Second)
		dropped, _ = advanceState(t, dropped, clean, m.timing)
		if dropped.unverified() || dropped.ConfirmedAt.IsZero() {
			t.Fatal("never confirmed clean set")
		}
	}
}

func TestWhiteBoxStateObservedSecondDelegation(t *testing.T) {
	m := newWhiteBox(t, 4, modelTiming())
	a, b := m.key(dns.ED25519, Combined), m.key(dns.ED25519, Combined)
	ds := []dns.DS{*a.DNSKEY.ToDS(dns.SHA256), *b.DNSKEY.ToDS(dns.SHA256)}
	o := Observation{Now: m.clock.Now(), Parent: heldBy(ds[:1])}
	state, _, err := (State{}).Adopt([]Key{a, b}, o, m.timing)
	if err != nil {
		t.Fatal(err)
	}
	m.adopt(state)
	o.Applied, o.Parent = state.Step, heldBy(ds)
	next, wait := advanceState(t, state, o, m.timing)
	m.adopt(next)
	if wait.For != WaitParent || !next.anchored(next.Keys[1]) || next.Step != state.Step {
		t.Fatal(wait)
	}
}

func TestWhiteBoxStateTiming(t *testing.T) {
	m := newWhiteBox(t, 5, modelTiming())
	key := m.key(dns.ED25519, Combined)
	m.change(key)
	o := Observation{Now: m.clock.Now(), Parent: heldBy(nil)}
	c := []Compromise{m.compromise(key.DNSKEY, true)}
	for _, timing := range []Timing{{KeySetValidity: -time.Hour}, {DSValidity: -time.Hour}} {
		_, _, advanceErr := m.state.Advance(o, timing)
		_, _, dropErr := m.state.Drop(c, o, timing)
		_, _, adoptErr := m.state.Adopt([]Key{key}, o, timing)
		_, exposureErr := m.state.Exposure(o.Now, timing)
		for _, err := range []error{advanceErr, dropErr, adoptErr, exposureErr} {
			if !errors.Is(err, ErrConfig) {
				t.Fatal("accepted negative timing", err)
			}
		}
	}
	_, e, err := m.state.Drop(c, o, Timing{})
	if err != nil || e.MisuseUntil != o.Now.Add(24*time.Hour) {
		t.Fatal(e, err)
	}
}

func TestWhiteBoxDropOutOfOrder(t *testing.T) {
	m := newWhiteBox(t, 2556, modelTiming())
	old := m.key(dns.ED25519, Combined)
	m.change(old)
	m.settle()
	late := Observation{Now: m.observed.Now.Add(-modelTick), Parent: heldBy(nil, nil)}
	next, e, err := m.state.Drop([]Compromise{m.compromise(old.DNSKEY, true)}, late, m.timing)
	if err != nil || e.Parent != ParentFirst || !next.Dropped[0].GoneAt.IsZero() {
		t.Fatal("a late denial replaced newer evidence", e, err)
	}
	m.checkTimes(next, next.ObservedAt)
}

// An explicit successor can also replace the only signer of a previously
// undelegated algorithm while its new key-signing key is being introduced.
func TestWhiteBoxDropSuccessorBeforeDelegation(t *testing.T) {
	m := newWhiteBox(t, 94730, modelTiming())
	first := m.key(dns.ECDSAP256SHA256, Combined)
	zsk := m.key(dns.ED25519, ZoneSigning)
	keys := []Key{first, m.key(dns.ED25519, KeySigning), zsk}
	o := Observation{Now: m.clock.Now(), Parent: heldBy([]dns.DS{*first.DNSKEY.ToDS(dns.SHA256)})}
	adopted, _, err := (State{}).Adopt(keys, o, m.timing)
	if err != nil {
		t.Fatal(err)
	}
	m.adopt(adopted)
	m.run(40)
	m.change(m.key(dns.ED25519, KeySigning), zsk)
	if m.state.Phase != Introduced || m.state.Full {
		t.Fatal("expected only a DNSKEY wait")
	}
	if _, err = m.drop(m.compromise(zsk.DNSKEY, true)); err != nil {
		t.Fatal(err)
	}
	m.settle()
	m.forget()
}

// A denial during a live request cannot prove withdrawal after Disable.
func TestWhiteBoxDropPendingRequestAfterDisable(t *testing.T) {
	m := newWhiteBox(t, 83516, modelTiming())
	key := m.key(dns.ED25519, Combined)
	m.change(key)
	for range 100 {
		if m.state.Phase == Parent {
			break
		}
		m.tick()
	}
	if m.state.Phase != Parent {
		t.Fatal("did not request a DS")
	}
	o := Observation{Now: m.clock.Now(), Applied: m.state.Step, Parent: heldBy(nil, nil)}
	pending, _ := advanceState(t, m.state, o, m.timing)
	o.Now, o.Parent = o.Now.Add(modelTick), nil
	next, e, err := pending.Disable().Drop([]Compromise{m.compromise(key.DNSKEY, true)}, o, m.timing)
	if err != nil || e.Parent != ParentFirst || !next.Dropped[0].GoneAt.IsZero() || e.MisuseUntil.Before(o.Now.Add(modelParent)) {
		t.Fatal("counted a denial from before withdrawal", e, err)
	}
	o.Now, o.Applied, o.Parent = o.Now.Add(modelTick), next.Step, heldBy(nil, nil)
	next, _ = advanceState(t, next, o, m.timing)
	if next.Dropped[0].GoneAt != o.Now {
		t.Fatal("missing confirmation after withdrawal")
	}
}

// A successor newly requested at the parent can have a DS before any cache
// has its DNSKEY. A retiring signer cannot back the new request.
func TestWhiteBoxDropDuringParentReplacement(t *testing.T) {
	m := newWhiteBox(t, 876, modelTiming())
	old, target := m.key(dns.ED25519, Combined), m.key(dns.ED25519, KeySigning)
	m.change(old)
	m.settle()
	m.run(modelDSTTL / 10)
	m.change(target, m.key(dns.ED25519, ZoneSigning))
	for range 100 {
		if m.state.Phase == Parent {
			break
		}
		m.tick()
	}
	if m.state.Phase != Parent || m.state.Keys[0].Requested {
		t.Fatal("did not reach parent replacement")
	}
	e, err := m.drop(m.compromise(target.DNSKEY, true))
	if err != nil || !e.FailUntil.After(m.clock.Now()) {
		t.Fatal(e, err)
	}
	m.settle()
	m.forget()
}

// A new clock epoch starts the wait for caches again, and answers of only
// some parent servers neither shorten the wait nor renew evidence that has
// become too old.
func TestWhiteBoxStateEpochRestartsWaits(t *testing.T) {
	m := newWhiteBox(t, 1380, modelTiming())
	m.change(m.key(dns.ED25519, Combined))
	m.settle()
	m.adopt(m.state.Disable())
	o := Observation{Now: m.clock.Now(), Applied: m.state.Step, Parent: heldBy(nil, nil)}
	s, wait := advanceState(t, m.state, o, m.timing)
	if wait.For != WaitCaches {
		t.Fatal(wait)
	}
	o.Now, o.Epoch = wait.Until, 1
	s, wait = advanceState(t, s, o, m.timing)
	if wait.For != WaitCaches || wait.Until != o.Now.Add(modelDSTTL*time.Second) {
		t.Fatal("forward correction shortened wait", wait)
	}
	until, confirmed := wait.Until, s.ConfirmedAt
	o.Now, o.Parent = o.Now.Add(modelTick), append(heldBy(nil), ParentServer{})
	s, wait = advanceState(t, s, o, m.timing)
	if wait.For != WaitCaches || wait.Until != until || s.ConfirmedAt != confirmed || s.ParentAt != confirmed || s.Keys[0].AbsentAt != confirmed {
		t.Fatal("partial answer changed the cache wait", wait)
	}
	o.Now = until.Add(time.Second)
	s, wait = advanceState(t, s, o, m.timing)
	if wait.For != WaitParent || !s.ConfirmedAt.IsZero() || !s.ParentAt.IsZero() {
		t.Fatal("partial answer refreshed stale evidence", wait)
	}
	o.Parent, o.Now = heldBy(nil, nil), o.Now.Add(modelTick)
	_, wait = advanceState(t, s, o, m.timing)
	if wait.For != WaitCaches || wait.Until != o.Now.Add(modelDSTTL*time.Second) {
		t.Fatal(wait)
	}
}

func TestWhiteBoxDropUnknownDoesNotDelegate(t *testing.T) {
	m := newWhiteBox(t, 14181, modelTiming())
	ksk, zsk := m.key(dns.ED25519, KeySigning), m.key(dns.ED25519, ZoneSigning)
	m.change(ksk, zsk)
	o := Observation{Now: m.clock.Now(), Applied: m.state.Step, Parent: append(heldBy(nil), ParentServer{})}
	s, _ := advanceState(t, m.state, o, m.timing)
	if s.anchored(s.Keys[0]) || s.anchored(s.Keys[1]) || !s.Keys[1].AbsentAt.IsZero() {
		t.Fatal("a missing answer created delegation evidence")
	}
	next, e, err := s.Drop([]Compromise{m.compromise(zsk.DNSKEY, true)}, o, m.timing)
	if err != nil || next.Dropped[0].Delegated || e.Parent != ParentUnchanged || !e.FailUntil.IsZero() {
		t.Fatal("a missing answer delegated a data signer", e, err)
	}
}

// Disable can be interrupted after the parent's caches have expired but
// before all answering servers have applied it. Re-enabling can immediately
// revive the request while the dropped data signer's answers are cached.
func TestWhiteBoxDropDuringSuspendedRequest(t *testing.T) {
	m := newWhiteBox(t, 11132, modelTiming())
	ksk, zsk := m.key(dns.ED25519, KeySigning), m.key(dns.ED25519, ZoneSigning)
	m.change(ksk, zsk)
	m.settle()
	state := m.state.Disable()
	o := Observation{Now: m.clock.Now(), Applied: state.Step - 1, Parent: heldBy(nil, nil)}
	state, _ = advanceState(t, state, o, m.timing)
	o.Now = o.Now.Add(modelDSTTL * time.Second)
	_, e, err := state.Drop([]Compromise{m.compromise(zsk.DNSKEY, true)}, o, m.timing)
	if err != nil || e.FailUntil.Before(o.Now.Add(modelMaxTTL*time.Second)) {
		t.Fatal("resumed delegation can require cached signatures", e, err)
	}
}

func TestWhiteBoxStateDetectsUnknownAsAgreement(t *testing.T) {
	m := newWhiteBox(t, 6, modelTiming())
	m.change(m.key(dns.ED25519, Combined))
	m.settle()
	m.adopt(m.state.Disable())
	// Only the first server answers. The silent one still has the DS.
	m.parents[0].ds = nil
	m.parents[1].delay = 1
	if len(m.parents[1].ds) == 0 {
		t.Fatal("missing delegation at the silent server")
	}
	observed, mutant := m.state, m.state
	for i := range 2 {
		if i > 0 {
			m.clock.Advance(modelDSTTL * time.Second)
		}
		o := Observation{Now: m.clock.Now(), Applied: m.state.Step, Parent: []ParentServer{{Known: true}, {}}}
		var wait Wait
		observed, wait = advanceState(t, observed, o, m.timing)
		if wait.For != WaitParent || !observed.ConfirmedAt.IsZero() || len(observed.Keys) == 0 {
			t.Fatal("missing answer counted as agreement", wait)
		}
		o.Parent[1].Known = true
		mutant, _ = advanceState(t, mutant, o, m.timing)
	}
	m.allowGap = true
	m.adopt(mutant)
	for i := range m.servers {
		m.servers[i].delay = 0
	}
	m.tick()
	if m.gaps == 0 {
		t.Fatal("model missed withdrawal with a live DS")
	}
}
