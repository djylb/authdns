package dnssec

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// whiteBoxDrops is an attacker who recorded every signed key set and DS RRset, holds
// the private part of each dropped key and can intercept any query.
type whiteBoxDrops struct {
	keys []dns.DNSKEY
	// keySets holds when the last signature over the key set of a step expires.
	keySets     map[uint64]time.Time
	delegations map[string]cachedDS
	lastForged  time.Time
	limit       Exposure
	// central key sets are signed by the coordinator and only for the current step.
	central bool
}

func (d *whiteBoxDrops) report(e Exposure) {
	d.limit.FailUntil = latest(d.limit.FailUntil, e.FailUntil)
	d.limit.MisuseUntil = latest(d.limit.MisuseUntil, e.MisuseUntil)
}

func (m *whiteBox) attack(now time.Time) {
	d := &m.drops
	if d.central {
		d.keySets[m.state.Step] = now.Add(modelKeySets)
	} else {
		for _, n := range m.servers {
			d.keySets[n.step] = now.Add(modelKeySets)
		}
	}
	for _, n := range m.parents {
		d.delegations[fmt.Sprint(n.ds)] = cachedDS{records: n.ds, expires: now.Add(modelParent)}
	}
	maps.DeleteFunc(d.keySets, func(_ uint64, until time.Time) bool { return !now.Before(until) })
	maps.DeleteFunc(d.delegations, func(_ string, ds cachedDS) bool { return !now.Before(ds.expires) })
	for i := range d.keys {
		if m.forges(&d.keys[i]) {
			d.lastForged = now
		}
	}
}

func (m *whiteBox) forges(stolen *dns.DNSKEY) bool {
	for _, delegation := range m.drops.delegations {
		trusted := func(key *dns.DNSKEY) bool {
			return slices.ContainsFunc(delegation.records, func(ds dns.DS) bool { return identifies(&ds, key) })
		}
		if trusted(stolen) {
			return true
		}
		for step := range m.drops.keySets {
			set := m.contents[step]
			if slices.ContainsFunc(set, func(k Key) bool { return samePublicKey(&k.DNSKEY, stolen) }) &&
				slices.ContainsFunc(set, func(k Key) bool { return k.Role.signsKeys() && trusted(&k.DNSKEY) }) {
				return true
			}
		}
	}
	return false
}

// compromise prepares a successor of the same kind if one is wanted.
func (m *whiteBox) compromise(key dns.DNSKEY, successor bool) Compromise {
	m.t.Helper()
	c := Compromise{Key: key}
	if m.drops.central {
		c.KeySetsUntil = m.clock.Now()
		for step, expires := range m.drops.keySets {
			if slices.ContainsFunc(m.contents[step], func(k Key) bool { return samePublicKey(&k.DNSKEY, &key) }) {
				c.KeySetsUntil = latest(c.KeySetsUntil, expires)
			}
		}
	}
	if successor {
		i := slices.IndexFunc(m.state.Keys, func(k StateKey) bool { return samePublicKey(&k.DNSKEY, &key) })
		next := m.key(key.Algorithm, m.state.Keys[i].Role)
		c.Successor = &next
	}
	return c
}

func (m *whiteBox) drop(compromised ...Compromise) (Exposure, error) {
	m.t.Helper()
	if len(m.drops.keys) == 0 && m.gaps != 0 {
		m.t.Fatal("validation gap before the first drop")
	}
	next, exposure, err := m.state.Drop(compromised, m.observed, m.timing)
	if err != nil {
		return exposure, err
	}
	for _, c := range compromised {
		m.drops.keys = append(m.drops.keys, c.Key)
	}
	m.checkObservation(next, m.observed)
	m.drops.report(exposure)
	m.adopt(next)
	return exposure, nil
}

// forget runs until no dropped key has effects and checks the reported limits.
func (m *whiteBox) forget() {
	m.t.Helper()
	for range 2000 {
		if m.state.Phase == Stable && len(m.state.Dropped) == 0 {
			break
		}
		m.tick()
	}
	if len(m.state.Dropped) != 0 {
		m.t.Fatal("dropped key is never forgotten")
	}
	m.run(5)
	if limit := m.drops.limit; m.gaps != 0 && !m.lastGap.Before(limit.FailUntil) || !m.drops.lastForged.IsZero() && !m.drops.lastForged.Before(limit.MisuseUntil) {
		m.t.Fatalf("last gap %v, last forged answer %v, reported %+v", m.lastGap, m.drops.lastForged, limit)
	}
}

func modelTiming() Timing {
	return Timing{MaxTTL: modelMaxTTL, DSTTL: modelDSTTL, KeySetValidity: modelKeySets, DSValidity: modelParent}
}

// The reported times are upper bounds that are reached.
func TestWhiteBoxDropLimits(t *testing.T) {
	// Two keys back each other up only after caches have both DS records.
	split := func(m *whiteBox) []Key {
		return []Key{m.key(dns.ED25519, KeySigning), m.key(dns.ED25519, ZoneSigning)}
	}
	for _, scenario := range []struct {
		name   string
		keys   func(m *whiteBox) []Key
		during func(m *whiteBox, keys []Key)
		drop   []int
		alone  bool
		parent ParentAction
		fails  bool
		// early means that the zone becomes insecure before the reported time.
		early bool
	}{
		{name: "zone signing key", keys: split, drop: []int{1}, fails: true},
		{name: "key signing key", keys: split, drop: []int{0}, parent: ParentFirst, fails: true},
		{name: "both keys", keys: split, drop: []int{0, 1}, parent: ParentFirst, fails: true},
		{name: "combined key", keys: func(m *whiteBox) []Key { return []Key{m.key(dns.ED25519, Combined)} }, drop: []int{0}, parent: ParentFirst, fails: true},
		{name: "one of two key signing keys", keys: func(m *whiteBox) []Key { return append(split(m), m.key(dns.ED25519, KeySigning)) }, drop: []int{0}, alone: true, parent: ParentAlso},
		{name: "one of two zone signing keys", keys: func(m *whiteBox) []Key { return append(split(m), m.key(dns.ED25519, ZoneSigning)) }, drop: []int{1}, alone: true},
		{name: "introduced zone signing key", keys: split, during: func(m *whiteBox, keys []Key) {
			m.change(keys[0], m.key(dns.ED25519, ZoneSigning))
			m.run(2)
		}, drop: []int{2}},
		{name: "replaced zone signing key", keys: split, during: func(m *whiteBox, keys []Key) {
			m.change(keys[0], m.key(dns.ED25519, ZoneSigning))
			m.run(2)
		}, drop: []int{1}, alone: true, fails: true},
		{name: "replaced key signing key", keys: split, during: func(m *whiteBox, keys []Key) {
			m.change(m.key(dns.ED25519, KeySigning), keys[1])
			m.run(2)
		}, drop: []int{0}, alone: true, parent: ParentFirst, fails: true},
		{name: "zone signing key while turning off", keys: split, during: func(m *whiteBox, _ []Key) {
			m.adopt(m.state.Disable())
		}, drop: []int{1}, fails: true, early: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			failMargin, misuseMargin := time.Hour, time.Hour
			for seed := range uint64(8) {
				m := newWhiteBox(t, seed, modelTiming())
				m.drops.central = seed%2 == 1
				if seed%4 == 2 {
					m.lagging = 60
				}
				keys := scenario.keys(m)
				m.change(keys...)
				m.settle()
				m.run(modelDSTTL / 10)
				if scenario.during != nil {
					scenario.during(m, keys)
				}
				var compromised []Compromise
				for _, i := range scenario.drop {
					compromised = append(compromised, m.compromise(m.state.Keys[i].DNSKEY, !scenario.alone))
				}
				exposure, err := m.drop(compromised...)
				if err != nil {
					t.Fatal(err)
				}
				if exposure.Parent != scenario.parent || exposure.FailUntil.IsZero() == scenario.fails || exposure.Settled {
					t.Fatalf("%+v", exposure)
				}
				for _, c := range compromised {
					if slices.ContainsFunc(m.contents[m.state.Step], func(k Key) bool { return samePublicKey(&k.DNSKEY, &c.Key) }) {
						t.Fatal("dropped key is still published")
					}
				}
				m.forget()
				if !scenario.fails && m.gaps != 0 {
					t.Fatal("unexpected validation gap")
				}
				failMargin = min(failMargin, m.drops.limit.FailUntil.Sub(m.lastGap))
				misuseMargin = min(misuseMargin, m.drops.limit.MisuseUntil.Sub(m.drops.lastForged))
			}
			if scenario.fails && !scenario.early && failMargin > 3*modelTick || misuseMargin > 3*modelTick {
				t.Fatalf("overstated limits: %v and %v", failMargin, misuseMargin)
			}
		})
	}
}

// Any key can be dropped at any moment of any change, repeatedly.
func TestWhiteBoxDropInterruption(t *testing.T) {
	var phases [4]atomic.Bool
	var disabling atomic.Bool
	modelRuns(t, 0, 40, func(t *testing.T, seed uint64) {
		t.Helper()
		m := newWhiteBox(t, seed, modelTiming())
		m.drops.central = m.random.IntN(2) == 0
		pick := func() []Key {
			algorithm := []uint8{dns.ED25519, dns.ECDSAP256SHA256}[m.random.IntN(2)]
			switch m.random.IntN(4) {
			case 0:
				return []Key{m.key(algorithm, Combined)}
			case 1:
				return []Key{m.key(algorithm, KeySigning), m.key(algorithm, KeySigning), m.key(algorithm, ZoneSigning)}
			case 2:
				return []Key{m.key(algorithm, KeySigning), m.key(algorithm, ZoneSigning), m.key(algorithm, ZoneSigning)}
			default:
				return []Key{m.key(algorithm, KeySigning), m.key(algorithm, ZoneSigning)}
			}
		}
		change := func(keep bool) {
			next := pick()
			if keep && len(m.state.Keys) > 1 {
				// Replace only the zone-signing keys.
				next = nil
				for _, k := range m.state.Keys {
					if k.Role == KeySigning {
						next = append(next, Key{DNSKEY: k.DNSKEY, Role: KeySigning})
					}
				}
				if next != nil {
					next = append(next, m.key(next[0].DNSKEY.Algorithm, ZoneSigning))
				} else {
					next = pick()
				}
			}
			m.change(next...)
		}
		change(false)
		m.settle()
		change(m.random.IntN(2) == 0)
		m.run(m.random.IntN(80))
		off := m.random.IntN(4) == 0
		if off {
			m.adopt(m.state.Disable())
			m.run(m.random.IntN(30))
		}
		for range 1 + m.random.IntN(2) {
			if len(m.state.Keys) == 0 {
				break
			}
			phases[m.state.Phase].Store(true)
			if m.state.Disabling() {
				disabling.Store(true)
			}
			key := m.state.Keys[m.random.IntN(len(m.state.Keys))].DNSKEY
			if _, err := m.drop(m.compromise(key, m.random.IntN(2) == 0)); errors.Is(err, ErrInactive) {
				_, err = m.drop(m.compromise(key, true))
				if err != nil {
					t.Fatal(err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			m.run(m.random.IntN(60))
		}
		m.settle()
		if off != (len(m.state.Keys) == 0) {
			t.Fatalf("seed %d: the change did not continue", seed)
		}
		if !off {
			change(true)
			m.settle()
		}
		m.forget()
	})
	for i := range phases {
		if !phases[i].Load() {
			t.Fatal("untested phase", i)
		}
	}
	if !disabling.Load() {
		t.Fatal("untested disable")
	}
}

func TestDropReport(t *testing.T) {
	now := time.Date(2026, time.December, 22, 0, 0, 0, 0, time.UTC)
	timing := Timing{MaxTTL: 7200, DSTTL: 500, KeySetValidity: 6 * time.Hour, DSValidity: 48 * time.Hour}
	ksk, zsk := testKey(t, KeySigning), testKey(t, ZoneSigning)
	stable := State{Step: 7, Keys: []StateKey{
		{DNSKEY: ksk.DNSKEY, Role: KeySigning, Active: KeySigning, Target: true, Requested: true, Seen: true},
		{DNSKEY: zsk.DNSKEY, Role: ZoneSigning, Active: ZoneSigning, Target: true, Prior: CachedAll},
	}}
	nextKSK, nextZSK := testKey(t, KeySigning), testKey(t, ZoneSigning)
	parent := heldBy([]dns.DS{*ksk.DNSKEY.ToDS(dns.SHA256)})
	sets := now.Add(30 * 24 * time.Hour)
	state, exposure, err := stable.Drop([]Compromise{{Key: zsk.DNSKEY, Successor: &nextZSK, KeySetsUntil: sets}}, Observation{Now: now, Parent: parent}, timing)
	if err != nil || state.Step != 8 || state.Phase != Stable || exposure != (Exposure{FailUntil: now.Add(2 * time.Hour), MisuseUntil: sets}) {
		t.Fatalf("%+v %v", exposure, err)
	}
	// A deadline for the servers gives the latest time, and Advance the real one.
	deadline := now.Add(time.Hour)
	if e := stateExposure(t, state, deadline, timing); !e.FailUntil.Equal(deadline.Add(2 * time.Hour)) {
		t.Fatalf("%+v", e)
	}
	advance := func(applied uint64, parent []ParentServer, want Wait) {
		t.Helper()
		var wait Wait
		if state, wait = advanceState(t, state, Observation{Now: now, Applied: applied, Parent: parent}, timing); wait != want {
			t.Fatalf("got %+v, want %+v", wait, want)
		}
	}
	advance(7, nil, Wait{For: WaitServers})
	now = now.Add(time.Minute)
	until := now.Add(2 * time.Hour)

	advance(8, parent, Wait{For: WaitCaches, Until: until})
	if e := stateExposure(t, state, now.Add(time.Hour), timing); e != (Exposure{FailUntil: until, MisuseUntil: sets, Settled: true}) {
		t.Fatalf("%+v", e)
	}
	if _, err = state.Change([]Key{ksk, zsk}); !errors.Is(err, ErrKey) {
		t.Fatal("a dropped key came back", err)
	}
	now = until
	advance(8, parent, Wait{})
	if len(state.Dropped) != 1 {
		t.Fatal("forgot a key that can be misused")
	}
	now = sets
	advance(8, parent, Wait{})
	if len(state.Dropped) != 0 {
		t.Fatal("remembers a harmless key")
	}

	state, exposure, err = stable.Drop([]Compromise{{Key: ksk.DNSKEY, Successor: &nextKSK}}, Observation{Now: now}, timing)
	if err != nil || state.Phase != Parent || exposure != (Exposure{FailUntil: now.Add(time.Hour), MisuseUntil: now.Add(48 * time.Hour), Parent: ParentFirst}) {
		t.Fatalf("%+v %v", exposure, err)
	}
	if ds, dsErr := state.ParentDS(0); dsErr != nil || len(ds) != 1 || !identifies(ds[0], &nextKSK.DNSKEY) {
		t.Fatal(ds, dsErr)
	}
	old, replaced := []dns.DS{*ksk.DNSKEY.ToDS(dns.SHA256)}, []dns.DS{*nextKSK.DNSKEY.ToDS(dns.SHA256)}
	old[0].Hdr.Ttl = 9000
	advance(8, []ParentServer{}, Wait{For: WaitParent})
	advance(8, heldBy(old), Wait{For: WaitParent})
	advance(8, heldBy(replaced), Wait{For: WaitParent})
	if !state.Dropped[0].GoneAt.Equal(now) || !stateExposure(t, state, now, timing).FailUntil.Equal(now.Add(9000*time.Second)) {
		t.Fatal("lost observed DS TTL")
	}
	now = now.Add(9000 * time.Second)
	advance(8, heldBy(replaced), Wait{})
	if state.Phase != Stable || !state.anchored(state.Keys[1]) {
		t.Fatalf("%+v", state)
	}
}

func TestDropRejects(t *testing.T) {
	ksk, zsk := testKey(t, KeySigning), testKey(t, ZoneSigning)
	state, err := State{}.Change([]Key{ksk, zsk})
	if err != nil {
		t.Fatal(err)
	}
	next, combined, short := testKey(t, ZoneSigning), testKey(t, Combined), testKey(t, ZoneSigning)
	short.DNSKEY.Hdr.Ttl = 60
	for name, tc := range map[string]struct {
		drop []Compromise
		want error
	}{
		"nothing":        {nil, ErrConfig},
		"unknown key":    {[]Compromise{{Key: next.DNSKEY}}, ErrKey},
		"no signer left": {[]Compromise{{Key: zsk.DNSKEY}}, ErrInactive},
		"no key left":    {[]Compromise{{Key: zsk.DNSKEY}, {Key: ksk.DNSKEY}}, ErrInactive},
		"twice":          {[]Compromise{{Key: zsk.DNSKEY, Successor: &next}, {Key: zsk.DNSKEY}}, ErrKey},
		"other role":     {[]Compromise{{Key: zsk.DNSKEY, Successor: &combined}}, ErrKey},
		"other TTL":      {[]Compromise{{Key: zsk.DNSKEY, Successor: &short}}, ErrKey},
		"itself":         {[]Compromise{{Key: zsk.DNSKEY, Successor: &zsk}}, ErrKey},
		"published key":  {[]Compromise{{Key: ksk.DNSKEY, Successor: &ksk}, {Key: zsk.DNSKEY, Successor: &next}}, ErrKey},
	} {
		if got, _, dropErr := state.Drop(tc.drop, Observation{}, Timing{}); !errors.Is(dropErr, tc.want) || got.Step != state.Step {
			t.Errorf("%s: %v", name, dropErr)
		}
	}
	replaced, _, err := state.Drop([]Compromise{{Key: zsk.DNSKEY, Successor: &next}}, Observation{}, Timing{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = replaced.Drop([]Compromise{{Key: next.DNSKEY, Successor: &zsk}}, Observation{}, Timing{}); !errors.Is(err, ErrKey) {
		t.Fatal("a dropped key succeeds another", err)
	}
}
