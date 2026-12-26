package dnssec

import (
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

const (
	modelTick   = 10 * time.Second
	modelKeyTTL = 100
	modelMaxTTL = 300
	modelDSTTL  = 200
	// Signatures of key sets and DS records can be replayed for longer.
	modelKeySets = 500 * time.Second
	modelParent  = 700 * time.Second
)

// whiteBox is a unit test fixture for State internals. It can manufacture
// states, inspect individual phases and inject inconsistent timestamps.
// Only world defines the external contract and runs the history sweep.
type whiteBox struct {
	t       *testing.T
	random  *rand.Rand
	clock   *timeshim.Fake
	timing  Timing
	state   State
	handles map[string]crypto.Signer
	// contents holds the keys and roles published at each step. A step without
	// keys is an unsigned zone.
	contents  map[uint64][]Key
	parentDS  map[uint64][]*dns.DS
	signals   map[uint64][]dns.RR
	previous  State
	servers   []modelNode
	parents   []modelNode
	keyCache  map[uint64]time.Time
	data      map[uint64]time.Time
	dsCache   map[string]cachedDS
	gaps      int
	allowGap  bool
	lastGap   time.Time
	observed  Observation
	older     Observation
	validated map[cacheCombination]bool
	drops     whiteBoxDrops
	// lagging delays the last server by this many ticks.
	lagging int
	// silent lets one in this many parent servers give no answer.
	silent int
	// epoch counts the corrections of the coordinator's clock.
	epoch uint64
}

type modelNode struct {
	// expires is when a server that gets no more steps stops to answer, because
	// its signed key set expires. It is zero for a connected server.
	expires time.Time
	ds      []dns.DS
	step    uint64
	delay   int
}

type cacheCombination struct {
	ds                string
	published, signed uint64
}

type cachedDS struct {
	expires time.Time
	records []dns.DS
}

func newWhiteBox(t *testing.T, seed uint64, timing Timing) *whiteBox {
	t.Helper()
	return &whiteBox{
		t: t, random: rand.New(rand.NewPCG(seed, 1)), timing: timing,
		clock:   timeshim.NewFake(time.Date(2026, time.December, 22, 0, 0, 0, 0, time.UTC)),
		handles: make(map[string]crypto.Signer), contents: map[uint64][]Key{0: nil},
		validated: make(map[cacheCombination]bool), parentDS: map[uint64][]*dns.DS{0: {}}, signals: make(map[uint64][]dns.RR), servers: make([]modelNode, 3), parents: make([]modelNode, 2),
		keyCache: make(map[uint64]time.Time), data: make(map[uint64]time.Time), dsCache: make(map[string]cachedDS),
		drops: whiteBoxDrops{keySets: make(map[uint64]time.Time), delegations: make(map[string]cachedDS)},
	}
}

func (m *whiteBox) key(algorithm uint8, role Role) Key {
	m.t.Helper()
	key, err := GenerateRole("example.", algorithm, modelKeyTTL, role)
	if err != nil {
		m.t.Fatal(err)
	}
	m.handles[key.DNSKEY.PublicKey] = key.Private
	return key
}

// adopt persists a state and proves that servers can sign with it.
func (m *whiteBox) adopt(state State) {
	m.t.Helper()
	m.previous = m.state
	m.state = state
	keys := state.SignerKeys(func(public dns.DNSKEY) crypto.Signer { return m.handles[public.PublicKey] })
	signals, err := state.Signals(0)
	if err != nil {
		m.t.Fatal(err)
	}
	parent, err := state.ParentDS(0)
	if err != nil {
		m.t.Fatal(err)
	}
	if previous, known := m.contents[state.Step]; known {
		if !slices.EqualFunc(keys, previous, func(a, b Key) bool { return a.DNSKEY == b.DNSKEY && a.Role == b.Role }) ||
			!slices.EqualFunc(parent, m.parentDS[state.Step], func(a, b *dns.DS) bool { return *a == *b }) ||
			!reflect.DeepEqual(signals, m.signals[state.Step]) {
			m.t.Fatalf("step %d changed publication", state.Step)
		}
		return
	}
	encoded, err := json.Marshal(state)
	if err != nil {
		m.t.Fatal(err)
	}
	m.state = State{}
	if err = json.Unmarshal(encoded, &m.state); err != nil || !reflect.DeepEqual(m.state, state) {
		m.t.Fatal("state does not survive storage", err)
	}
	m.contents[state.Step], m.parentDS[state.Step], m.signals[state.Step] = keys, parent, signals
	if len(keys) == 0 {
		return
	}
	if _, err = New(Config{Clock: m.clock, Keys: keys, Signals: signals}); err != nil {
		m.t.Fatalf("step %d, phase %d: %v", state.Step, state.Phase, err)
	}
}

func (m *whiteBox) change(keys ...Key) {
	m.t.Helper()
	next, err := m.state.Change(keys)
	if err != nil {
		m.t.Fatal(err)
	}
	m.adopt(next)
}

func (m *whiteBox) node(n *modelNode, extra int, apply func()) {
	if n.delay == 0 {
		apply()
		n.delay = m.random.IntN(6) + extra
	} else {
		n.delay--
	}
}

func (m *whiteBox) tick() Wait {
	m.t.Helper()
	m.clock.Advance(modelTick)
	now := m.clock.Now()
	observation := Observation{Now: now, Epoch: m.epoch, Applied: m.state.Step}
	for i := range m.servers {
		n := &m.servers[i]
		if !n.expires.IsZero() && !now.Before(n.expires) {
			continue
		}
		extra := 0
		if i == len(m.servers)-1 {
			extra = m.lagging
		}
		if n.expires.IsZero() {
			m.node(n, extra, func() { n.step = m.state.Step })
		}
		m.keyCache[n.step] = now.Add(modelKeyTTL * time.Second)
		if len(m.contents[n.step]) == 0 {
			// The negative DNSKEY answer has the TTL of ordinary data.
			m.keyCache[n.step] = now.Add(modelMaxTTL * time.Second)
		}
		m.data[n.step] = now.Add(modelMaxTTL * time.Second)
		observation.Applied = min(observation.Applied, n.step)
		observation.Latest = max(observation.Latest, n.step)
	}
	observation.Parent = make([]ParentServer, len(m.parents))
	for i := range m.parents {
		n := &m.parents[i]
		m.node(n, 0, func() {
			wanted := m.parentDS[m.state.Step]
			n.ds = nil
			for _, ds := range wanted {
				record := *ds
				record.Hdr.Ttl = modelDSTTL
				n.ds = append(n.ds, record)
			}
		})
		m.dsCache[fmt.Sprint(n.ds)] = cachedDS{records: n.ds, expires: now.Add(modelDSTTL * time.Second)}
		if m.silent == 0 || m.random.IntN(m.silent) != 0 {
			observation.Parent[i] = ParentServer{Known: true, DS: n.ds}
		}
	}
	m.older, m.observed = m.observed, observation
	m.validate(now)
	m.attack(now)
	next, wait := advanceState(m.t, m.state, observation, m.timing)
	m.checkObservation(next, observation)
	m.adopt(next)
	m.drops.report(stateExposure(m.t, m.state, now, m.timing))
	if !m.allowGap && m.lastGap.Equal(now) && !now.Before(m.drops.limit.FailUntil) {
		m.t.Fatalf("unreported validation gap at %v, step %d", now, next.Step)
	}
	return wait
}

// validate tries every combination of responses a resolver can hold.
func (m *whiteBox) validate(now time.Time) {
	expired := func(_ uint64, until time.Time) bool { return !now.Before(until) }
	maps.DeleteFunc(m.keyCache, expired)
	maps.DeleteFunc(m.data, expired)
	maps.DeleteFunc(m.dsCache, func(_ string, ds cachedDS) bool { return !now.Before(ds.expires) })
	for id, ds := range m.dsCache {
		if len(ds.records) == 0 {
			continue
		}
		for published := range m.keyCache {
			for signed := range m.data {
				combination := cacheCombination{id, published, signed}
				ok, found := m.validated[combination]
				if !found {
					ok = validators(ds.records, m.contents[published], m.contents[signed])
					m.validated[combination] = ok
				}
				if !ok {
					m.gaps++
					m.lastGap = now
				}
			}
		}
	}
}

// Exercise the same validator as world, also with a hypothetical digest.
func validators(ds []dns.DS, published, signed []Key) bool {
	return chain(ds, published, signed, func(uint8) bool { return true }) &&
		chain(ds, published, signed, func(digest uint8) bool { return digest != 255 })
}

func (m *whiteBox) checkTimes(next State, now time.Time) {
	m.t.Helper()
	check := func(times ...time.Time) {
		for _, at := range times {
			if at.After(now) {
				m.t.Fatalf("future observation %v at %v", at, now)
			}
		}
	}
	check(next.ObservedAt, next.ParentAt, next.ParentThrough, next.AppliedAt, next.ConfirmedAt, next.CleanAt, next.AdoptedAt)
	for _, k := range next.Keys {
		check(k.PresentAt, k.AbsentAt)
	}
	for _, d := range next.Dropped {
		check(d.ReplacedAt, d.GoneAt)
	}
}

func (m *whiteBox) checkObservation(next State, _ Observation) {
	m.t.Helper()
	m.checkTimes(next, next.ObservedAt)
	for _, k := range m.state.Keys {
		if slices.ContainsFunc(next.Keys, func(other StateKey) bool { return other.DNSKEY == k.DNSKEY }) || next.dropped(&k.DNSKEY) {
			continue
		}
		for _, cached := range m.dsCache {
			for _, ds := range cached.records {
				if ds.Algorithm == k.DNSKEY.Algorithm && ds.KeyTag == k.DNSKEY.KeyTag() && (ds.DigestType == 255 || ds.Digest == k.DNSKEY.ToDS(ds.DigestType).Digest) {
					m.t.Fatalf("withdrew a possible DS target at step %d", next.Step)
				}
			}
		}
	}
}

// settle runs until the coordinator reports no outstanding wait.
func (m *whiteBox) settle() {
	m.t.Helper()
	for range 2000 {
		if m.tick().For == WaitNothing && m.state.Phase == Stable {
			return
		}
	}
	m.t.Fatalf("stuck in phase %d", m.state.Phase)
}

func (m *whiteBox) run(ticks int) {
	m.t.Helper()
	for range ticks {
		m.tick()
	}
}

func TestWhiteBoxStateWithoutValidationGap(t *testing.T) {
	timing := Timing{MaxTTL: modelMaxTTL, DSTTL: modelDSTTL}
	for _, scenario := range []struct {
		name string
		run  func(m *whiteBox)
	}{
		{"zone signing key", func(m *whiteBox) {
			ksk := m.key(dns.ED25519, KeySigning)
			m.change(ksk, m.key(dns.ED25519, ZoneSigning))
			m.settle()
			m.change(ksk, m.key(dns.ED25519, ZoneSigning))
			m.settle()
		}},
		{"key signing key", func(m *whiteBox) {
			zsk := m.key(dns.ED25519, ZoneSigning)
			m.change(m.key(dns.ED25519, KeySigning), zsk)
			m.settle()
			m.change(m.key(dns.ED25519, KeySigning), zsk)
			m.settle()
		}},
		{"combined key", func(m *whiteBox) {
			m.change(m.key(dns.ED25519, Combined))
			m.settle()
			m.change(m.key(dns.ED25519, Combined))
			m.settle()
		}},
		{"split and join", func(m *whiteBox) {
			key := m.key(dns.ED25519, Combined)
			m.change(key)
			m.settle()
			split := key
			split.Role = KeySigning
			m.change(split, m.key(dns.ED25519, ZoneSigning))
			m.settle()
			m.change(key)
			m.settle()
		}},
		{"extra keys", func(m *whiteBox) {
			first, second := m.key(dns.ED25519, KeySigning), m.key(dns.ED25519, KeySigning)
			zsk := m.key(dns.ED25519, ZoneSigning)
			m.change(first, zsk)
			m.settle()
			m.change(first, second, zsk)
			m.settle()
			m.change(second, zsk)
			m.settle()
		}},
		{"algorithm", func(m *whiteBox) {
			m.change(m.key(dns.ED25519, KeySigning), m.key(dns.ED25519, ZoneSigning))
			m.settle()
			m.change(m.key(dns.ECDSAP256SHA256, Combined))
			m.settle()
			m.change(m.key(dns.ED25519, KeySigning), m.key(dns.ED25519, ZoneSigning))
			m.settle()
		}},
		{"replaced before the first delegation", func(m *whiteBox) {
			m.change(m.key(dns.ED25519, Combined))
			for m.state.Phase != Parent {
				m.tick()
			}
			// A parent server may already have the first key.
			m.run(m.random.IntN(3))
			if m.state.Phase == Parent {
				m.change(m.key(dns.ECDSAP256SHA256, Combined))
			}
			m.settle()
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			for seed := range uint64(8) {
				m := newWhiteBox(t, seed, timing)
				if seed%2 == 1 {
					m.lagging = 60
				}
				m.run(3)
				scenario.run(m)
				if len(m.state.Keys) == 0 {
					t.Fatal("zone is unsigned")
				}
				m.adopt(m.state.Disable())
				m.settle()
				if m.gaps != 0 || len(m.state.Keys) != 0 {
					t.Fatalf("seed %d: %d validation gaps, %d keys left", seed, m.gaps, len(m.state.Keys))
				}
			}
		})
	}
}

// Disabling can interrupt any change at any moment, and signing can resume at
// any moment of disabling.
func TestWhiteBoxStateInterruption(t *testing.T) {
	modelRuns(t, 0, 30, func(t *testing.T, seed uint64) {
		t.Helper()
		m := newWhiteBox(t, seed, Timing{MaxTTL: modelMaxTTL, DSTTL: modelDSTTL})
		m.silent = 2 * m.random.IntN(3)
		algorithms := []uint8{dns.ED25519, dns.ECDSAP256SHA256}
		pick := func() []Key {
			algorithm := algorithms[m.random.IntN(2)]
			if m.random.IntN(2) == 0 {
				return []Key{m.key(algorithm, Combined)}
			}
			return []Key{m.key(algorithm, KeySigning), m.key(algorithm, ZoneSigning)}
		}
		m.change(pick()...)
		m.settle()
		for range 3 {
			m.change(pick()...)
			m.run(m.random.IntN(90))
			m.adopt(m.state.Disable())
			m.run(m.random.IntN(40))
			m.change(pick()...)
			m.settle()
		}
		if m.gaps != 0 {
			t.Fatalf("seed %d: %d validation gaps", seed, m.gaps)
		}
	})
}

// The model must be able to see the gaps that the waits prevent.
func TestWhiteBoxStateDetectsShortWaits(t *testing.T) {
	gaps := 0
	for seed := range uint64(4) {
		m := newWhiteBox(t, seed, Timing{MaxTTL: 1, DSTTL: 1})
		m.allowGap = true
		m.change(m.key(dns.ED25519, KeySigning), m.key(dns.ED25519, ZoneSigning))
		m.settle()
		m.change(m.key(dns.ECDSAP256SHA256, Combined))
		m.settle()
		gaps += m.gaps
	}
	if gaps == 0 {
		t.Fatal("no gap found with understated TTLs")
	}
}

func TestStateWaits(t *testing.T) {
	now := time.Date(2026, time.December, 22, 0, 0, 0, 0, time.UTC)
	timing := Timing{MaxTTL: 1000, DSTTL: 500}
	first, second := testKey(t, KeySigning), testKey(t, KeySigning)
	zsk := testKey(t, ZoneSigning)
	stable := State{Step: 7, Keys: []StateKey{
		{DNSKEY: first.DNSKEY, Role: KeySigning, Active: KeySigning, Target: true, Requested: true, Seen: true},
		{DNSKEY: zsk.DNSKEY, Role: ZoneSigning, Active: ZoneSigning, Target: true, Prior: CachedAll},
	}}
	same, err := stable.Change([]Key{first, zsk})
	if err != nil || same.Step != stable.Step || same.Phase != Stable {
		t.Fatal("identical keys started a change", err)
	}
	state, err := stable.Change([]Key{second, zsk})
	if err != nil {
		t.Fatal(err)
	}
	if state.Phase != Introduced || state.Step != 8 {
		t.Fatal(state.Phase, state.Step)
	}
	if _, err = state.Change([]Key{first, zsk}); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	advance := func(applied uint64, parent []ParentServer, want Wait, phase Phase) {
		t.Helper()
		var wait Wait
		if state, wait = advanceState(t, state, Observation{Now: now, Applied: applied, Parent: parent}, timing); wait != want || state.Phase != phase {
			t.Fatalf("got %+v in phase %d, want %+v in phase %d", wait, state.Phase, want, phase)
		}
	}
	held := heldBy
	silent := func(servers ...[]dns.DS) []ParentServer { return append(held(servers...), ParentServer{}) }
	old, next := []dns.DS{*first.DNSKEY.ToDS(dns.SHA256)}, []dns.DS{*second.DNSKEY.ToDS(dns.SHA384)}
	old[0].Hdr.Ttl, next[0].Hdr.Ttl = 600, 700
	advance(7, nil, Wait{For: WaitServers}, Introduced)
	advance(8, nil, Wait{For: WaitCaches, Until: now.Add(time.Hour)}, Introduced)
	now = now.Add(30 * time.Minute)
	advance(7, nil, Wait{For: WaitServers}, Introduced)
	advance(8, nil, Wait{For: WaitCaches, Until: now.Add(time.Hour)}, Introduced)
	now = now.Add(time.Hour)
	advance(8, nil, Wait{For: WaitServers}, Parent)
	advance(9, nil, Wait{For: WaitParent}, Parent)
	advance(9, held(old, old), Wait{For: WaitParent}, Parent)
	advance(9, held(old, next), Wait{For: WaitParent}, Parent)
	advance(9, held(nil, next), Wait{For: WaitParent}, Parent)
	advance(9, silent(next, next), Wait{For: WaitParent}, Parent)
	advance(9, held(), Wait{For: WaitParent}, Parent)
	advance(9, held(next, next), Wait{For: WaitCaches, Until: now.Add(700 * time.Second)}, Parent)
	now = now.Add(time.Minute)
	advance(9, silent(next), Wait{For: WaitCaches, Until: now.Add(640 * time.Second)}, Parent)
	advance(9, silent(append(slices.Clone(old), next...)), Wait{For: WaitParent}, Parent)
	advance(9, held(append(slices.Clone(old), next...), next), Wait{For: WaitParent}, Parent)
	advance(9, held(next, next), Wait{For: WaitCaches, Until: now.Add(700 * time.Second)}, Parent)
	now = now.Add(700 * time.Second)
	advance(9, held(next, next), Wait{}, Stable)
	if state.Step != 10 || len(state.Keys) != 2 || !state.anchored(state.Keys[1]) {
		t.Fatalf("%+v", state)
	}
	if off := state.Disable(); !off.Disabling() || off.Disable().Step != off.Step || off.Phase != Parent {
		t.Fatal("disable")
	}
}

func heldBy(servers ...[]dns.DS) []ParentServer {
	parent := make([]ParentServer, len(servers))
	for i, ds := range servers {
		parent[i] = ParentServer{Known: true, DS: ds}
	}
	return parent
}

func testKey(t *testing.T, role Role) Key {
	t.Helper()
	key, err := GenerateRole("example.", dns.ED25519, 3600, role)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestStateSignals(t *testing.T) {
	ksk, zsk := testKey(t, KeySigning), testKey(t, ZoneSigning)
	enabling, err := State{}.Change([]Key{ksk, zsk})
	if err != nil {
		t.Fatal(err)
	}
	count := func(s State) (int, int) {
		ds, dsErr := s.ParentDS(0)
		signals, signalErr := s.Signals(0)
		if dsErr != nil || signalErr != nil {
			t.Fatal(dsErr, signalErr)
		}
		return len(ds), len(signals)
	}
	if ds, signals := count(enabling); ds != 0 || signals != 0 {
		t.Fatal("delegation requested before the signatures are visible")
	}
	parent := enabling.enter(Parent)
	if ds, signals := count(parent); ds != 1 || signals != 2 {
		t.Fatal(ds, signals)
	}
	disabling := parent.Disable()
	signals, err := disabling.Signals(0)
	if err != nil || len(signals) != 2 || signals[0].(*dns.CDS).Algorithm != 0 {
		t.Fatal("deletion request", signals, err)
	}
	if ds, _ := count(disabling); ds != 0 {
		t.Fatal("disabling keeps the delegation")
	}
}

func TestStateRejectsKeys(t *testing.T) {
	ksk, zsk := testKey(t, KeySigning), testKey(t, ZoneSigning)
	state := State{Keys: []StateKey{{DNSKEY: ksk.DNSKEY, Role: KeySigning, Active: KeySigning, Target: true, Requested: true, Seen: true}, {DNSKEY: zsk.DNSKEY, Role: ZoneSigning, Active: ZoneSigning, Target: true}}}
	otherTTL := testKey(t, ZoneSigning)
	otherTTL.DNSKEY.Hdr.Ttl = 60
	standby := zsk
	standby.Role = Standby
	for name, keys := range map[string][]Key{
		"none":        nil,
		"no ZSK":      {ksk},
		"no KSK":      {zsk},
		"standby":     {ksk, standby},
		"duplicate":   {ksk, zsk, zsk},
		"mixed TTL":   {ksk, otherTTL},
		"changed TTL": {func() Key { k := ksk; k.DNSKEY.Hdr.Ttl = 60; return k }(), otherTTL},
	} {
		if got, err := state.Change(keys); err == nil || !reflect.DeepEqual(got, state) {
			t.Error("accepted", name)
		}
	}
}

func advanceState(t *testing.T, s State, o Observation, timing Timing) (State, Wait) {
	t.Helper()
	next, wait, err := s.Advance(o, timing)
	if err != nil {
		t.Fatal(err)
	}
	return next, wait
}

func stateExposure(t *testing.T, s State, now time.Time, timing Timing) Exposure {
	t.Helper()
	e, err := s.Exposure(now, timing)
	if err != nil {
		t.Fatal(err)
	}
	return e
}
