package dnssec

import (
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"reflect"
	"slices"
	"strconv"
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

// zoneModel simulates several answering servers and parent servers that adopt
// changes after independent delays, and every resolver cache that any past
// response can still fill. A cache may combine DS, DNSKEY and data responses
// from different servers and different times.
type zoneModel struct {
	t       *testing.T
	random  *rand.Rand
	clock   *timeshim.Fake
	timing  Timing
	state   State
	handles map[string]crypto.Signer
	// contents holds the keys and roles published at each step. A step without
	// keys is an unsigned zone.
	contents map[uint64][]Key
	servers  []modelNode
	parents  []modelNode
	keyCache map[uint64]time.Time
	data     map[uint64]time.Time
	dsCache  map[string]cachedDS
	gaps     int
	lastGap  time.Time
	observed Observation
	drops    dropModel
	// lagging delays the last server by this many ticks.
	lagging int
	// silent lets one in this many parent servers give no answer.
	silent int
}

type modelNode struct {
	// expires is when a server that gets no more steps stops to answer, because
	// its signed key set expires. It is zero for a connected server.
	expires time.Time
	ds      []dns.DS
	step    uint64
	delay   int
}

type cachedDS struct {
	expires time.Time
	records []dns.DS
}

func newZoneModel(t *testing.T, seed uint64, timing Timing) *zoneModel {
	t.Helper()
	return &zoneModel{
		t: t, random: rand.New(rand.NewPCG(seed, 1)), timing: timing,
		clock:   timeshim.NewFake(time.Date(2026, time.December, 22, 0, 0, 0, 0, time.UTC)),
		handles: make(map[string]crypto.Signer), contents: map[uint64][]Key{0: nil},
		servers: make([]modelNode, 3), parents: make([]modelNode, 2),
		keyCache: make(map[uint64]time.Time), data: make(map[uint64]time.Time), dsCache: make(map[string]cachedDS),
		drops: dropModel{keySets: make(map[uint64]time.Time), delegations: make(map[string]cachedDS)},
	}
}

func (m *zoneModel) key(algorithm uint8, role Role) Key {
	m.t.Helper()
	key, err := GenerateRole("example.", algorithm, modelKeyTTL, role)
	if err != nil {
		m.t.Fatal(err)
	}
	m.handles[key.DNSKEY.PublicKey] = key.Private
	return key
}

// adopt persists a state and proves that servers can sign with it.
func (m *zoneModel) adopt(state State) {
	m.t.Helper()
	encoded, err := json.Marshal(state)
	if err != nil {
		m.t.Fatal(err)
	}
	m.state = State{}
	if err = json.Unmarshal(encoded, &m.state); err != nil || !reflect.DeepEqual(m.state, state) && len(state.Keys) != 0 {
		m.t.Fatal("state does not survive storage", err)
	}
	if _, known := m.contents[state.Step]; known {
		return
	}
	keys := m.state.SignerKeys(func(public dns.DNSKEY) crypto.Signer { return m.handles[public.PublicKey] })
	m.contents[state.Step] = keys
	if len(keys) == 0 {
		return
	}
	signals, err := m.state.Signals(0)
	if err != nil {
		m.t.Fatal(err)
	}
	if _, err = New(Config{Clock: m.clock, Keys: keys, Signals: signals}); err != nil {
		m.t.Fatalf("step %d, phase %d: %v", state.Step, state.Phase, err)
	}
}

func (m *zoneModel) change(keys ...Key) {
	m.t.Helper()
	next, err := m.state.Change(keys)
	if err != nil {
		m.t.Fatal(err)
	}
	m.adopt(next)
}

func (m *zoneModel) node(n *modelNode, extra int, apply func()) {
	if n.delay == 0 {
		apply()
		n.delay = m.random.IntN(6) + extra
	} else {
		n.delay--
	}
}

func (m *zoneModel) tick() Wait {
	m.t.Helper()
	m.clock.Advance(modelTick)
	now := m.clock.Now()
	observation := Observation{Now: now, Applied: m.state.Step}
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
			wanted, err := m.state.ParentDS(0)
			if err != nil {
				m.t.Fatal(err)
			}
			n.ds = nil
			for _, ds := range wanted {
				ds.Hdr.Ttl = modelDSTTL
				n.ds = append(n.ds, *ds)
			}
		})
		m.dsCache[fmt.Sprint(n.ds)] = cachedDS{records: n.ds, expires: now.Add(modelDSTTL * time.Second)}
		if m.silent == 0 || m.random.IntN(m.silent) != 0 {
			observation.Parent[i] = ParentServer{Known: true, DS: n.ds}
		}
	}
	m.observed = observation
	m.validate(now)
	m.attack(now)
	next, wait := m.state.Advance(observation, m.timing)
	m.adopt(next)
	m.drops.report(m.state.Exposure(now, m.timing))
	return wait
}

// validate tries every combination of responses a resolver can hold.
func (m *zoneModel) validate(now time.Time) {
	expired := func(_ uint64, until time.Time) bool { return !now.Before(until) }
	maps.DeleteFunc(m.keyCache, expired)
	maps.DeleteFunc(m.data, expired)
	maps.DeleteFunc(m.dsCache, func(_ string, ds cachedDS) bool { return !now.Before(ds.expires) })
	for _, ds := range m.dsCache {
		if len(ds.records) == 0 {
			continue
		}
		for published := range m.keyCache {
			for signed := range m.data {
				if !validates(ds.records, m.contents[published], m.contents[signed]) {
					m.gaps++
					m.lastGap = now
				}
			}
		}
	}
}

// validates is the strictest resolver: every algorithm in the DS set needs a
// chain from the DS through a self-signed DNSKEY set to the data signature.
func validates(ds []dns.DS, published, signed []Key) bool {
	for i := range ds {
		entry, data := false, false
		for j := range published {
			key := &published[j]
			if key.DNSKEY.Algorithm != ds[i].Algorithm {
				continue
			}
			for k := range ds {
				entry = entry || key.Role.signsKeys() && identifies(&ds[k], &key.DNSKEY)
			}
			data = data || slices.ContainsFunc(signed, func(s Key) bool {
				return s.Role.signsData() && s.DNSKEY.PublicKey == key.DNSKEY.PublicKey
			})
		}
		if !entry || !data {
			return false
		}
	}
	return true
}

// settle runs until the change completes and all caches have expired.
func (m *zoneModel) settle() {
	m.t.Helper()
	for range 2000 {
		if m.state.Phase == Stable {
			break
		}
		m.tick()
	}
	if m.state.Phase != Stable {
		m.t.Fatalf("stuck in phase %d", m.state.Phase)
	}
	for range 5 {
		m.tick()
	}
}

func (m *zoneModel) run(ticks int) {
	m.t.Helper()
	for range ticks {
		m.tick()
	}
}

// modelSeeds returns how many random histories a test tries.
func modelSeeds(usual uint64) uint64 {
	if n, err := strconv.ParseUint(os.Getenv("DNSSEC_MODEL_SEEDS"), 10, 64); err == nil {
		return n
	}
	return usual
}

func TestStateWithoutValidationGap(t *testing.T) {
	timing := Timing{MaxTTL: modelMaxTTL, DSTTL: modelDSTTL}
	for _, scenario := range []struct {
		name string
		run  func(m *zoneModel)
	}{
		{"zone signing key", func(m *zoneModel) {
			ksk := m.key(dns.ED25519, KeySigning)
			m.change(ksk, m.key(dns.ED25519, ZoneSigning))
			m.settle()
			m.change(ksk, m.key(dns.ED25519, ZoneSigning))
			m.settle()
		}},
		{"key signing key", func(m *zoneModel) {
			zsk := m.key(dns.ED25519, ZoneSigning)
			m.change(m.key(dns.ED25519, KeySigning), zsk)
			m.settle()
			m.change(m.key(dns.ED25519, KeySigning), zsk)
			m.settle()
		}},
		{"combined key", func(m *zoneModel) {
			m.change(m.key(dns.ED25519, Combined))
			m.settle()
			m.change(m.key(dns.ED25519, Combined))
			m.settle()
		}},
		{"split and join", func(m *zoneModel) {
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
		{"extra keys", func(m *zoneModel) {
			first, second := m.key(dns.ED25519, KeySigning), m.key(dns.ED25519, KeySigning)
			zsk := m.key(dns.ED25519, ZoneSigning)
			m.change(first, zsk)
			m.settle()
			m.change(first, second, zsk)
			m.settle()
			m.change(second, zsk)
			m.settle()
		}},
		{"algorithm", func(m *zoneModel) {
			m.change(m.key(dns.ED25519, KeySigning), m.key(dns.ED25519, ZoneSigning))
			m.settle()
			m.change(m.key(dns.ECDSAP256SHA256, Combined))
			m.settle()
			m.change(m.key(dns.ED25519, KeySigning), m.key(dns.ED25519, ZoneSigning))
			m.settle()
		}},
		{"replaced before the first delegation", func(m *zoneModel) {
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
				m := newZoneModel(t, seed, timing)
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
func TestStateInterruption(t *testing.T) {
	for seed := range modelSeeds(30) {
		m := newZoneModel(t, seed, Timing{MaxTTL: modelMaxTTL, DSTTL: modelDSTTL})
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
	}
}

// The model must be able to see the gaps that the waits prevent.
func TestStateModelDetectsShortWaits(t *testing.T) {
	gaps := 0
	for seed := range uint64(4) {
		m := newZoneModel(t, seed, Timing{MaxTTL: 1, DSTTL: 1})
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
		{DNSKEY: first.DNSKEY, Role: KeySigning, Active: KeySigning, Target: true, Anchored: true, HeldFrom: now},
		{DNSKEY: zsk.DNSKEY, Role: ZoneSigning, Active: ZoneSigning, Target: true, Cached: CachedAll},
	}}
	same, err := stable.Change([]Key{first, zsk})
	if err != nil || same.Step != stable.Step || same.Phase != Stable {
		t.Fatal("identical keys started a change", err)
	}
	state, err := stable.Change([]Key{second, zsk})
	if err != nil || state.Phase != Introduced || state.Step != 8 {
		t.Fatal(state.Phase, err)
	}
	if _, err = state.Change([]Key{first, zsk}); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	advance := func(applied uint64, parent []ParentServer, want Wait, phase Phase) {
		t.Helper()
		var wait Wait
		if state, wait = state.Advance(Observation{Now: now, Applied: applied, Parent: parent}, timing); wait != want || state.Phase != phase {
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
	advance(9, nil, Wait{}, Stable)
	if state.Step != 10 || len(state.Keys) != 2 || !state.Keys[1].Anchored {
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
	parent := enabling
	parent.Phase = Parent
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
	state := State{Keys: []StateKey{{DNSKEY: ksk.DNSKEY, Role: KeySigning, Active: KeySigning, Target: true, Anchored: true}, {DNSKEY: zsk.DNSKEY, Role: ZoneSigning, Active: ZoneSigning, Target: true}}}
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
