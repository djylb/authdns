package dnssec

import (
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// world is the reference for State. It simulates only what exists outside the
// coordinator: answering servers that publish what they were given, parent
// servers with their own DS sets, every answer that a cache may still hold or
// an attacker may replay, and validators that combine them freely. It reads
// no field of State but Step, which the servers report, and knows nothing of
// phases or waits. It judges the following:
//
//   - Every DS, DNSKEY and data answer that is still within its TTL validates
//     together (RFC 4035 section 5), unless Exposure.FailUntil announces a failure.
//   - No validator accepts an answer made with a dropped key, from records
//     that can still be replayed, after Exposure.MisuseUntil.
//   - While the parent keeps denying the dropped keys, it needs no urgent
//     intervention and settled limits stay final.
//   - A step number never stands for two publications.
//   - A calm world lets every change finish.
type world struct {
	t   *testing.T
	rng *rand.Rand
	cfg worldConfig
	// now is the true time. The coordinator reads now plus skew, and each
	// correction of its clock starts a new epoch. Its state has the times of
	// the newest epoch that an observation reported to it.
	now      time.Time
	skew     time.Duration
	epoch    uint64
	skews    []time.Duration
	reported uint64
	// newest is the latest time of a reported observation of that epoch,
	// and late counts the observations that were reported after a newer one.
	newest time.Time
	late   uint64

	steps   map[uint64]publication
	head    uint64
	servers []worldNode
	parents []worldNode
	// answered and delegated hold when a server last gave the answers of a
	// step, and a parent server a DS set.
	answered  map[uint64]servedStep
	delegated map[string]servedDS
	stolen    []dns.DNSKEY
	verdicts  map[string]bool
	samples   []Observation
	denial    worldDenial

	// The coordinator keeps its state only in stored form.
	stored  []byte
	handles map[string]crypto.Signer
	wanted  []Key
	wait    Wait
	queue   []queued

	// lag bounds the ticks between two synchronizations of a node. chaos
	// delays, repeats and loses observations, and silences parent servers.
	lag    int
	chaos  bool
	manual bool
	// forgotten lists stolen keys whose record a restored backup did not have.
	forgotten []dns.DNSKEY
	// claimed replaces the true bounds in what the coordinator is told, and
	// findings then collects what the judge sees instead of failing the test.
	claimed  *Timing
	findings []string
}

func (w *world) timing() Timing {
	if w.claimed != nil {
		return *w.claimed
	}
	return w.cfg.timing()
}

// findf reports a verdict against the coordinator.
func (w *world) findf(format string, args ...any) {
	w.t.Helper()
	if w.claimed == nil {
		w.t.Fatalf(format, args...)
	}
	w.findings = append(w.findings, fmt.Sprintf(format, args...))
}

type worldConfig struct {
	tick             time.Duration
	keyTTL, dataTTL  uint32
	dsTTL            uint32
	keySets, dsValid time.Duration
}

// timing states the bounds as a caller does: MaxTTL is the TTL of the data,
// and the DNSKEY TTL is in the keys.
func (c worldConfig) timing() Timing {
	return Timing{MaxTTL: c.dataTTL, DSTTL: c.dsTTL, KeySetValidity: c.keySets, DSValidity: c.dsValid}
}

// publication is what the answering servers and the parent get for one step.
type publication struct {
	keys     []Key
	ds       []dns.DS
	identity string
}

type worldNode struct {
	ds     []dns.DS
	step   uint64
	due    int
	frozen bool
}

type servedStep struct {
	last, keysUntil, dataUntil time.Time
}

type servedDS struct {
	last    time.Time
	records []dns.DS
}

// worldDenial follows reports to the coordinator, not answers that only
// the validators saw. A new drop or takeover changes which keys count.
type worldDenial struct {
	until   time.Time
	settled Exposure
	timing  Timing
}

type queued struct {
	Observation
	due time.Time
}

func newWorld(t *testing.T, seed uint64, cfg worldConfig) *world {
	t.Helper()
	w := &world{
		t: t, rng: rand.New(rand.NewPCG(seed, 7)), cfg: cfg,
		now:   time.Date(2026, time.December, 22, 0, 0, 0, 0, time.UTC),
		steps: map[uint64]publication{0: {identity: "unsigned"}}, servers: make([]worldNode, 3), parents: make([]worldNode, 2),
		answered: make(map[uint64]servedStep), delegated: make(map[string]servedDS), verdicts: make(map[string]bool),
		handles: make(map[string]crypto.Signer), lag: 3, skews: []time.Duration{0},
	}
	w.save(State{})
	return w
}

// randomConfig varies the order of the three TTLs and of the signature validities.
func randomConfig(rng *rand.Rand) worldConfig {
	return worldConfig{
		tick: 10 * time.Second, keyTTL: randomTTL(rng), dataTTL: randomTTL(rng), dsTTL: randomTTL(rng),
		keySets: time.Duration(300+100*rng.IntN(5)) * time.Second, dsValid: time.Duration(300+100*rng.IntN(9)) * time.Second,
	}
}

func randomTTL(rng *rand.Rand) uint32 { return uint32(20 + 10*rng.IntN(29)) }

func (w *world) clock() time.Time { return w.now.Add(w.skew) }

func (w *world) key(algorithm uint8, role Role) Key {
	w.t.Helper()
	key, err := GenerateRole("example.", algorithm, w.cfg.keyTTL, role)
	if err != nil {
		w.t.Fatal(err)
	}
	w.handles[key.DNSKEY.PublicKey] = key.Private
	key.Private = nil
	return key
}

// load reads the stored state, as a coordinator does before every operation.
func (w *world) load() (State, error) {
	var s State
	err := json.Unmarshal(w.stored, &s)
	return s, err
}

func (w *world) state() State {
	w.t.Helper()
	s, err := w.load()
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

// save stores a state and hands a new step to the servers and the parent.
func (w *world) save(s State) {
	w.t.Helper()
	raw, err := json.Marshal(s)
	if err != nil {
		w.t.Fatal(err)
	}
	var back State
	if err = json.Unmarshal(raw, &back); err != nil || !reflect.DeepEqual(back, s) {
		w.t.Fatalf("state does not survive storage: %v\n%s", err, raw)
	}
	w.stored = raw
	p := publication{keys: s.SignerKeys(func(dns.DNSKEY) crypto.Signer { return nil })}
	ds, err := s.ParentDS(0)
	if err != nil {
		w.t.Fatal(err)
	}
	signals, err := s.Signals(0)
	if err != nil {
		w.t.Fatal(err)
	}
	var lines []string
	for _, k := range p.keys {
		lines = append(lines, fmt.Sprintf("%s %d", k.DNSKEY.String(), k.Role))
	}
	for _, record := range ds {
		copied := *record
		copied.Hdr.Ttl = w.cfg.dsTTL
		p.ds = append(p.ds, copied)
		lines = append(lines, record.String())
	}
	for _, record := range signals {
		lines = append(lines, record.String())
	}
	if len(p.keys) == 0 {
		lines = append(lines, "unsigned")
	}
	p.identity = strings.Join(lines, "\n")
	if known, ok := w.steps[s.Step]; ok {
		if known.identity != p.identity {
			w.t.Fatalf("step %d stands for two publications:\n%s\nand\n%s", s.Step, known.identity, p.identity)
		}
		return
	}
	if s.Step < w.head {
		w.t.Fatalf("new step %d below the published step %d", s.Step, w.head)
	}
	if len(p.keys) != 0 {
		signers := s.SignerKeys(func(public dns.DNSKEY) crypto.Signer { return w.handles[public.PublicKey] })
		if _, err = New(Config{Keys: signers, Signals: signals}); err != nil {
			w.t.Fatalf("servers cannot sign step %d: %v", s.Step, err)
		}
	}
	w.steps[s.Step], w.head = p, s.Step
}

// foreign publishes keys and DS records that no State of this test chose, as
// the previous operator of a zone does.
func (w *world) foreign(ds []dns.DS, keys ...Key) {
	w.head++
	p := publication{keys: keys, identity: fmt.Sprint("foreign ", w.head)}
	for _, record := range ds {
		record.Hdr.Ttl = w.cfg.dsTTL
		p.ds = append(p.ds, record)
	}
	w.steps[w.head] = p
}

func (w *world) sync(n *worldNode, apply func()) {
	if n.frozen {
		return
	}
	if n.due > 0 {
		n.due--
		return
	}
	apply()
	n.due = w.rng.IntN(w.lag + 1)
}

// tick lets time pass, moves the servers, serves answers, delivers
// observations to the coordinator and judges what validators can see.
func (w *world) tick() {
	w.t.Helper()
	w.now = w.now.Add(w.cfg.tick)
	for i := range w.servers {
		n := &w.servers[i]
		if !w.manual {
			w.sync(n, func() { n.step = w.head })
		}
		answer := w.answered[n.step]
		answer.last = w.now
		if until := w.now.Add(ttl(w.cfg.dataTTL)); until.After(answer.dataUntil) {
			answer.dataUntil = until
		}
		// Negative answers have the TTL of ordinary data.
		answer.keysUntil = answer.dataUntil
		if keys := w.steps[n.step].keys; len(keys) != 0 {
			answer.keysUntil = w.now.Add(ttl(keys[0].DNSKEY.Hdr.Ttl))
		}
		w.answered[n.step] = answer
	}
	for i := range w.parents {
		n := &w.parents[i]
		if !w.manual {
			// A parent server follows the request of any one server,
			// also of one that is behind.
			w.sync(n, func() { n.ds = w.steps[w.servers[w.rng.IntN(len(w.servers))].step].ds })
		}
		// The parent chooses its own TTL, even for an older request.
		if len(n.ds) > 0 && n.ds[0].Hdr.Ttl != w.cfg.dsTTL {
			n.ds = slices.Clone(n.ds)
			for j := range n.ds {
				n.ds[j].Hdr.Ttl = w.cfg.dsTTL
			}
		}
		w.delegated[fmt.Sprint(n.ds)] = servedDS{last: w.now, records: n.ds}
	}
	current := w.sample()
	w.samples = append(w.samples, current)
	if !w.manual {
		w.send(current)
		w.deliver()
	}
	w.judge()
}

// sample is what an observer finds at this moment.
func (w *world) sample() Observation {
	o := Observation{Now: w.clock(), Epoch: w.epoch, Applied: w.servers[0].step}
	for _, n := range w.servers {
		o.Applied, o.Latest = min(o.Applied, n.step), max(o.Latest, n.step)
	}
	for _, n := range w.parents {
		o.Parent = append(o.Parent, ParentServer{Known: true, DS: slices.Clone(n.ds)})
	}
	return o
}

func (w *world) send(s Observation) {
	if !w.chaos {
		w.queue = append(w.queue, queued{Observation: s, due: w.now})
		return
	}
	s.Parent = slices.Clone(s.Parent)
	for i := range s.Parent {
		if w.rng.IntN(6) == 0 {
			s.Parent[i] = ParentServer{}
		}
	}
	copies := 1
	switch w.rng.IntN(8) {
	case 0:
		copies = 0
	case 1:
		copies = 2
	}
	for range copies {
		delay := 0
		if w.rng.IntN(4) == 0 {
			delay = w.rng.IntN(60)
		}
		w.queue = append(w.queue, queued{Observation: s, due: w.now.Add(time.Duration(delay) * w.cfg.tick)})
	}
}

func (w *world) deliver() {
	w.t.Helper()
	var later, due []queued
	for _, q := range w.queue {
		if q.due.After(w.now) {
			later = append(later, q)
		} else {
			due = append(due, q)
		}
	}
	w.queue = later
	if w.chaos {
		w.rng.Shuffle(len(due), func(i, j int) { due[i], due[j] = due[j], due[i] })
	}
	for _, q := range due {
		if q.Epoch < w.reported || q.Epoch == w.reported && q.Now.Before(w.newest) {
			w.late++
		}
		w.observe(q.Observation)
	}
}

// observe reports one observation to the coordinator.
func (w *world) observe(o Observation) {
	w.t.Helper()
	next, wait, err := w.state().Advance(o, w.timing())
	if err != nil {
		w.t.Fatal(err)
	}
	w.recordDenial(o)
	w.accept(o)
	w.wait = wait
	w.save(next)
}

// Only accepted observations change the clock of the stored state. A
// rejected Drop, for example, may be the first report after a correction.
func (w *world) accept(o Observation) {
	if o.Epoch > w.reported || o.Epoch == w.reported && o.Now.After(w.newest) {
		w.reported, w.newest = o.Epoch, o.Now
	}
}

func (w *world) recordDenial(o Observation) {
	if len(w.stolen) == 0 {
		return
	}
	if o.Epoch != w.reported || o.Now.After(w.denial.until) {
		w.denial = worldDenial{}
	}
	// Even a late or partial report can reveal a delegation.
	complete := len(o.Parent) == len(w.parents)
	for _, server := range o.Parent {
		if !server.Known {
			complete = false
			continue
		}
		for i := range server.DS {
			if slices.ContainsFunc(w.stolen, func(key dns.DNSKEY) bool { return names(&server.DS[i], &key, true) }) {
				w.denial = worldDenial{}
				return
			}
		}
	}
	if o.Epoch < w.reported || o.Epoch == w.reported && o.Now.Before(w.newest) {
		return
	}
	// A lagging server can still ask for a dropped key until all servers
	// have caught up once. Later changes cannot ask for it again.
	if complete && (o.Applied == w.head || !w.denial.until.IsZero()) {
		w.denial.until = o.Now.Add(ttl(w.cfg.dsTTL))
	}
}

// at returns the observation that was made d after the start of the world.
func (w *world) at(start time.Time, d time.Duration) Observation {
	w.t.Helper()
	for _, s := range w.samples {
		if s.Epoch == w.epoch && s.Now.Equal(start.Add(d).Add(w.skew)) {
			return s
		}
	}
	w.t.Fatalf("no observation %v after the start", d)
	return Observation{}
}

// names reports that a validator takes ds as a hash of key. Validators differ
// in the digests they know, so that one of an unknown type may name any key
// with its tag (RFC 4035 section 5.2, RFC 6840 section 5.2).
func names(ds *dns.DS, key *dns.DNSKEY, unknown bool) bool {
	if ds.Algorithm != key.Algorithm || ds.KeyTag != key.KeyTag() {
		return false
	}
	computed := key.ToDS(ds.DigestType)
	if computed == nil {
		return unknown
	}
	return strings.EqualFold(computed.Digest, ds.Digest)
}

// chain is a validator that knows some digests. It needs, for each algorithm
// of the DS records it can use, a key that a DS record names and that signs
// the cached key set, and a key in that set that signed the cached data
// (RFC 4035 section 2.2). Without a usable DS record the zone is insecure.
func chain(ds []dns.DS, published, signed []Key, knows func(uint8) bool) bool {
	for i := range ds {
		if !knows(ds[i].DigestType) {
			continue
		}
		entry, data := false, false
		for j := range published {
			key := &published[j]
			if key.DNSKEY.Algorithm != ds[i].Algorithm {
				continue
			}
			if signsKeys(key.Role) && slices.ContainsFunc(ds, func(other dns.DS) bool { return knows(other.DigestType) && names(&other, &key.DNSKEY, false) }) {
				entry = true
			}
			if slices.ContainsFunc(signed, func(s Key) bool { return signsData(s.Role) && s.DNSKEY.PublicKey == key.DNSKEY.PublicKey }) {
				data = true
			}
		}
		if !entry || !data {
			return false
		}
	}
	return true
}

func (w *world) validates(id string, ds []dns.DS, published, signed uint64) bool {
	combination := fmt.Sprint(id, published, signed)
	ok, found := w.verdicts[combination]
	if !found {
		common := func(digest uint8) bool { return digest == dns.SHA256 || digest == dns.SHA384 }
		ok = chain(ds, w.steps[published].keys, w.steps[signed].keys, common) &&
			chain(ds, w.steps[published].keys, w.steps[signed].keys, func(digest uint8) bool { return digest == dns.SHA256 })
		w.verdicts[combination] = ok
	}
	return ok
}

func within(last time.Time, lifetime time.Duration, now time.Time) bool {
	return now.Before(last.Add(lifetime))
}

func ttl(seconds uint32) time.Duration { return time.Duration(seconds) * time.Second }

// forges reports that some validator accepts an answer signed with key: from a
// replayed DS record that names it, or from a replayed key set that contains it
// and is signed by a key that a replayed DS record names.
func (w *world) forges(key *dns.DNSKEY) bool {
	for _, served := range w.delegated {
		if len(served.records) == 0 || !within(served.last, max(w.cfg.dsValid, ttl(served.records[0].Hdr.Ttl)), w.now) {
			continue
		}
		trusted := func(k *dns.DNSKEY) bool {
			return slices.ContainsFunc(served.records, func(ds dns.DS) bool { return names(&ds, k, true) })
		}
		if trusted(key) {
			return true
		}
		for step, answer := range w.answered {
			set := w.steps[step].keys
			if (within(answer.last, w.cfg.keySets, w.now) || w.now.Before(answer.keysUntil)) &&
				slices.ContainsFunc(set, func(k Key) bool { return k.DNSKEY.PublicKey == key.PublicKey }) &&
				slices.ContainsFunc(set, func(k Key) bool { return signsKeys(k.Role) && trusted(&k.DNSKEY) }) {
				return true
			}
		}
	}
	return false
}

func (w *world) judgeDenial(clock time.Time, e Exposure) {
	if clock.After(w.denial.until) {
		return
	}
	if e.Parent == ParentFirst {
		w.findf("at %v parent action is first despite denials valid through %v", clock, w.denial.until)
	}
	// Advance can forget expired drops, reducing the maximum of their
	// limits. A change of bounds can extend an outstanding cache wait.
	changed := func(old, now time.Time) bool {
		return now.After(old) || now.Before(old) && w.newest.Before(old)
	}
	if old := w.denial.settled; old.Settled {
		moved := changed(old.FailUntil, e.FailUntil) || changed(old.MisuseUntil, e.MisuseUntil)
		if !e.Settled || e.Parent != old.Parent || moved && w.timing() == w.denial.timing {
			w.findf("at %v settled exposure changed from %+v to %+v", clock, old, e)
		}
	}
	w.denial.settled, w.denial.timing = e, w.timing()
}

// judge compares what validators can meet with what the coordinator reports.
func (w *world) judge() {
	w.t.Helper()
	// The times of the state belong to the clock that it knows.
	clock := w.now.Add(w.skews[w.reported])
	exposure, err := w.state().Exposure(clock, w.timing())
	if err != nil {
		w.t.Fatal(err)
	}
	w.judgeDenial(clock, exposure)
	for id, served := range w.delegated {
		if len(served.records) == 0 || !within(served.last, ttl(served.records[0].Hdr.Ttl), w.now) {
			continue
		}
		for published, answer := range w.answered {
			if !w.now.Before(answer.keysUntil) {
				continue
			}
			for signed, data := range w.answered {
				if !w.now.Before(data.dataUntil) || w.validates(id, served.records, published, signed) {
					continue
				}
				if !clock.Before(exposure.FailUntil) {
					w.findf("at %v a validator rejects the key set of step %d and data of step %d with the delegation %v; announced failures end %v",
						clock, published, signed, served.records, exposure.FailUntil)
				}
			}
		}
	}
	for i := range w.stolen {
		key := &w.stolen[i]
		if slices.ContainsFunc(w.forgotten, func(other dns.DNSKEY) bool { return other.PublicKey == key.PublicKey }) {
			continue
		}
		if w.forges(key) && !clock.Before(exposure.MisuseUntil) {
			w.findf("at %v a validator accepts answers made with the dropped key %d; announced misuse ends %v", clock, key.KeyTag(), exposure.MisuseUntil)
		}
	}
}

func (w *world) run(d time.Duration) {
	w.t.Helper()
	for range int(d / w.cfg.tick) {
		w.tick()
	}
}

// settle requires a calm world to finish whatever is in progress.
func (w *world) settle() {
	w.t.Helper()
	chaos, lag := w.chaos, w.lag
	w.chaos, w.lag = false, 3
	for i := range w.servers {
		w.servers[i].frozen = false
	}
	longest := 2*ttl(max(w.cfg.keyTTL, w.cfg.dataTTL, w.cfg.dsTTL)) + 80*w.cfg.tick
	limit := 12 * int(longest/w.cfg.tick)
	for range limit {
		w.tick()
		if w.wait.For == WaitNothing && len(w.queue) == 0 && !slices.ContainsFunc(w.servers, func(n worldNode) bool { return n.step != w.head }) {
			w.chaos, w.lag = chaos, lag
			return
		}
	}
	w.t.Fatalf("a calm world does not finish the change: waiting for %v until %v at %v", w.wait.For, w.wait.Until, w.clock())
}

func (w *world) change(keys ...Key) error {
	w.t.Helper()
	next, err := w.state().Change(keys)
	if err != nil {
		return err
	}
	w.wanted = keys
	w.save(next)
	return nil
}

func (w *world) mustChange(keys ...Key) {
	w.t.Helper()
	if err := w.change(keys...); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) disable() {
	w.t.Helper()
	w.wanted = nil
	w.save(w.state().Disable())
}

// drop removes a key that an attacker holds from now on.
func (w *world) drop(key dns.DNSKEY, successor *Key) error {
	w.t.Helper()
	o := w.sample()
	next, _, err := w.state().Drop([]Compromise{{Key: key, Successor: successor}}, o, w.timing())
	if err != nil {
		return err
	}
	w.accept(o)
	w.stolen = append(w.stolen, key)
	w.denial = worldDenial{}
	w.wanted = slices.DeleteFunc(slices.Clone(w.wanted), func(k Key) bool { return k.DNSKEY.PublicKey == key.PublicKey })
	if successor != nil {
		w.wanted = append(w.wanted, *successor)
	}
	w.save(next)
	return nil
}

// published lists the keys of all servers, each with the role of the newest
// step that has it. This is all that an operator can see of a signed zone.
func (w *world) published() []Key {
	var keys []Key
	steps := make([]uint64, 0, len(w.servers))
	for _, n := range w.servers {
		steps = append(steps, n.step)
	}
	slices.Sort(steps)
	for _, step := range slices.Backward(steps) {
		for _, key := range w.steps[step].keys {
			if !slices.ContainsFunc(keys, func(k Key) bool { return k.DNSKEY.PublicKey == key.DNSKEY.PublicKey }) {
				keys = append(keys, key)
			}
		}
	}
	return keys
}

// adopt replaces the stored state by a backup, or by nothing, and takes over
// what the servers and the parent have. It returns how many steps the
// coordinator says it does not know. A step that no server has got yet is
// lost with the state that issued it.
func (w *world) adopt(backup []byte) (uint64, error) {
	w.t.Helper()
	highest := uint64(0)
	for _, n := range w.servers {
		highest = max(highest, n.step)
	}
	for step := range w.steps {
		if step > highest {
			delete(w.steps, step)
		}
	}
	w.head = highest
	var s State
	if backup != nil {
		if err := json.Unmarshal(backup, &s); err != nil {
			// A coordinator that cannot read its backup starts without one.
			s = State{}
		}
	}
	keys := w.published()
	// The backup can predate a TTL change. Supply bounds for answers
	// still in circulation that a new coordinator cannot know about.
	timing := w.timing()
	remaining := func(until time.Time) uint32 {
		return uint32(max(0, until.Sub(w.now)/time.Second))
	}
	for _, a := range w.answered {
		timing.MaxTTL = max(timing.MaxTTL, remaining(a.dataUntil), remaining(a.keysUntil))
	}
	for _, d := range w.delegated {
		if len(d.records) != 0 {
			timing.DSTTL = max(timing.DSTTL, remaining(d.last.Add(ttl(d.records[0].Hdr.Ttl))))
		}
	}
	o := w.sample()
	next, takeover, err := s.Adopt(keys, o, timing)
	if err != nil {
		return 0, err
	}
	w.accept(o)
	w.denial = worldDenial{}
	// The servers publish at most the keys that stay.
	w.wanted = slices.DeleteFunc(slices.Clone(keys), func(k Key) bool { return k.Role == Standby })
	w.save(next)
	return takeover.Behind, nil
}

// correct sets the coordinator's clock by d.
func (w *world) correct(d time.Duration) {
	w.skew += d
	w.epoch++
	w.skews = append(w.skews, w.skew)
}

// signsKeys and signsData are what a validator sees of a role.
func signsKeys(r Role) bool { return r == Combined || r == KeySigning }
func signsData(r Role) bool { return r == Combined || r == ZoneSigning }

// follow moves every server to the newest step.
func (w *world) follow() {
	for i := range w.servers {
		w.servers[i].step = w.head
	}
}

// pace lets n ticks pass by hand: every server has the newest step, and the
// coordinator gets one prompt observation per tick.
func (w *world) pace(n int) {
	w.t.Helper()
	for range n {
		w.follow()
		w.tick()
		w.observe(w.sample())
	}
}

// restore takes over with a backup, or with nothing, as Adopt tells an
// operator to: if the published keys are refused, the servers that are
// behind catch up first.
func (w *world) restore(backup []byte) (uint64, error) {
	w.t.Helper()
	behind, err := w.adopt(backup)
	if err == nil {
		return behind, nil
	}
	for i := range w.servers {
		w.servers[i].frozen = false
	}
	w.follow()
	return w.adopt(backup)
}

// harmless reports that no drop on record affects validation any more, so
// that a takeover without the record leaves nothing unannounced.
func (w *world) harmless() bool {
	w.t.Helper()
	clock := w.now.Add(w.skews[w.reported])
	e, err := w.state().Exposure(clock, w.timing())
	return err == nil && e.Settled && !clock.Before(e.FailUntil)
}

// hold gives every parent server the same DS set.
func (w *world) hold(ds []dns.DS) {
	for i := range w.parents {
		w.parents[i].ds = nil
		for _, record := range ds {
			record.Hdr.Ttl = w.cfg.dsTTL
			w.parents[i].ds = append(w.parents[i].ds, record)
		}
	}
}

// tolerated reports an error that a random request may meet.
func tolerated(err error) bool {
	return errors.Is(err, ErrBusy) || errors.Is(err, ErrKey) || errors.Is(err, ErrInactive) || errors.Is(err, ErrOutdated)
}
