package dnssec

import (
	"encoding/json"
	"errors"
	"math"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func caseConfig(tick time.Duration, dsTTL uint32) worldConfig {
	return worldConfig{tick: tick, keyTTL: 100, dataTTL: 300, dsTTL: dsTTL, keySets: 500 * time.Second, dsValid: 1400 * time.Second}
}

func delegation(keys ...Key) []dns.DS {
	ds := make([]dns.DS, len(keys))
	for i := range keys {
		ds[i] = *keys[i].DNSKEY.ToDS(dns.SHA256)
	}
	return ds
}

// Observations that arrive late cannot make an older moment the present
// one: the parent still had the DS records after the denials that arrive later.
func TestWorldLateObservations(t *testing.T) {
	w := newWorld(t, 1, caseConfig(time.Second, 10))
	first, second := w.key(dns.ED25519, KeySigning), w.key(dns.ED25519, KeySigning)
	w.mustChange(first, second, w.key(dns.ED25519, ZoneSigning))
	w.settle()
	held := delegation(first, second)
	w.manual = true
	w.disable()
	w.follow()
	start := w.now
	for elapsed := 1; elapsed <= 33; elapsed++ {
		// The parent removes the records, takes them back from an older
		// request and removes them again.
		switch elapsed {
		case 21, 32:
			w.hold(nil)
		case 28:
			w.hold(held)
		}
		w.tick()
	}
	for _, elapsed := range []int{30, 22, 23, 33} {
		w.observe(w.at(start, time.Duration(elapsed)*time.Second))
	}
	w.follow()
	w.run(15 * time.Second)
	w.manual = false
	w.settle()
}

// While one server still publishes the request for a DS record, the parent
// can follow it after a denial was seen. A denial from that time does not
// start the wait for the withdrawal.
func TestWorldParentFollowsOlderRequest(t *testing.T) {
	w := newWorld(t, 8, caseConfig(time.Second, 10))
	w.manual = true
	key := w.key(dns.ED25519, Combined)
	w.mustChange(key)
	for range 2000 {
		if len(w.steps[w.head].ds) != 0 {
			break
		}
		w.follow()
		w.tick()
		w.observe(w.sample())
	}
	if len(w.steps[w.head].ds) == 0 {
		t.Fatal("no DS record requested")
	}
	// Only one server has the request when signing is turned off again.
	w.servers[0].step = w.head
	w.disable()
	w.tick()
	w.observe(w.sample())
	w.hold(delegation(key))
	w.run(2 * time.Second)
	w.follow()
	w.run(2 * time.Second)
	w.hold(nil)
	// One DS TTL after the first denial.
	w.run(6 * time.Second)
	w.observe(w.sample())
	w.follow()
	w.run(8 * time.Second)
	w.manual = false
	w.settle()
}

// An adopted zone has a history that its keys do not show. A second
// key-signing key with a DS record is no replacement for a dropped one while
// caches hold key sets without it, or data that the dropped key signed in
// another role.
func TestWorldAdoptedStandby(t *testing.T) {
	for _, former := range []Role{KeySigning, Combined} {
		t.Run(former.String(), func(t *testing.T) {
			w := newWorld(t, 2, caseConfig(time.Second, 10))
			w.manual = true
			first, second := w.key(dns.ED25519, KeySigning), w.key(dns.ED25519, KeySigning)
			data := w.key(dns.ED25519, ZoneSigning)
			was, idle := first, data
			was.Role, idle.Role = former, Standby
			// The previous operator of the zone.
			if former == Combined {
				w.foreign(delegation(first), was)
			} else {
				w.foreign(delegation(first), first, data)
			}
			w.follow()
			w.hold(delegation(first))
			w.run(400 * time.Second)
			if former == Combined {
				w.foreign(delegation(first, second), was, second, idle)
				w.follow()
				w.hold(delegation(first, second))
				w.run(150 * time.Second)
			}
			w.foreign(delegation(first, second), first, second, data)
			w.follow()
			w.hold(delegation(first, second))
			w.run(2 * time.Second)
			if _, err := w.adopt(nil); err != nil {
				t.Fatal(err)
			}
			w.manual, w.lag = false, 0
			w.run(12 * time.Second)
			if err := w.drop(first.DNSKEY, nil); err != nil {
				t.Fatal(err)
			}
			w.run(600 * time.Second)
			w.settle()
		})
	}
}

// A DS record that left the caches can still be replayed while the
// signature of the parent is valid. The key stays published after the parent
// and the caches have dropped its record, and is then compromised.
func TestWorldWithdrawnDelegationStaysReplayable(t *testing.T) {
	w := newWorld(t, 3, caseConfig(time.Second, 10))
	first, data := w.key(dns.ED25519, KeySigning), w.key(dns.ED25519, ZoneSigning)
	w.mustChange(first, data)
	w.settle()
	second := w.key(dns.ED25519, KeySigning)
	w.mustChange(second, data)
	w.manual = true
	requested := func() bool {
		ds := w.steps[w.head].ds
		return len(ds) == 1 && names(&ds[0], &second.DNSKEY, false)
	}
	for range 2000 {
		if requested() {
			break
		}
		w.pace(1)
	}
	if !requested() {
		t.Fatal("no DS record requested for the new key alone")
	}
	// The parent removes the old record and does not add the new one yet,
	// so that the change cannot finish.
	w.hold(nil)
	w.pace(30)
	if err := w.drop(first.DNSKEY, nil); err != nil {
		t.Fatal(err)
	}
	w.manual = false
	w.run(1600 * time.Second)
	w.settle()
}

// The previous operator can have withdrawn a DS record shortly before the
// takeover. Once caches have dropped it, nothing at the parent or in the
// keys shows that its signature can still be replayed.
func TestWorldAdoptedWithdrawnDelegation(t *testing.T) {
	w := newWorld(t, 9, caseConfig(time.Second, 10))
	w.manual = true
	first, second := w.key(dns.ED25519, KeySigning), w.key(dns.ED25519, KeySigning)
	w.foreign(delegation(first, second), first, second, w.key(dns.ED25519, ZoneSigning))
	w.follow()
	w.hold(delegation(first, second))
	w.run(400 * time.Second)
	w.hold(delegation(second))
	w.run(30 * time.Second)
	if _, err := w.adopt(nil); err != nil {
		t.Fatal(err)
	}
	w.manual, w.lag = false, 0
	// One DS TTL after the takeover no cache has the record.
	w.run(15 * time.Second)
	if err := w.drop(first.DNSKEY, nil); err != nil {
		t.Fatal(err)
	}
	w.run(1600 * time.Second)
	w.settle()
}

// A successor gets its DS record at once. While caches hold key sets without
// it, it is no replacement for a second key-signing key that is dropped,
// although every cached DS RRset names it.
func TestWorldSuccessorMissingFromCachedKeySets(t *testing.T) {
	w := newWorld(t, 10, caseConfig(time.Second, 10))
	first, second := w.key(dns.ED25519, KeySigning), w.key(dns.ED25519, KeySigning)
	w.mustChange(first, second, w.key(dns.ED25519, ZoneSigning))
	w.settle()
	w.lag = 0
	// Every cached DS RRset names both keys, so that the second one takes
	// the place of the first without a failure.
	w.run(30 * time.Second)
	successor := w.key(dns.ED25519, KeySigning)
	if err := w.drop(first.DNSKEY, &successor); err != nil {
		t.Fatal(err)
	}
	// Three DS TTLs later every cached DS RRset names the successor, and
	// less than one DNSKEY TTL has passed.
	w.run(30 * time.Second)
	if err := w.drop(second.DNSKEY, nil); err != nil {
		t.Fatal(err)
	}
	w.run(600 * time.Second)
	w.settle()
}

// A standby key of an adopted zone is in every cached key set and signed
// none of them. When it is put to use and gets its DS record at once, because
// the only delegated key is dropped, the failure announced for that drop
// covers the key sets without its signature, also for a later drop that the
// key seems to back.
func TestWorldPromotedStandby(t *testing.T) {
	w := newWorld(t, 11, caseConfig(time.Second, 10))
	w.manual = true
	first, spare, data := w.key(dns.ED25519, KeySigning), w.key(dns.ED25519, KeySigning), w.key(dns.ED25519, ZoneSigning)
	idle := spare
	idle.Role = Standby
	w.foreign(delegation(first), first, idle, data)
	w.follow()
	w.hold(delegation(first))
	w.run(400 * time.Second)
	if _, err := w.adopt(nil); err != nil {
		t.Fatal(err)
	}
	w.manual, w.lag = false, 0
	w.run(400 * time.Second)
	w.settle()
	w.mustChange(first, spare, data)
	w.run(3 * time.Second)
	successor := w.key(dns.ED25519, KeySigning)
	if err := w.drop(first.DNSKEY, &successor); err != nil {
		t.Fatal(err)
	}
	w.run(30 * time.Second)
	if err := w.drop(successor.DNSKEY, nil); err != nil {
		t.Fatal(err)
	}
	w.run(600 * time.Second)
	w.settle()
}

// The DNSKEY RRset can stay in caches for longer than every other record.
// Timing.MaxTTL states the TTL of the data alone.
func TestWorldKeySetOutlivesData(t *testing.T) {
	for _, name := range []string{"algorithm", "disable and enable"} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, 1, worldConfig{tick: 10 * time.Second, keyTTL: 300, dataTTL: 50, dsTTL: 50, keySets: 500 * time.Second, dsValid: 1400 * time.Second})
			w.lag = 0
			w.mustChange(w.key(dns.ED25519, KeySigning), w.key(dns.ED25519, ZoneSigning))
			w.tick()
			want := w.clock().Add(ttl(w.cfg.keyTTL))
			if w.wait.For != WaitCaches || !w.wait.Until.Equal(want) {
				t.Fatalf("got %v, want caches until %v", w.wait, want)
			}
			w.settle()
			if name == "algorithm" {
				w.mustChange(w.key(dns.ECDSAP256SHA256, KeySigning), w.key(dns.ECDSAP256SHA256, ZoneSigning))
			} else {
				w.disable()
				w.settle()
				w.mustChange(w.key(dns.ED25519, KeySigning), w.key(dns.ED25519, ZoneSigning))
			}
			w.settle()
		})
	}
}

// A stored state of another format does not say what its servers publish.
func TestWorldStateOfOtherFormat(t *testing.T) {
	w := newWorld(t, 4, caseConfig(10*time.Second, 200))
	w.mustChange(w.key(dns.ED25519, KeySigning), w.key(dns.ED25519, KeySigning), w.key(dns.ED25519, ZoneSigning))
	w.settle()
	old := string(w.stored)
	old = strings.Replace(old, `"format":3`, `"format":2`, 1)
	if _, err := DecodeState([]byte(old)); !errors.Is(err, ErrFormat) {
		t.Fatal("accepted a different state format", err)
	}
	if _, err := DecodeState([]byte("{}")); !errors.Is(err, ErrFormat) {
		t.Fatal("accepted a state without a format", err)
	}
	if err := json.Unmarshal(w.stored, new(State)); !errors.Is(err, ErrFormat) {
		t.Fatal("read a state past the check of its format", err)
	}
	w.manual = true
	w.hold(nil)
	w.run(30 * time.Second)
	if _, err := w.adopt([]byte(old)); err != nil {
		t.Fatal(err)
	}
	w.manual = false
	w.mustChange(w.wanted...)
	w.run(300 * time.Second)
	w.settle()
}

// A backup that is older than a Drop has no record of it, and Adopt must say so.
func TestWorldBackupBeforeDrop(t *testing.T) {
	w := newWorld(t, 5, caseConfig(10*time.Second, 200))
	data := w.key(dns.ED25519, ZoneSigning)
	w.mustChange(w.key(dns.ED25519, KeySigning), data)
	w.settle()
	backup := slices.Clone(w.stored)
	successor := w.key(dns.ED25519, ZoneSigning)
	if err := w.drop(data.DNSKEY, &successor); err != nil {
		t.Fatal(err)
	}
	w.settle()
	behind, err := w.adopt(backup)
	if err != nil || behind == 0 {
		t.Fatal("adoption does not report the steps it has no record of", behind, err)
	}
	w.forgotten = append(w.forgotten, data.DNSKEY)
	w.settle()
}

// No reported step may bring the counter back to a step that was published.
func TestWorldStepRange(t *testing.T) {
	w := newWorld(t, 6, caseConfig(10*time.Second, 200))
	w.mustChange(w.key(dns.ED25519, Combined))
	w.settle()
	o := w.sample()
	o.Latest = math.MaxUint64
	next, _, err := w.state().Adopt(w.published(), o, w.timing())
	if err == nil {
		w.save(next)
		t.Fatal("accepted a step that none can follow", next.Step)
	}
}

// A backup of a signed zone can be older than the end of signing.
func TestWorldBackupOfUnsignedZone(t *testing.T) {
	w := newWorld(t, 7, caseConfig(10*time.Second, 200))
	w.mustChange(w.key(dns.ED25519, Combined))
	w.settle()
	backup := slices.Clone(w.stored)
	w.disable()
	w.settle()
	if len(w.published()) != 0 {
		t.Fatal("zone is still signed")
	}
	if _, err := w.adopt(backup); err != nil {
		t.Fatal(err)
	}
	w.settle()
	if len(w.published()) != 0 {
		t.Fatal("adoption signed an unsigned zone")
	}
}

// The judge must see what the waits and the announced limits prevent: with
// understated bounds a change leaves a validation gap, and a dropped key is
// accepted after the announced time.
func TestWorldDetectsUnderstatedBounds(t *testing.T) {
	gaps, misuse := 0, 0
	for seed := range uint64(4) {
		w := newWorld(t, seed, caseConfig(10*time.Second, 200))
		w.claimed = &Timing{MaxTTL: 1, DSTTL: 1, KeySetValidity: time.Second, DSValidity: time.Second}
		data := w.key(dns.ED25519, ZoneSigning)
		w.mustChange(w.key(dns.ED25519, KeySigning), data)
		w.settle()
		w.mustChange(w.key(dns.ECDSAP256SHA256, Combined))
		w.settle()
		gaps += len(w.findings)
		w.findings = nil
		if err := w.drop(w.wanted[0].DNSKEY, nil); err == nil {
			t.Fatal("dropped the only key")
		}
		successor := w.key(dns.ECDSAP256SHA256, Combined)
		if err := w.drop(w.wanted[0].DNSKEY, &successor); err != nil {
			t.Fatal(err)
		}
		w.run(1500 * time.Second)
		for _, finding := range w.findings {
			if strings.Contains(finding, "dropped key") {
				misuse++
			}
		}
	}
	if gaps == 0 || misuse == 0 {
		t.Fatal("understated bounds went unnoticed", gaps, misuse)
	}
}

// TTL changes apply to new answers. Earlier answers keep their original
// lifetime, even if the coordinator restarts between observations.
func TestWorldTTLChange(t *testing.T) {
	for _, change := range []string{"shorter", "longer", "after drop"} {
		t.Run(change, func(t *testing.T) {
			w := newWorld(t, 12, caseConfig(10*time.Second, 200))
			w.lag = 0
			if change == "after drop" {
				first := w.key(dns.ED25519, ZoneSigning)
				w.mustChange(w.key(dns.ED25519, KeySigning), first)
				w.settle()
				next := w.key(dns.ED25519, ZoneSigning)
				if err := w.drop(first.DNSKEY, &next); err != nil {
					t.Fatal(err)
				}
			} else {
				w.tick() // Cache the last unsigned answer.
				w.mustChange(w.key(dns.ED25519, Combined))
			}
			w.follow()
			w.tick()
			start := w.clock()
			w.cfg.dataTTL = 50
			want := start.Add(300 * time.Second)
			if change == "longer" {
				w.cfg.dataTTL = 450
				want = start.Add(450 * time.Second)
			}
			w.tick()
			if w.wait.For != WaitCaches || !w.wait.Until.Equal(want) {
				t.Errorf("got %v, want caches until %v", w.wait, want)
			}
			w.settle()
		})
	}
}

// Answers issued just before a shorter TTL took effect can outlive the
// step that served them. Drop must still cover those signatures.
func TestWorldTTLChangeBeforeDrop(t *testing.T) {
	for _, when := range []string{"during wait", "after wait"} {
		t.Run(when, func(t *testing.T) {
			w := newWorld(t, 15, caseConfig(10*time.Second, 50))
			w.lag = 0
			data := w.key(dns.ED25519, ZoneSigning)
			w.mustChange(w.key(dns.ED25519, KeySigning), data)
			w.run(300 * time.Second)
			if when == "after wait" {
				w.settle()
				w.run(400 * time.Second)
				w.cfg.dataTTL = 500
				w.observe(w.sample())
				w.tick()
			}
			w.cfg.dataTTL = 50
			w.settle()
			next := w.key(dns.ED25519, ZoneSigning)
			if err := w.drop(data.DNSKEY, &next); err != nil {
				t.Fatal(err)
			}
			w.settle()
		})
	}
}

// An unsigned interval can be shorter than the life of the last signed
// key set. The next DS must work with every key set still in caches.
func TestWorldShorterDNSKEYTTL(t *testing.T) {
	cfg := caseConfig(10*time.Second, 60)
	cfg.keyTTL, cfg.dataTTL = 1000, 50
	for _, source := range []string{"current", "backup"} {
		t.Run(source, func(t *testing.T) {
			w := newWorld(t, 21, cfg)
			w.mustChange(w.key(dns.ED25519, Combined))
			backup := w.state()
			w.settle()
			w.disable()
			w.settle()
			if source == "backup" {
				// The backup still has the DNSKEY TTL of the last signed zone.
				next, _, err := backup.Adopt(w.published(), w.sample(), w.timing())
				if err != nil {
					t.Fatal(err)
				}
				w.save(next)
			}
			w.cfg.keyTTL = 100
			w.mustChange(w.key(dns.ED25519, Combined))
			w.settle()
		})
	}
}

func TestWorldLaggingServerWithBackupKey(t *testing.T) {
	for _, lag := range []string{"before drop", "after drop"} {
		t.Run(lag, func(t *testing.T) {
			w := newWorld(t, 22, caseConfig(10*time.Second, 60))
			a, b := w.key(dns.ED25519, KeySigning), w.key(dns.ED25519, KeySigning)
			w.mustChange(a, b, w.key(dns.ED25519, ZoneSigning))
			w.settle()
			w.run(200 * time.Second)
			w.servers[0].frozen = true
			if lag == "before drop" {
				w.mustChange(a, b, w.key(dns.ED25519, ZoneSigning))
				w.run(200 * time.Second)
			}
			if err := w.drop(a.DNSKEY, nil); err != nil {
				t.Fatal(err)
			}
			if lag == "after drop" {
				w.run(200 * time.Second)
			}
			e := stateExposure(t, w.state(), w.clock(), w.timing())
			if e.Parent != ParentAlso || !e.FailUntil.IsZero() || e.Settled {
				t.Fatalf("the remaining key still validates every answer: %+v", e)
			}
			w.settle()
		})
	}
}

// Once every cached answer has the current signatures, an increase in
// either TTL cannot put older answers back in circulation.
func TestWorldLongerTTLAfterAdoption(t *testing.T) {
	for _, record := range []string{"data", "DS"} {
		t.Run(record, func(t *testing.T) {
			w := newWorld(t, 23, caseConfig(10*time.Second, 60))
			k := w.key(dns.ED25519, KeySigning)
			w.mustChange(k, w.key(dns.ED25519, ZoneSigning))
			w.settle()
			if _, err := w.restore(nil); err != nil {
				t.Fatal(err)
			}
			w.run(500 * time.Second)
			if record == "DS" {
				w.cfg.dsTTL = 5000
			} else {
				w.cfg.dataTTL = 5000
			}
			w.observe(w.sample())
			w.mustChange(k, w.key(dns.ED25519, ZoneSigning))
			w.manual = true
			w.pace(1)
			want := w.clock().Add(ttl(w.cfg.keyTTL))
			if w.wait.For != WaitCaches || !w.wait.Until.Equal(want) {
				t.Fatalf("got %v, want only the DNSKEY wait until %v", w.wait, want)
			}
		})
	}
}

// Raising the DS TTL cannot put previously expired records back in caches.
func TestWorldLongerDSTTL(t *testing.T) {
	t.Run("presence", func(t *testing.T) {
		w := newWorld(t, 24, caseConfig(10*time.Second, 60))
		a, b := w.key(dns.ED25519, KeySigning), w.key(dns.ED25519, KeySigning)
		w.mustChange(a, b, w.key(dns.ED25519, ZoneSigning))
		w.settle()
		w.run(100 * time.Second)
		w.cfg.dsTTL = 5000
		if err := w.drop(a.DNSKEY, nil); err != nil {
			t.Fatal(err)
		}
		e := stateExposure(t, w.state(), w.clock(), w.timing())
		if e.Parent != ParentAlso || !e.FailUntil.IsZero() {
			t.Fatalf("lost the backup delegation: %+v", e)
		}
	})
	t.Run("absence", func(t *testing.T) {
		w := newWorld(t, 25, caseConfig(10*time.Second, 60))
		w.manual = true
		a, b := w.key(dns.ED25519, KeySigning), w.key(dns.ED25519, KeySigning)
		w.foreign(delegation(a), a, b, w.key(dns.ED25519, ZoneSigning))
		w.follow()
		w.hold(delegation(a))
		if _, err := w.adopt(nil); err != nil {
			t.Fatal(err)
		}
		w.hold(delegation(a, b))
		w.pace(1)
		w.hold(delegation(a))
		w.pace(40)
		w.cfg.dsTTL = 5000
		next := w.key(dns.ED25519, KeySigning)
		if err := w.drop(b.DNSKEY, &next); err != nil {
			t.Fatal(err)
		}
		if ds := w.steps[w.head].ds; len(ds) != 1 || !names(&ds[0], &a.DNSKEY, false) {
			t.Fatalf("requested the successor before its key set propagated: %v", ds)
		}
	})
	t.Run("unknown digest", func(t *testing.T) {
		w := newWorld(t, 26, caseConfig(10*time.Second, 60))
		key := w.key(dns.ED25519, Combined)
		w.mustChange(key)
		w.settle()
		w.manual = true
		ds := delegation(key, key)
		ds[1].DigestType = 255
		w.hold(ds)
		w.pace(1)
		w.hold(ds[:1])
		w.pace(7)
		w.cfg.dsTTL = 5000
		w.observe(w.sample())
		if w.wait.For != WaitNothing {
			t.Fatalf("expired unknown DS blocked progress: %v", w.wait)
		}
	})
}

// A drop record can outlive its failure window while old signatures can
// still be replayed. New TTLs must not reopen that window.
func TestWorldLongerTTLAfterDrop(t *testing.T) {
	for _, role := range []Role{KeySigning, ZoneSigning} {
		t.Run(role.String(), func(t *testing.T) {
			w := newWorld(t, 27, caseConfig(10*time.Second, 60))
			k, z := w.key(dns.ED25519, KeySigning), w.key(dns.ED25519, ZoneSigning)
			w.mustChange(k, z)
			w.settle()
			old := k
			if role == ZoneSigning {
				old = z
			}
			next := w.key(dns.ED25519, role)
			if err := w.drop(old.DNSKEY, &next); err != nil {
				t.Fatal(err)
			}
			w.settle()
			before := stateExposure(t, w.state(), w.clock(), w.timing())
			if !w.clock().Before(before.MisuseUntil) || w.clock().Before(before.FailUntil) {
				t.Fatalf("expected only replay risk: %+v", before)
			}
			w.cfg.dataTTL, w.cfg.dsTTL = 5000, 5000
			w.observe(w.sample())
			after := stateExposure(t, w.state(), w.clock(), w.timing())
			if w.wait.For != WaitNothing || after != before {
				t.Fatalf("TTL increase changed exposure from %+v to %+v, wait %v", before, after, w.wait)
			}
		})
	}
}

// Removing the last DS record must not change the exposure of a key
// whose own record was already removed and stayed absent.
func TestWorldDisableAfterSettledDrop(t *testing.T) {
	w := newWorld(t, 31, caseConfig(10*time.Second, 60))
	a, b := w.key(dns.ED25519, KeySigning), w.key(dns.ED25519, KeySigning)
	w.mustChange(a, b, w.key(dns.ED25519, ZoneSigning))
	w.settle()
	w.run(200 * time.Second)
	if err := w.drop(a.DNSKEY, nil); err != nil {
		t.Fatal(err)
	}
	w.settle()
	before := stateExposure(t, w.state(), w.clock(), w.timing())
	if !before.Settled || before.Parent != ParentUnchanged || !before.FailUntil.IsZero() || !w.clock().Before(before.MisuseUntil) {
		t.Fatalf("expected only replay risk: %+v", before)
	}

	w.disable()
	w.manual = true
	w.hold(nil)
	w.pace(7) // First denial and one DS TTL.
	if len(w.steps[w.head].keys) != 0 {
		t.Fatal("zone is still signed")
	}
	if got := stateExposure(t, w.state(), w.clock().Add(5*time.Second), w.timing()); got != before {
		t.Errorf("five seconds after signing stopped: got %+v, want %+v", got, before)
	}
	w.pace(10)
	if got := stateExposure(t, w.state(), w.clock(), w.timing()); got != before {
		t.Errorf("after further denials: got %+v, want %+v", got, before)
	}
}

func TestWorldClockStep(t *testing.T) {
	for _, delta := range []time.Duration{-time.Minute, time.Minute} {
		t.Run(delta.String(), func(t *testing.T) {
			w := newWorld(t, 13, caseConfig(10*time.Second, 200))
			w.manual = true
			w.mustChange(w.key(dns.ED25519, Combined))
			w.pace(25)
			old := w.sample()
			w.correct(delta)
			w.pace(1)
			w.observe(old)
			want := w.clock().Add(ttl(w.cfg.dataTTL))
			if w.wait.For != WaitCaches || !w.wait.Until.Equal(want) {
				t.Fatalf("got %v after correction, want caches until %v", w.wait, want)
			}
			w.manual = false
			w.settle()
		})
	}
}

// Retiring a data signer changes no DS request. After the last old
// signatures expire, all servers still publish the same step.
func TestWorldUnchangedPublication(t *testing.T) {
	w := newWorld(t, 16, caseConfig(10*time.Second, 200))
	ksk := w.key(dns.ED25519, KeySigning)
	w.mustChange(ksk, w.key(dns.ED25519, ZoneSigning))
	w.settle()
	w.manual = true
	w.mustChange(ksk, w.key(dns.ED25519, ZoneSigning))
	w.pace(11) // Publication and a DNSKEY TTL.
	w.pace(1)
	applied := w.head
	w.pace(30) // The data TTL.
	if w.head != applied || w.wait.For != WaitParent {
		t.Fatalf("step %d after %d, waiting for %v", w.head, applied, w.wait)
	}
	w.manual = false
	w.settle()
}

func TestWorldResumeAfterDowntime(t *testing.T) {
	t.Run("publication", func(t *testing.T) {
		w := newWorld(t, 17, caseConfig(10*time.Second, 200))
		w.manual = true
		w.mustChange(w.key(dns.ED25519, Combined))
		w.pace(5)
		w.run(time.Hour)
		w.observe(w.sample())
		want := w.clock().Add(ttl(w.cfg.dataTTL))
		if w.wait.For != WaitCaches || !w.wait.Until.Equal(want) {
			t.Fatalf("got %v after downtime, want caches until %v", w.wait, want)
		}
		w.manual = false
		w.settle()
	})
	t.Run("withdrawal", func(t *testing.T) {
		w := newWorld(t, 14, caseConfig(10*time.Second, 200))
		w.mustChange(w.key(dns.ED25519, Combined))
		w.settle()
		w.manual = true
		w.disable()
		w.hold(nil)
		w.pace(5)
		w.run(time.Hour)
		w.observe(w.sample())
		want := w.clock().Add(ttl(w.cfg.dsTTL))
		if w.wait.For != WaitCaches || !w.wait.Until.Equal(want) {
			t.Fatalf("got %v after downtime, want caches until %v", w.wait, want)
		}
		w.manual = false
		w.settle()
	})
}

// modelSeeds returns how many random histories a test tries.
func modelSeeds(usual uint64) uint64 {
	if n, err := strconv.ParseUint(os.Getenv("DNSSEC_MODEL_SEEDS"), 10, 64); err == nil {
		return n
	}
	return usual
}

// modelRuns lets the test runner bound the number of simultaneous histories.
func modelRuns(t *testing.T, start, count uint64, run func(*testing.T, uint64)) {
	t.Helper()
	t.Run("seeds", func(t *testing.T) {
		for offset := range count {
			seed := start + offset
			t.Run(strconv.FormatUint(seed, 10), func(t *testing.T) {
				t.Parallel()
				run(t, seed)
			})
		}
	})
}

// TestWorldHistories lets requests, emergencies, restores, clock corrections
// TTL changes and unreliable observations follow each other at random.
func TestWorldHistories(t *testing.T) {
	var drops, adoptions, lost, corrections, late atomic.Uint64
	var dataChanges, keyChanges, dsChanges atomic.Uint64
	defer func() {
		if modelSeeds(200) >= 200 && (dataChanges.Load() == 0 || keyChanges.Load() == 0 || dsChanges.Load() == 0) {
			t.Error("untested TTL changes", dataChanges.Load(), keyChanges.Load(), dsChanges.Load())
		}
		if modelSeeds(200) >= 200 && (drops.Load() == 0 || adoptions.Load() == 0 || lost.Load() == 0 || corrections.Load() == 0 || late.Load() == 0) {
			t.Error("untested operation", drops.Load(), adoptions.Load(), lost.Load(), corrections.Load(), late.Load())
		}
		t.Log("drops", drops.Load(), "adoptions", adoptions.Load(), "of them without a drop record", lost.Load(), "clock corrections", corrections.Load(), "late observations", late.Load())
	}()
	start, _ := strconv.ParseUint(os.Getenv("DNSSEC_MODEL_START"), 10, 64)
	modelRuns(t, start, modelSeeds(200), func(t *testing.T, seed uint64) {
		t.Helper()
		w := newWorld(t, seed, randomConfig(rand.New(rand.NewPCG(seed, 3))))
		algorithms := []uint8{dns.ED25519, dns.ECDSAP256SHA256}
		pick := func() []Key {
			algorithm := algorithms[w.rng.IntN(2)]
			keep := func(role Role) Key {
				i := slices.IndexFunc(w.wanted, func(k Key) bool { return k.Role == role && k.DNSKEY.Algorithm == algorithm })
				if i < 0 || w.rng.IntN(2) == 0 {
					return w.key(algorithm, role)
				}
				return w.wanted[i]
			}
			if w.rng.IntN(4) == 0 {
				return []Key{w.key(algorithm, Combined)}
			}
			keys := []Key{keep(KeySigning), keep(ZoneSigning)}
			if w.rng.IntN(4) == 0 {
				keys = append(keys, w.key(algorithm, KeySigning))
			}
			return keys
		}
		type backup struct {
			raw   []byte
			drops int
		}
		backups := []backup{{}}
		w.mustChange(pick()...)
		for range 5 + w.rng.IntN(6) {
			w.chaos = w.rng.IntN(2) == 0
			w.lag = w.rng.IntN(9)
			operation := w.rng.IntN(13)
			t.Logf("%v operation %d at step %d, %d keys", w.clock().Format(time.DateTime), operation, w.head, len(w.steps[w.head].keys))
			switch operation {
			case 0, 1:
				if err := w.change(pick()...); err != nil && !tolerated(err) {
					t.Fatal(err)
				}
			case 2:
				w.disable()
			case 3:
				keys := w.steps[w.head].keys
				if len(keys) == 0 {
					break
				}
				key := keys[w.rng.IntN(len(keys))]
				var successor *Key
				// The operator knows the role it asked for, which can differ
				// from the role in the present step.
				if i := slices.IndexFunc(w.wanted, func(k Key) bool { return k.DNSKEY.PublicKey == key.DNSKEY.PublicKey }); i >= 0 && w.rng.IntN(2) == 0 {
					next := w.key(key.DNSKEY.Algorithm, w.wanted[i].Role)
					successor = &next
				}
				err := w.drop(key.DNSKEY, successor)
				if err != nil && !tolerated(err) {
					t.Fatal(err)
				}
				if err == nil {
					drops.Add(1)
				}
			case 4:
				backups = append(backups, backup{raw: slices.Clone(w.stored), drops: len(w.stolen)})
			case 5:
				from := backups[w.rng.IntN(len(backups))]
				// The record of a drop is lost with the backup. Take one
				// only when that drop has no effect on validation left.
				if from.drops < len(w.stolen) && !w.harmless() {
					break
				}
				behind, err := w.restore(from.raw)
				if errors.Is(err, ErrKey) {
					// Every server publishes a key that the backup has as
					// dropped: an earlier takeover without that record
					// brought it back. The way out forgets all records,
					// which the judge can follow only when none of them
					// still announces a failure.
					if !w.harmless() {
						break
					}
					from = backup{}
					behind, err = w.restore(nil)
				}
				if err != nil {
					t.Fatal(err)
				}
				adoptions.Add(1)
				if from.drops < len(w.stolen) {
					if behind == 0 {
						t.Fatal("adoption does not report the steps it has no record of")
					}
					w.forgotten = append(w.forgotten, w.stolen[from.drops:]...)
					lost.Add(1)
				}
			case 6:
				d := time.Duration(w.rng.IntN(600)-300) * time.Second
				if w.rng.IntN(3) == 0 {
					d *= 100
				}
				w.correct(d)
				corrections.Add(1)
			case 7:
				n := &w.servers[w.rng.IntN(len(w.servers))]
				n.frozen = !n.frozen
			case 8, 9:
				bound, count := &w.cfg.dataTTL, &dataChanges
				if operation == 9 {
					bound, count = &w.cfg.dsTTL, &dsChanges
				}
				old := *bound
				*bound = randomTTL(w.rng)
				if *bound > old {
					w.observe(w.sample()) // Report the increase before serving it.
				}
				if *bound != old {
					count.Add(1)
				}
			case 10:
				// A signed zone cannot mix DNSKEY TTLs.
				w.disable()
				w.settle()
				old := w.cfg.keyTTL
				w.cfg.keyTTL = randomTTL(w.rng)
				w.mustChange(pick()...)
				if w.cfg.keyTTL != old {
					keyChanges.Add(1)
				}
			default:
				w.settle()
			}
			w.run(time.Duration(w.rng.IntN(80)) * w.cfg.tick)
		}
		w.settle()
		late.Add(w.late)
		if signed := len(w.steps[w.head].keys) != 0; signed != (len(w.wanted) != 0) {
			t.Fatalf("zone signed: %v, wanted keys: %d", signed, len(w.wanted))
		}
	})
}
