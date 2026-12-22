package smart

import (
	"net/netip"
	"reflect"
	"testing"
)

// These fuzzers exercise pure local values; no packets, sockets or probes.
func FuzzSelectionInvariants(f *testing.F) {
	f.Add([]byte{1, 2, 3, 4, 5, 6, 7, 8}, uint64(1))
	f.Add([]byte{255, 0, 128, 33, 67, 6}, uint64(999))
	f.Fuzz(func(t *testing.T, data []byte, bucket uint64) {
		if len(data) == 0 {
			return
		}
		if len(data) > inlineCandidates {
			data = data[:inlineCandidates]
		}
		c := config(len(data))
		c.Answers = inlineAnswers
		c.MinActive = 2
		for i, x := range data {
			n := &c.Candidates[i]
			n.Weight = uint32(x % 11)
			n.Priority = uint16(x % 3)
			n.Full = x&16 != 0
			n.Eligible = x&32 == 0
			a := &n.V4.Addresses[0]
			a.Health.State = State(x % 3)
			if x&128 != 0 {
				a.Health.FreshUntil = 1
				a.Health.LastGoodUntil = 10_001
			}
		}
		s := mustCompile(t, c)
		q := query()
		q.Bucket = bucket
		a := selectAnswer(s, q)
		again := selectAnswer(s, q)
		if a != again {
			t.Fatal("nondeterministic query")
		}
		if a.Count < 0 || a.Count > inlineAnswers {
			t.Fatal("unbounded output")
		}
		seenNodes := uint64(0)
		for i, v := range a.Choices() {
			if v.NodeID == 0 || v.NodeID > uint64(len(data)) {
				t.Fatal("unknown choice")
			}
			n := c.Candidates[v.NodeID-1]
			addr := n.V4.Addresses[0]
			if !n.Eligible || n.Weight == 0 || addr.Health.State == Down || q.Now >= n.ValidUntil || q.Now >= addr.ValidUntil {
				t.Fatal("hard exclusion bypassed")
			}
			if s.basis(addr, q.Now, nil) != a.Basis || a.Basis != BasisHealthy && a.Basis != BasisLastGood {
				t.Fatal("addresses of different or disallowed bases mixed")
			}
			bit := uint64(1) << (v.NodeID - 1)
			if seenNodes&bit != 0 {
				t.Fatal("duplicate node")
			}
			seenNodes |= bit
			for j := range i {
				if a.Choices()[j].Address == v.Address {
					t.Fatal("duplicate address")
				}
			}
		}
		for i, j := 0, len(c.Candidates)-1; i < j; i, j = i+1, j-1 {
			c.Candidates[i], c.Candidates[j] = c.Candidates[j], c.Candidates[i]
		}
		if b := selectAnswer(mustCompile(t, c), q); a != b {
			t.Fatal("input order changed compiled semantics")
		}
	})
}

func FuzzBucketNormalization(f *testing.F) {
	for _, s := range []string{"192.0.2.0/24", "192.0.0.0/16", "0.0.0.0/0", "2001:db8::/32", "::ffff:192.0.2.1/128", "bad"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 128 {
			return
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return
		}
		b, err := MakeBucket(netip.MustParseAddr("8.8.8.8"), &p)
		if err != nil {
			return
		}
		if p != p.Masked() || p.Addr().Is4In6() {
			t.Fatal("noncanonical accepted")
		}
		if int(b.SourceBits) != p.Bits() || !b.ECS {
			t.Fatal("lost original metadata")
		}
		capBits := uint8(56)
		if p.Addr().Is4() {
			capBits = 24
		}
		if b.ScopeBits != capBits {
			t.Fatal("overlapping dynamic cache scope")
		}
		if p.Bits() == 0 {
			if !b.Global || b.Prefix.IsValid() {
				t.Fatal("/0 localized")
			}
		} else if b.Prefix != b.Prefix.Masked() {
			t.Fatal("not masked")
		}
	})
}

func FuzzHealthNoStaleRevival(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 128 {
			data = data[:128]
		}
		h := HealthState{}
		for i, x := range data {
			now := int64(1000 + i*5000)
			state := State(x % 3)
			e := Evidence{State: state, At: now, Until: now + 15000, SelfOnly: x&4 != 0}
			before := h
			h = advance(t, h, e, now)
			if h.State != Unknown && now >= h.FreshUntil {
				t.Fatal("finding without current evidence")
			}
			if state == Unknown && h.State != before.At(now) {
				t.Fatal("missing evidence changed a current finding")
			}
			if state == Unknown && h.LastGoodUntil > before.LastGoodUntil {
				t.Fatal("unknown extended grace")
			}
			repeat := advance(t, h, e, now)
			if !reflect.DeepEqual(repeat, h) {
				t.Fatal("same evidence advanced state")
			}
		}
	})
}
