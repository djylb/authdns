package smart

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"sync/atomic"
)

// HealthSource acquires an immutable runtime generation off the query path. A
// source that has not received any image yet returns an empty reader with
// generation zero for a request of the latest one: having no evidence is an
// ordinary state that the policy decides on, not an error.
type HealthSource interface {
	Snapshot(ctx context.Context, generation uint64) (RuntimeReader, error)
}

// RuntimeImage is the data exchanged between collectors and query nodes. Each
// target ID identifies one address generation. Deadlines are Unix milliseconds.
type RuntimeImage struct {
	AlgorithmVersion int
	Generation       uint64
	Loads            map[uint64]LoadState
	Targets          map[uint64]Availability
}

// emptyView is what a source holds before its first image.
var emptyView = &runtimeView{image: RuntimeImage{AlgorithmVersion: AlgorithmVersion}}

type runtimeView struct{ image RuntimeImage }

func (v *runtimeView) Generation() uint64 { return v.image.Generation }
func (v *runtimeView) Load(id uint64) (LoadState, bool) {
	state, ok := v.image.Loads[id]
	return state, ok
}
func (v *runtimeView) Health(id uint64) (Availability, bool) {
	state, ok := v.image.Targets[id]
	return state, ok
}

// MemoryHealth atomically installs detached generations. A reader keeps its
// captured image across concurrent updates.
type MemoryHealth struct{ view atomic.Pointer[runtimeView] }

// Publish rejects stale generations and malformed observation deadlines.
func (h *MemoryHealth) Publish(image RuntimeImage) error {
	if err := checkVersion(image.AlgorithmVersion); err != nil {
		return err
	}
	if image.Generation == 0 {
		return ErrObserverGeneration
	}
	for id, load := range image.Loads {
		if id == 0 || load.Until < 0 {
			return ErrObservation
		}
	}
	for id, state := range image.Targets {
		if id == 0 || state.State > Down || state.FreshUntil < 0 || state.LastGoodUntil < 0 {
			return ErrObservation
		}
	}
	next := &runtimeView{image: RuntimeImage{AlgorithmVersion: AlgorithmVersion, Generation: image.Generation, Loads: maps.Clone(image.Loads), Targets: maps.Clone(image.Targets)}}
	for {
		before := h.view.Load()
		if before != nil && before.Generation() >= image.Generation {
			return ErrObserverGeneration
		}
		if h.view.CompareAndSwap(before, next) {
			return nil
		}
	}
}

// Snapshot acquires the requested generation, or the latest when zero. Before
// the first Publish the latest is an empty reader without any evidence.
func (h *MemoryHealth) Snapshot(ctx context.Context, generation uint64) (RuntimeReader, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	v := h.view.Load()
	if v == nil {
		v = emptyView
	}
	if generation != 0 && v.Generation() != generation {
		return nil, ErrObserverGeneration
	}
	return v, nil
}

// GeoDatabase classifies an entire prefix into a selector rule mask. Return
// false for unknown or heterogeneous prefixes. Lookups must be local and pure.
type GeoDatabase interface {
	Version() string
	Lookup(prefix netip.Prefix) (uint64, bool)
}

// PrefixGeo is an immutable IPv4/IPv6 prefix trie. A more specific rule
// overrides a covering rule. Ambiguous short ECS prefixes fail closed.
type PrefixGeo struct {
	version string
	roots   [2]geoNode
}

type geoNode struct {
	children [2]*geoNode
	mask     uint64
	set      bool
}

func geoBit(addr netip.Addr, pos int) byte {
	bytes := addr.As16()
	if addr.Is4() {
		pos += 96
	}
	return bytes[pos/8] >> (7 - pos%8) & 1
}

func (g *PrefixGeo) root(p netip.Prefix) *geoNode {
	if !p.IsValid() || p != p.Masked() || p.Addr().Is4In6() || p.Addr().Zone() != "" {
		return nil
	}
	if p.Addr().Is4() {
		return &g.roots[0]
	}
	return &g.roots[1]
}

// NewPrefixGeo compiles a versioned mapping from whole prefixes to rule masks.
func NewPrefixGeo(version string, rules map[netip.Prefix]uint64) (*PrefixGeo, error) {
	if version == "" {
		return nil, ErrPolicy
	}
	g := &PrefixGeo{version: version}
	for prefix, mask := range rules {
		node := g.root(prefix)
		if node == nil {
			return nil, ErrECSPrefix
		}
		for i := range prefix.Bits() {
			child := geoBit(prefix.Addr(), i)
			if node.children[child] == nil {
				node.children[child] = new(geoNode)
			}
			node = node.children[child]
		}
		node.mask, node.set = mask, true
	}
	for i := range g.roots {
		g.roots[i].collapse(0, false)
	}
	return g, nil
}

func (n *geoNode) collapse(mask uint64, set bool) {
	if n.set {
		mask, set = n.mask, true
	}
	n.mask, n.set = mask, set
	if n.children == [2]*geoNode{} {
		return
	}
	for i, c := range n.children {
		if c == nil {
			n.children[i] = &geoNode{mask: mask, set: set}
		} else {
			c.collapse(mask, set)
		}
	}
	a, b := n.children[0], n.children[1]
	if a.set && b.set && a.mask == b.mask {
		n.children = [2]*geoNode{}
		n.mask, n.set = a.mask, true
	} else {
		n.mask, n.set = 0, false
	}
}

// Version identifies the compiled input data.
func (g *PrefixGeo) Version() string { return g.version }

// Lookup returns a rule mask only when it applies to the whole prefix.
func (g *PrefixGeo) Lookup(p netip.Prefix) (uint64, bool) {
	node := g.root(p)
	if node == nil {
		return 0, false
	}
	for i := range p.Bits() {
		child := node.children[geoBit(p.Addr(), i)]
		if child == nil {
			break
		}
		node = child
	}
	return node.mask, node.set
}

func checkVersion(remote int) error {
	if remote != 0 && remote != AlgorithmVersion {
		return fmt.Errorf("%w: local %d, remote %d", ErrAlgorithmVersion, AlgorithmVersion, remote)
	}
	return nil
}
