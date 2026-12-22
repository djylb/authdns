package authdns

import (
	"maps"
	"sync/atomic"
	"time"
)

// Views binds tenant identifiers from a trusted listener or authenticated
// control plane to independent servers. There is no default or ECS fallback.
type Views struct{ current atomic.Pointer[tenantMap] }

type tenantMap struct {
	servers  map[string]*Server
	revision uint64
}

// NewViews rejects aliases to the same server to isolate catalogs, budgets,
// metrics and query hooks. Give each transactional server its own store.
func NewViews(servers map[string]*Server) (*Views, error) {
	v := new(Views)
	if err := v.Replace(0, servers); err != nil {
		return nil, err
	}
	return v, nil
}

// Revision identifies the current tenant bindings independently of zone serials.
func (v *Views) Revision() uint64 {
	if t := v.current.Load(); t != nil {
		return t.revision
	}
	return 0
}

// Replace atomically publishes validated tenant bindings. Previously acquired
// servers remain usable by in-flight queries.
func (v *Views) Replace(expected uint64, servers map[string]*Server) error {
	prev := v.current.Load()
	if expected == ^uint64(0) || prev == nil && expected != 0 || prev != nil && prev.revision != expected {
		return ErrRevision
	}
	seen := make(map[*Server]bool)
	for name, s := range servers {
		if name == "" || s == nil || seen[s] {
			return ErrZone
		}
		seen[s] = true
	}
	if !v.current.CompareAndSwap(prev, &tenantMap{servers: maps.Clone(servers), revision: expected + 1}) {
		return ErrRevision
	}
	return nil
}

// Lookup returns only an explicitly configured tenant view.
func (v *Views) Lookup(tenant string) (*Server, bool) {
	m := v.current.Load()
	if m == nil {
		return nil, false
	}
	s, ok := m.servers[tenant]
	return s, ok
}

// Ready checks a single pinned publication against a minimum revision and
// the required origins' lease, signature and key-set deadlines. A routing controller
// can use margin to withdraw a node before expiry.
func (s *Server) Ready(minRevision uint64, margin time.Duration, origins ...string) bool {
	v := s.view.Load()
	if v.revision < minRevision || margin < 0 || len(origins) == 0 {
		return false
	}
	at := s.clock.Now().Add(margin)
	for _, input := range origins {
		name, err := Name(input)
		zone := v.zones[name]
		if err != nil || zone == nil || zone.refused || zone.expired(at) {
			return false
		}
		if zone.signer != nil {
			if _, until := zone.signer.KeyLifetime(); !until.IsZero() && !at.Before(until) {
				return false
			}
		}
	}
	return true
}
