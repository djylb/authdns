package authdns

import (
	"net/netip"
	"sync"
	"sync/atomic"
)

// slots counts concurrent uses of one resource, in total and per source prefix.
// All listeners of a server share it.
type slots struct {
	prefixes   map[netip.Prefix]int
	total      int
	perPrefix  int
	used       int
	mu         sync.Mutex
	overTotal  atomic.Uint64
	overPrefix atomic.Uint64
}

// set replaces normalized limits. Slots in use stay.
func (s *slots) set(total, perPrefix int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total, s.perPrefix = total, perPrefix
}

// acquire takes a slot that must be released with the returned prefix.
func (s *slots) acquire(address netip.Addr) (netip.Prefix, bool) {
	prefix := sourcePrefix(address)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.used >= s.total {
		s.overTotal.Add(1)
		return prefix, false
	}
	if s.perPrefix != unlimited && !address.IsValid() || s.prefixes[prefix] >= s.perPrefix {
		s.overPrefix.Add(1)
		return prefix, false
	}
	if s.prefixes == nil {
		s.prefixes = make(map[netip.Prefix]int)
	}
	s.used++
	s.prefixes[prefix]++
	return prefix, true
}

func (s *slots) release(prefix netip.Prefix) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.used--
	if s.prefixes[prefix]--; s.prefixes[prefix] == 0 {
		delete(s.prefixes, prefix)
	}
}
