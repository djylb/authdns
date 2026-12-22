package authdns

import (
	"net/netip"
	"sync"
	"sync/atomic"
)

// slots counts concurrent uses of one resource, in total and per source prefix.
// All listeners of a server share it. The transfer count is a subset of all
// uses, so an update occupying a reserved slot never costs a second slot.
type slots struct {
	prefixes   map[netip.Prefix]slotCounts
	total      slotCounts
	perPrefix  slotCounts
	used       slotCounts
	mu         sync.Mutex
	overTotal  atomic.Uint64
	overPrefix atomic.Uint64
}

type slotCounts struct{ all, transfers int }

func (c slotCounts) full(limit slotCounts, transfer bool) bool {
	return c.all >= limit.all || transfer && c.transfers >= limit.transfers
}

func (c slotCounts) add(transfer bool, n int) slotCounts {
	c.all += n
	if transfer {
		c.transfers += n
	}
	return c
}

func slotLimit(total, reserved int) slotCounts {
	if total == unlimited {
		reserved = 0
	}
	return slotCounts{all: total, transfers: total - min(total, reserved)}
}

// set replaces normalized limits. Slots in use stay.
func (s *slots) set(total, perPrefix slotCounts) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total, s.perPrefix = total, perPrefix
}

type slot struct {
	prefix   netip.Prefix
	transfer bool
}

// acquire takes a slot that must be released with the returned token.
func (s *slots) acquire(address netip.Addr, transfer bool) (slot, bool) {
	prefix := sourcePrefix(address)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.used.full(s.total, transfer) {
		s.overTotal.Add(1)
		return slot{}, false
	}
	current := s.prefixes[prefix]
	if s.perPrefix.all != unlimited && !address.IsValid() || current.full(s.perPrefix, transfer) {
		s.overPrefix.Add(1)
		return slot{}, false
	}
	if s.prefixes == nil {
		s.prefixes = make(map[netip.Prefix]slotCounts)
	}
	s.used = s.used.add(transfer, 1)
	s.prefixes[prefix] = current.add(transfer, 1)
	return slot{prefix, transfer}, true
}

func (s *slots) release(token slot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.used = s.used.add(token.transfer, -1)
	remaining := s.prefixes[token.prefix].add(token.transfer, -1)
	if remaining.all == 0 {
		delete(s.prefixes, token.prefix)
	} else {
		s.prefixes[token.prefix] = remaining
	}
}
