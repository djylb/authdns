package authdns

import (
	"net/netip"
	"sync"
)

// Limits bounds UDP work and retained prefix keys. Values <= 0 use the defaults.
// Prefixes are IPv4 /24 or IPv6 /56. One response reserves 1232 bytes before
// evaluation; unused bytes are returned after packing. TCP has separate limits.
type Limits struct {
	QueriesPerSecond int
	PerPrefix        int
	BytesPerSecond   int
	Prefixes         int
}

type budget struct {
	mu          sync.Mutex
	prefixes    map[netip.Prefix]int
	limits      Limits
	second      int64
	queries     int
	bytes       int
	initialized bool
}

func newBudget(limits Limits) *budget {
	if limits.QueriesPerSecond <= 0 {
		limits.QueriesPerSecond = 20_000
	}
	if limits.PerPrefix <= 0 {
		limits.PerPrefix = 200
	}
	if limits.BytesPerSecond <= 0 {
		limits.BytesPerSecond = 8 << 20
	}
	if limits.Prefixes <= 0 {
		limits.Prefixes = 4096
	}
	return &budget{limits: limits, prefixes: make(map[netip.Prefix]int)}
}

func (b *budget) take(address netip.Addr, second int64) bool {
	if !address.IsValid() {
		return false
	}
	prefix := sourcePrefix(address)
	b.mu.Lock()
	defer b.mu.Unlock()
	if second > b.second || !b.initialized {
		b.second, b.queries, b.bytes = second, 0, 0
		b.initialized = true
		clear(b.prefixes)
	}
	if b.queries >= b.limits.QueriesPerSecond || b.bytes+1232 > b.limits.BytesPerSecond {
		return false
	}
	count, exists := b.prefixes[prefix]
	if count >= b.limits.PerPrefix || (!exists && len(b.prefixes) >= b.limits.Prefixes) {
		return false
	}
	b.queries++
	b.bytes += 1232
	b.prefixes[prefix] = count + 1
	return true
}

func (b *budget) finish(second int64, size int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if second == b.second {
		b.bytes -= 1232 - size
	}
}

func sourcePrefix(address netip.Addr) netip.Prefix {
	address = address.Unmap()
	bits := 56
	if address.Is4() {
		bits = 24
	}
	return netip.PrefixFrom(address, bits).Masked()
}
