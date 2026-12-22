package authdns

import (
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/miekg/dns"
)

// RRL bounds equivalent UDP responses per source prefix per second.
// Positive responses use owner and type. Wildcard answers use the wildcard
// owner. Negative answers, referrals and errors are grouped by zone and class.
// Response limiting is off unless Responses is positive. In the other fields
// zero selects the default and a negative value removes that limit.
type RRL struct {
	Responses int
	// Entries is the number of groups counted separately in one second. Default
	// 4096. Further groups share one common bucket.
	Entries int
	// Shared bounds the responses of the common bucket. The default is Entries,
	// and at least Responses.
	Shared int
	// Slip truncates every Nth excess response as a hint to retry over TCP. The
	// default is 2; a negative value drops all excess responses.
	Slip int
}

type responseKey struct {
	prefix netip.Prefix
	name   string
	class  string
	kind   uint16
	code   int
}

type responseBudget struct {
	groups    buckets[responseKey]
	config    RRL
	second    int64
	mu        sync.Mutex
	over      atomic.Uint64
	truncated atomic.Uint64
	// enabled mirrors config.Responses > 0 for the lock-free query path.
	enabled atomic.Bool
}

func newResponseBudget(config RRL) *responseBudget {
	b := &responseBudget{groups: buckets[responseKey]{counts: make(map[responseKey]int)}}
	b.set(config)
	return b
}

// SetRRL replaces the response rate limit while the server is running. A
// nonpositive Responses turns it off.
func (s *Server) SetRRL(config RRL) { s.rrl.set(config) }

func (b *responseBudget) set(config RRL) {
	config.Entries = bound(config.Entries, defaultBuckets)
	config.Shared = bound(config.Shared, max(config.Entries, config.Responses))
	config.Slip = slipEvery(config.Slip)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.config = config
	b.enabled.Store(config.Responses > 0)
	if config.Responses <= 0 {
		b.groups.reset()
	}
}

func (b *responseBudget) allow(now int64, view *catalog, addr netip.Addr, m *dns.Msg, match string) bool {
	if !addr.IsValid() || len(m.Question) > 1 {
		b.over.Add(1)
		return false
	}
	var q dns.Question
	if len(m.Question) > 0 {
		q = m.Question[0]
	}
	key := responseKey{prefix: sourcePrefix(addr), code: m.Rcode, class: match}
	name, err := Name(q.Name)
	if err == nil {
		if zone := view.find(name, q.Qtype); zone != nil {
			key.name = zone.origin
			if m.Rcode == dns.RcodeSuccess && len(m.Answer) > 0 {
				key.name, key.kind = name, q.Qtype
				if match == "wildcard" {
					_, key.name = zone.lookup(name)
				}
			}
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.config.Responses <= 0 {
		return true
	}
	if now > b.second || len(b.groups.counts) == 0 {
		b.groups.reset()
		b.second = now
	}
	limit := b.config.Responses
	count, shared := b.groups.add(key, b.config.Entries)
	if shared {
		limit = b.config.Shared
	}
	if count <= limit {
		return true
	}
	b.over.Add(1)
	if !slips(count-limit, b.config.Slip) {
		return false
	}
	b.truncated.Add(1)
	truncate(m)
	return true
}
