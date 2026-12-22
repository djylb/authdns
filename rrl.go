package authdns

import (
	"net/netip"
	"sync"

	"github.com/miekg/dns"
)

// RRL bounds equivalent UDP responses per source prefix per second.
// Positive responses use owner and type. Wildcard answers use the wildcard
// owner. Negative answers, referrals and errors are grouped by zone and class.
// Slip sends a truncated retry hint for every Nth excess response, zero drops
// all excess responses. A zero Responses disables response limiting.
type RRL struct {
	Responses int
	Entries   int
	Slip      int
}

type responseKey struct {
	prefix netip.Prefix
	name   string
	class  string
	kind   uint16
	code   int
}

type responseBudget struct {
	mu     sync.Mutex
	config RRL
	second int64
	counts map[responseKey]int
}

func newResponseBudget(config RRL) *responseBudget {
	if config.Responses <= 0 {
		return nil
	}
	if config.Entries <= 0 {
		config.Entries = 4096
	}
	return &responseBudget{config: config, counts: make(map[responseKey]int)}
}

func (b *responseBudget) allow(now int64, view *catalog, addr netip.Addr, m *dns.Msg, match string) bool {
	if !addr.IsValid() || len(m.Question) > 1 {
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
	if now > b.second || len(b.counts) == 0 {
		clear(b.counts)
		b.second = now
	}
	count := b.counts[key]
	if count == 0 && len(b.counts) >= b.config.Entries {
		return false
	}
	count++
	b.counts[key] = count
	if count <= b.config.Responses {
		return true
	}
	if b.config.Slip > 0 && (count-b.config.Responses)%b.config.Slip == 0 {
		truncate(m)
		return true
	}
	return false
}
