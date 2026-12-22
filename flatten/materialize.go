package flatten

import (
	"github.com/djylb/authdns"
	"github.com/djylb/authdns/internal/rrcheck"
	"github.com/miekg/dns"
)

// Materialize returns a static publication using one fresh cache generation.
// For an ALIAS or ANAME policy, configure the cache with its apex and target.
// A matching apex CNAME in input is consumed and caps the resulting TTL.
// Existing apex addresses or conflicting aliases cause an error. The caller
// advances the SOA whenever publishing a new image and refreshes before expiry.
func (c *Cache) Materialize(input authdns.ZoneConfig) (authdns.ZoneConfig, error) {
	name, err := authdns.Name(input.Origin)
	if err != nil || name != c.key.Origin {
		return authdns.ZoneConfig{}, ErrConfig
	}
	snap := c.Snapshot()
	if !snap.NextRefresh.After(snap.ObservedAt) {
		return authdns.ZoneConfig{}, authdns.ErrUnavailable
	}
	addresses, err := snap.DefaultRecords()
	if err != nil {
		return authdns.ZoneConfig{}, err
	}
	records := make([]dns.RR, 0, len(input.Records)+len(addresses))
	found := false
	for _, rr := range input.Records {
		if !rrcheck.TypeMatches(rr) {
			return authdns.ZoneConfig{}, ErrConfig
		}
		owner, nameErr := authdns.Name(rr.Header().Name)
		if nameErr != nil {
			return authdns.ZoneConfig{}, nameErr
		}
		if owner == name {
			switch rr.Header().Rrtype {
			case dns.TypeCNAME:
				target, targetErr := authdns.Name(rr.(*dns.CNAME).Target)
				if targetErr != nil || target != c.key.Target || found || rr.Header().Class != dns.ClassINET {
					return authdns.ZoneConfig{}, ErrConfig
				}
				found = true
				for _, addr := range addresses {
					addr.Header().Ttl = min(addr.Header().Ttl, rr.Header().Ttl)
				}
				continue
			case dns.TypeA, dns.TypeAAAA:
				return authdns.ZoneConfig{}, ErrConfig
			default:
			}
		}
		records = append(records, dns.Copy(rr))
	}
	records = append(records, addresses...)
	input.Records = records
	if input.ValidUntil.IsZero() || snap.NextRefresh.Before(input.ValidUntil) {
		input.ValidUntil = snap.NextRefresh
	}
	return input, nil
}
