package delegation

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/djylb/authdns/internal/dnsname"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

// New validates bounds and installs the provided clock and transport.
func New(options Options) (*Checker, error) {
	if options.QueryTimeout == 0 {
		options.QueryTimeout = 2 * time.Second
	}
	if options.TotalTimeout == 0 {
		options.TotalTimeout = 30 * time.Second
	}
	if options.MaxEndpoints == 0 {
		options.MaxEndpoints = 16
	}
	if options.MaxRecords == 0 {
		options.MaxRecords = 1024
	}
	if options.Exchanger == nil || options.QueryTimeout < time.Millisecond || options.TotalTimeout < options.QueryTimeout || options.MaxEndpoints < 1 || options.MaxRecords < 1 {
		return nil, ErrConfig
	}
	options.Clock = timeshim.Or(options.Clock)
	return &Checker{options: options}, nil
}

func (c *Checker) normalize(plan Plan) (Plan, error) {
	if plan.Origin == "" || len(plan.NameServers) == 0 || len(plan.NameServers) > c.options.MaxRecords || len(plan.DNSKEY) > c.options.MaxRecords || len(plan.DS) > c.options.MaxRecords || len(plan.Authorities)+len(plan.Parents) > c.options.MaxEndpoints {
		return Plan{}, ErrConfig
	}
	var err error
	plan.Origin, err = dnsname.Canonical(plan.Origin)
	if err != nil || plan.Origin == "." {
		return Plan{}, fmt.Errorf("%w: origin", ErrConfig)
	}
	if plan.Parent != "" {
		plan.Parent, err = dnsname.Canonical(plan.Parent)
		if err != nil || plan.Parent == plan.Origin || !dns.IsSubDomain(plan.Parent, plan.Origin) {
			return Plan{}, fmt.Errorf("%w: enclosing parent", ErrConfig)
		}
	} else if len(plan.Parents) != 0 {
		return Plan{}, fmt.Errorf("%w: parent zone required", ErrConfig)
	}
	plan.NameServers = slices.Clone(plan.NameServers)
	for i, name := range plan.NameServers {
		name, err = dnsname.Canonical(name)
		if err != nil || !serverName(name) {
			return Plan{}, fmt.Errorf("%w: nameserver", ErrConfig)
		}
		plan.NameServers[i] = name
	}
	slices.Sort(plan.NameServers)
	plan.NameServers = slices.Compact(plan.NameServers)
	plan.Authorities = slices.Clone(plan.Authorities)
	plan.Parents = slices.Clone(plan.Parents)
	for _, endpoints := range [][]Endpoint{plan.Authorities, plan.Parents} {
		for i, endpoint := range endpoints {
			endpoint.Name, err = dnsname.Canonical(endpoint.Name)
			if err != nil || !serverName(endpoint.Name) || !endpoint.Address.IsValid() || endpoint.Address.Port() == 0 || endpoint.Address.Addr().Zone() != "" || endpoint.Address.Addr().IsUnspecified() || endpoint.Address.Addr().IsMulticast() || endpoint.Address.Addr().Is4In6() {
				return Plan{}, fmt.Errorf("%w: explicit endpoint", ErrConfig)
			}
			endpoints[i] = endpoint
		}
	}
	for _, endpoint := range plan.Authorities {
		if !slices.Contains(plan.NameServers, endpoint.Name) {
			return Plan{}, fmt.Errorf("%w: candidate not in expected NS", ErrConfig)
		}
	}
	if plan.SOASerial != nil {
		serial := *plan.SOASerial
		plan.SOASerial = &serial
	}
	plan.DNSKEY = slices.Clone(plan.DNSKEY)
	for i, key := range plan.DNSKEY {
		if key == nil || key.Protocol != 3 || key.Hdr.Class != dns.ClassINET || key.Hdr.Rrtype != dns.TypeDNSKEY || !sameName(key.Hdr.Name, plan.Origin) || len(key.PublicKey) > base64.StdEncoding.EncodedLen(dns.MaxMsgSize) {
			return Plan{}, fmt.Errorf("%w: expected DNSKEY", ErrConfig)
		}
		if raw, err := base64.StdEncoding.DecodeString(key.PublicKey); err != nil || len(raw) == 0 {
			return Plan{}, fmt.Errorf("%w: expected public key encoding", ErrConfig)
		}
		copied := *key
		copied.Hdr.Name = plan.Origin
		plan.DNSKEY[i] = &copied
	}
	plan.DS = slices.Clone(plan.DS)
	for i, record := range plan.DS {
		if record == nil || record.Hdr.Class != dns.ClassINET || record.Hdr.Rrtype != dns.TypeDS || !sameName(record.Hdr.Name, plan.Origin) || len(record.Digest) > 2*dns.MaxMsgSize {
			return Plan{}, fmt.Errorf("%w: expected DS", ErrConfig)
		}
		if raw, err := hex.DecodeString(record.Digest); err != nil || len(raw) == 0 {
			return Plan{}, fmt.Errorf("%w: expected DS encoding", ErrConfig)
		}
		copied := *record
		copied.Hdr.Name = plan.Origin
		plan.DS[i] = &copied
	}
	return plan, nil
}

func serverName(name string) bool {
	_, ok := dns.IsDomainName(name)
	return ok && name != "." && !strings.ContainsAny(name, "*\\")
}
