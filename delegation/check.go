package delegation

import (
	"context"
	"net/netip"

	"github.com/djylb/authdns/internal/deadline"
	"github.com/djylb/authdns/internal/dnsname"
	"github.com/djylb/authdns/internal/rrcheck"
	"github.com/miekg/dns"
)

// Check queries only endpoints in plan. Invalid configuration returns an error
// before any query. Individual network/protocol failures remain in Report as
// unknown evidence. Context expiry returns both the partial report and its error.
func (c *Checker) Check(ctx context.Context, plan Plan) (Report, error) {
	if ctx == nil {
		return Report{}, ErrConfig
	}
	plan, err := c.normalize(plan)
	if err != nil {
		return Report{}, err
	}
	bounded, cancel := deadline.WithTimeout(ctx, c.options.Clock, c.options.TotalTimeout)
	defer cancel()
	report := Report{Origin: plan.Origin, CheckedAt: c.options.Clock.Now(), ParentDS: Unknown, Observations: make([]Observation, 0, 6*(len(plan.Authorities)+len(plan.Parents)))}
	for _, group := range []struct {
		role      Role
		endpoints []Endpoint
	}{{role: Authority, endpoints: plan.Authorities}, {role: Parent, endpoints: plan.Parents}} {
		for _, endpoint := range group.endpoints {
			for _, network := range []string{"udp", "tcp"} {
				types := []uint16{dns.TypeSOA, dns.TypeNS, dns.TypeDNSKEY}
				if group.role == Parent {
					types[2] = dns.TypeDS
				}
				for _, qtype := range types {
					name := plan.Origin
					if group.role == Parent && qtype == dns.TypeSOA {
						name = plan.Parent
					}
					observation := c.query(bounded, plan, group.role, endpoint, network, name, qtype)
					report.Observations = append(report.Observations, observation)
				}
			}
		}
	}
	summarize(&report, plan)
	return report, bounded.Err()
}

func (c *Checker) query(ctx context.Context, plan Plan, role Role, endpoint Endpoint, network, name string, qtype uint16) Observation {
	observation := Observation{Role: role, Endpoint: endpoint, Network: network, Name: name, Type: qtype, State: Unknown, Rcode: -1}
	bounded, cancel := deadline.WithTimeout(ctx, c.options.Clock, c.options.QueryTimeout)
	defer cancel()
	if err := bounded.Err(); err != nil {
		observation.Reason, observation.Error = "not_queried", err.Error()
		return observation
	}
	query := new(dns.Msg)
	query.SetQuestion(name, qtype)
	query.RecursionDesired = false
	query.SetEdns0(1232, true)
	start := c.options.Clock.Now()
	response, err := c.options.Exchanger.Exchange(bounded, network, endpoint.Address, query)
	observation.Elapsed = c.options.Clock.Now().Sub(start)
	if err == nil {
		err = bounded.Err()
	}
	if err != nil {
		observation.Reason, observation.Error = "exchange_error", err.Error()
		return observation
	}
	if response == nil || !response.Response || response.Id != query.Id || response.Opcode != dns.OpcodeQuery || len(response.Question) != 1 || response.Question[0].Qtype != qtype || response.Question[0].Qclass != dns.ClassINET || !sameName(response.Question[0].Name, name) {
		observation.Reason = "invalid_response"
		return observation
	}
	observation.Rcode, observation.Authoritative = response.Rcode, response.Authoritative
	if response.Rcode != dns.RcodeSuccess {
		observation.Reason = "non_success_response"
		return observation
	}
	if response.Truncated {
		observation.Reason = "truncated_tcp"
		if network == "udp" {
			observation.State, observation.Reason = Truncated, "retry_over_tcp"
		}
		return observation
	}
	if len(response.Answer)+len(response.Ns)+len(response.Extra) > c.options.MaxRecords || !validRecords(response) || response.Len() > dns.MaxMsgSize {
		observation.Reason = "response_limit_or_invalid_record"
		return observation
	}
	response = response.Copy()
	if !canonicalRecords(response) {
		observation.Reason = "invalid_record_name"
		return observation
	}
	section := response.Answer
	if role == Parent && qtype == dns.TypeNS {
		// A child-apex authoritative NS answer cannot prove what the parent
		// delegates, notably when the same process hosts both parent and child.
		if response.Authoritative || len(response.Answer) != 0 {
			observation.Reason = "parent_referral_not_observed"
			return observation
		}
		section = response.Ns
	} else if !response.Authoritative {
		observation.Reason = "not_authoritative"
		return observation
	}
	for _, rr := range section {
		if rr.Header().Class == dns.ClassINET && rr.Header().Rrtype == qtype && rr.Header().Name == name {
			if len(observation.records) >= c.options.MaxRecords {
				observation.Reason = "rrset_limit"
				return observation
			}
			observation.records = append(observation.records, rr)
			observation.Records = append(observation.Records, rr.String())
		}
	}
	if qtype == dns.TypeSOA && len(observation.records) != 1 {
		observation.Reason = "missing_or_multiple_soa"
		return observation
	}
	if len(observation.records) == 0 {
		negativeOrigin := plan.Origin
		if role == Parent {
			negativeOrigin = plan.Parent
		}
		if qtype != dns.TypeDS && qtype != dns.TypeDNSKEY || !negativeSOA(response, negativeOrigin) {
			observation.Reason = "requested_rrset_not_observed"
			return observation
		}
	}
	if role == Parent && qtype == dns.TypeNS {
		observation.Glue = referralGlue(plan.Origin, observation.records, response.Extra)
	}
	observation.State = Observed
	return observation
}

func validRecords(message *dns.Msg) bool {
	for _, section := range [][]dns.RR{message.Answer, message.Ns, message.Extra} {
		for _, rr := range section {
			if !rrcheck.TypeMatches(rr) || !rrcheck.AddressValid(rr) {
				return false
			}
		}
	}
	return true
}

func sameName(name, canonical string) bool {
	normalized, err := dnsname.Canonical(name)
	return err == nil && normalized == canonical
}

func canonicalRecords(message *dns.Msg) bool {
	for _, section := range [][]dns.RR{message.Answer, message.Ns, message.Extra} {
		for _, rr := range section {
			names := []*string{&rr.Header().Name}
			switch record := rr.(type) {
			case *dns.NS:
				names = append(names, &record.Ns)
			case *dns.SOA:
				names = append(names, &record.Ns, &record.Mbox)
			default:
			}
			for _, name := range names {
				value, err := dnsname.Canonical(*name)
				if err != nil {
					return false
				}
				*name = value
			}
		}
	}
	return true
}

func negativeSOA(message *dns.Msg, origin string) bool {
	if len(message.Answer) != 0 {
		return false
	}
	for _, rr := range message.Ns {
		if soa, ok := rr.(*dns.SOA); ok && soa.Hdr.Class == dns.ClassINET && soa.Hdr.Name == origin {
			return true
		}
	}
	return false
}

func referralGlue(origin string, nameservers, additional []dns.RR) []Glue {
	names := make(map[string]bool, len(nameservers))
	for _, rr := range nameservers {
		if ns, ok := rr.(*dns.NS); ok {
			name := ns.Ns
			if dns.IsSubDomain(origin, name) {
				names[name] = true
			}
		}
	}
	var glue []Glue
	for _, rr := range additional {
		name := rr.Header().Name
		if !names[name] || rr.Header().Class != dns.ClassINET {
			continue
		}
		var address netip.Addr
		switch record := rr.(type) {
		case *dns.A:
			address, _ = netip.AddrFromSlice(record.A)
			address = address.Unmap()
		case *dns.AAAA:
			address, _ = netip.AddrFromSlice(record.AAAA)
		default:
		}
		if address.IsValid() && !address.Is4In6() {
			glue = append(glue, Glue{Name: name, Address: address, TTL: rr.Header().Ttl})
		}
	}
	return glue
}
