package delegation

import (
	"encoding/base64"
	"fmt"
	"slices"
	"strings"

	"github.com/miekg/dns"
)

type recordGroup struct {
	role     Role
	typeCode uint16
}

func summarize(report *Report, plan Plan) {
	compareSets(report, plan)
	compareGlue(report, plan)
	report.Complete = true
	report.CandidatesConsistent = len(plan.Authorities) != 0
	report.ParentConsistent = len(plan.Parents) != 0
	for _, name := range plan.NameServers {
		if !slices.ContainsFunc(plan.Authorities, func(endpoint Endpoint) bool { return endpoint.Name == name }) {
			report.CandidatesConsistent, report.Complete = false, false
			report.Findings = append(report.Findings, Finding{Code: "candidate_not_configured", Message: "No explicit endpoint was provided for " + name, Observation: -1})
		}
	}
	if len(plan.Parents) == 0 {
		report.Complete = false
		report.Findings = append(report.Findings, Finding{Code: "parent_not_configured", Message: "Parent delegation and DS state are unknown without explicit parent endpoints.", Observation: -1})
	}
	for i := range report.Observations {
		observation := &report.Observations[i]
		good := observation.State == Observed
		complete := good || observation.State == Mismatch
		if observation.State == Truncated {
			for _, other := range report.Observations {
				if other.Role == observation.Role && other.Endpoint == observation.Endpoint && other.Network == "tcp" && other.Type == observation.Type && (other.State == Observed || other.State == Mismatch) {
					complete, good = true, other.State == Observed
					break
				}
			}
		}
		if !complete {
			report.Complete = false
			report.Findings = append(report.Findings, Finding{Code: "unknown_evidence", Message: observation.Reason, Observation: i})
		}
		if !good {
			if observation.Role == Authority {
				report.CandidatesConsistent = false
			} else {
				report.ParentConsistent = false
			}
		}
	}
	report.ParentDS = compareParentDS(report)
	if report.ParentDS != Matched && report.ParentDS != Absent {
		report.ParentConsistent = false
	}
	report.Consistent = report.Complete && report.CandidatesConsistent && report.ParentConsistent
}

func compareSets(report *Report, plan Plan) {
	baselines := make(map[recordGroup][]string)
	for i := range report.Observations {
		observation := &report.Observations[i]
		if observation.State != Observed {
			continue
		}
		got := canonicalSet(observation.records)
		expected, explicit := expectedSet(plan, observation.Role, observation.Type)
		key := recordGroup{role: observation.Role, typeCode: observation.Type}
		if !explicit {
			var found bool
			expected, found = baselines[key]
			if !found {
				baselines[key] = got
				expected = got
			}
		}
		if !slices.Equal(got, expected) {
			observation.State, observation.Reason = Mismatch, "rrset_mismatch"
			report.Findings = append(report.Findings, Finding{Code: "rrset_mismatch", Message: "The RRset differs from the configured expectation or another endpoint.", Observation: i})
		}
		if observation.Role == Authority && observation.Type == dns.TypeSOA && plan.SOASerial != nil {
			soa, ok := observation.records[0].(*dns.SOA)
			if !ok || soa.Serial != *plan.SOASerial {
				observation.State, observation.Reason = Mismatch, "soa_serial_mismatch"
				report.Findings = append(report.Findings, Finding{Code: "soa_serial_mismatch", Message: "The candidate SOA serial does not match the published generation.", Observation: i})
			}
		}
	}
}

func expectedSet(plan Plan, role Role, qtype uint16) ([]string, bool) {
	var records []dns.RR
	switch {
	case qtype == dns.TypeNS:
		records = make([]dns.RR, 0, len(plan.NameServers))
		for _, name := range plan.NameServers {
			records = append(records, &dns.NS{Hdr: dns.RR_Header{Name: plan.Origin, Rrtype: dns.TypeNS, Class: dns.ClassINET}, Ns: name})
		}
	case role == Authority && qtype == dns.TypeDNSKEY && plan.DNSKEY != nil:
		records = make([]dns.RR, 0, len(plan.DNSKEY))
		for _, key := range plan.DNSKEY {
			records = append(records, key)
		}
	case role == Parent && qtype == dns.TypeDS && plan.DS != nil:
		records = make([]dns.RR, 0, len(plan.DS))
		for _, ds := range plan.DS {
			records = append(records, ds)
		}
	default:
		return nil, false
	}
	return canonicalSet(records), true
}

func canonicalSet(records []dns.RR) []string {
	values := make([]string, 0, len(records))
	for _, input := range records {
		rr := dns.Copy(input)
		rr.Header().Ttl = 0
		switch record := rr.(type) {
		case *dns.DS:
			record.Digest = strings.ToUpper(record.Digest)
		default:
		}
		values = append(values, rr.String())
	}
	slices.Sort(values)
	return slices.Compact(values)
}

func compareGlue(report *Report, plan Plan) {
	var want []string
	for _, endpoint := range plan.Authorities {
		if dns.IsSubDomain(plan.Origin, endpoint.Name) {
			want = append(want, endpoint.Name+" "+endpoint.Address.Addr().String())
		}
	}
	slices.Sort(want)
	want = slices.Compact(want)
	for i := range report.Observations {
		observation := &report.Observations[i]
		if observation.Role != Parent || observation.Type != dns.TypeNS || observation.State != Observed && observation.State != Mismatch {
			continue
		}
		got := make([]string, 0, len(observation.Glue))
		for _, glue := range observation.Glue {
			got = append(got, glue.Name+" "+glue.Address.String())
		}
		slices.Sort(got)
		got = slices.Compact(got)
		if !slices.Equal(got, want) {
			observation.State, observation.Reason = Mismatch, "glue_mismatch"
			report.Findings = append(report.Findings, Finding{Code: "glue_mismatch", Message: "Parent in-domain glue differs from the explicitly planned authority addresses.", Observation: i})
		}
	}
}

func compareParentDS(report *Report) State {
	var dsRecords []*dns.DS
	parentKnown := false
	for _, observation := range report.Observations {
		if observation.Role != Parent || observation.Type != dns.TypeDS {
			continue
		}
		if observation.State == Unknown {
			return Unknown
		}
		if observation.State == Mismatch {
			return Mismatch
		}
		if observation.State == Truncated {
			continue
		}
		if parentKnown {
			continue
		}
		parentKnown = true
		for _, rr := range observation.records {
			if ds, ok := rr.(*dns.DS); ok {
				dsRecords = append(dsRecords, ds)
			}
		}
	}
	if !parentKnown {
		return Unknown
	}
	if len(dsRecords) == 0 {
		return Absent
	}
	state := Matched
	keyEndpoints := 0
	for i, observation := range report.Observations {
		if observation.Role != Authority || observation.Type != dns.TypeDNSKEY || observation.State == Truncated {
			continue
		}
		keyEndpoints++
		if observation.State == Unknown {
			if state == Matched {
				state = Unknown
			}
			continue
		}
		for _, ds := range dsRecords {
			match := matchDS(ds, observation.records)
			if match == Matched {
				continue
			}
			if match == Mismatch || state == Matched {
				state = match
			}
			report.Findings = append(report.Findings, Finding{Code: "parent_ds_" + string(match), Message: fmt.Sprintf("Parent DS key tag %d, algorithm %d, digest type %d was not matched to an observed candidate zone key.", ds.KeyTag, ds.Algorithm, ds.DigestType), Observation: i})
		}
	}
	if keyEndpoints == 0 {
		return Unknown
	}
	return state
}

func matchDS(ds *dns.DS, records []dns.RR) State {
	switch ds.DigestType {
	case dns.SHA1, dns.SHA256, dns.SHA384, dns.SHA512:
	default:
		return Unknown
	}
	for _, rr := range records {
		key, ok := rr.(*dns.DNSKEY)
		if !ok || key.Protocol != 3 || key.Flags&dns.ZONE == 0 || key.Flags&dns.REVOKE != 0 || key.Algorithm != ds.Algorithm || key.KeyTag() != ds.KeyTag {
			continue
		}
		if public, err := base64.StdEncoding.DecodeString(key.PublicKey); err != nil || len(public) == 0 {
			continue
		}
		derived := key.ToDS(ds.DigestType)
		if derived != nil && strings.EqualFold(derived.Digest, ds.Digest) {
			return Matched
		}
	}
	return Mismatch
}
