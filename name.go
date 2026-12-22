package authdns

import (
	"fmt"
	"strings"

	"github.com/djylb/authdns/internal/dnsname"
	"github.com/djylb/authdns/internal/rrcheck"
	"github.com/miekg/dns"
)

// Name canonicalizes a DNS presentation-format name. Equivalent escaped octets
// compare equal. It does not apply IDNA: convert user-facing Unicode at input.
func Name(s string) (string, error) {
	if s == "" {
		return "", ErrName
	}
	out, err := dnsname.Canonical(s)
	if err != nil {
		return "", fmt.Errorf("%w: %q", ErrName, s)
	}
	return out, nil
}

func parent(name string) string { return dnsname.Parent(name) }

func owner(origin, value string) (string, error) {
	if value == "@" {
		return origin, nil
	}
	if !dns.IsFqdn(value) {
		value += "." + strings.TrimPrefix(origin, ".")
	}
	return Name(value)
}

func normalizeRecord(rr dns.RR) error {
	rrcheck.NormalizeOpaque(rr)
	fields := []*string{&rr.Header().Name}
	switch record := rr.(type) {
	case *dns.CNAME:
		fields = append(fields, &record.Target)
	case *dns.DNAME:
		fields = append(fields, &record.Target)
	case *dns.NS:
		fields = append(fields, &record.Ns)
	case *dns.SOA:
		fields = append(fields, &record.Ns, &record.Mbox)
	case *dns.MX:
		fields = append(fields, &record.Mx)
	case *dns.SRV:
		fields = append(fields, &record.Target)
	case *dns.PTR:
		fields = append(fields, &record.Ptr)
	case *dns.NAPTR:
		fields = append(fields, &record.Replacement)
	case *dns.SVCB:
		record.Target = dns.Fqdn(record.Target)
	case *dns.HTTPS:
		record.Target = dns.Fqdn(record.Target)
	}
	for _, field := range fields {
		value, err := Name(*field)
		if err != nil {
			return err
		}
		*field = value
	}
	return nil
}
