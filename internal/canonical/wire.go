// Package canonical constructs the uncompressed canonical wire order of RFC 4034.
package canonical

import (
	"bytes"
	"cmp"
	"slices"

	"github.com/djylb/authdns/internal/dnsname"
	"github.com/miekg/dns"
)

// Record contains an encoded RR and its sort keys.
type Record struct {
	Wire, Data []byte
	labels     [][]byte
	kind       uint16
}

// Pack canonicalizes the domain-name fields specified by RFC 4034 and RFC 6840.
func Pack(record dns.RR) (Record, error) {
	r := dns.Copy(record)
	if err := Normalize(r); err != nil {
		return Record{}, err
	}
	wire := make([]byte, dns.Len(r)+1)
	n, err := dns.PackRR(r, wire, 0, nil, false)
	if err != nil {
		return Record{}, err
	}
	v := Record{Wire: wire[:n], kind: r.Header().Rrtype}
	i := 0
	for wire[i] != 0 {
		end := i + 1 + int(wire[i])
		v.labels = append(v.labels, wire[i+1:end])
		i = end
	}
	v.Data = v.Wire[i+11:]
	slices.Reverse(v.labels)
	return v, nil
}

// Normalize canonicalizes the owner and case-insensitive RDATA names in place.
func Normalize(r dns.RR) error {
	var names [3]*string
	names[0] = &r.Header().Name
	fields := names[:1]
	switch x := r.(type) {
	case *dns.NS:
		fields = append(fields, &x.Ns)
	case *dns.MD:
		fields = append(fields, &x.Md)
	case *dns.MF:
		fields = append(fields, &x.Mf)
	case *dns.CNAME:
		fields = append(fields, &x.Target)
	case *dns.SOA:
		fields = append(fields, &x.Ns, &x.Mbox)
	case *dns.MB:
		fields = append(fields, &x.Mb)
	case *dns.MG:
		fields = append(fields, &x.Mg)
	case *dns.MR:
		fields = append(fields, &x.Mr)
	case *dns.PTR:
		fields = append(fields, &x.Ptr)
	case *dns.MINFO:
		fields = append(fields, &x.Rmail, &x.Email)
	case *dns.MX:
		fields = append(fields, &x.Mx)
	case *dns.RP:
		fields = append(fields, &x.Mbox, &x.Txt)
	case *dns.AFSDB:
		fields = append(fields, &x.Hostname)
	case *dns.RT:
		fields = append(fields, &x.Host)
	case *dns.RRSIG:
		fields = append(fields, &x.SignerName)
	case *dns.SIG:
		fields = append(fields, &x.SignerName)
	case *dns.PX:
		fields = append(fields, &x.Map822, &x.Mapx400)
	case *dns.NAPTR:
		fields = append(fields, &x.Replacement)
	case *dns.KX:
		fields = append(fields, &x.Exchanger)
	case *dns.SRV:
		fields = append(fields, &x.Target)
	case *dns.DNAME:
		fields = append(fields, &x.Target)
	}
	for _, field := range fields {
		name, err := dnsname.Canonical(*field)
		if err != nil {
			return err
		}
		*field = name
	}
	return nil
}

// Unique sorts records in DNSSEC order and collapses duplicates in place.
func Unique(records []Record) []Record {
	slices.SortFunc(records, func(a, b Record) int {
		if d := slices.CompareFunc(a.labels, b.labels, bytes.Compare); d != 0 {
			return d
		}
		if d := cmp.Compare(a.kind, b.kind); d != 0 {
			return d
		}
		return bytes.Compare(a.Data, b.Data)
	})
	return slices.CompactFunc(records, func(a, b Record) bool { return bytes.Equal(a.Wire, b.Wire) })
}

// SameIdentity compares the canonical owner, class, type and RDATA without TTL.
func (r Record) SameIdentity(other Record) bool {
	return bytes.Equal(r.Wire[:len(r.Wire)-len(r.Data)-6], other.Wire[:len(other.Wire)-len(other.Data)-6]) && bytes.Equal(r.Data, other.Data)
}
