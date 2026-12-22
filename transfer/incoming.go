package transfer

import (
	"fmt"
	"slices"

	"github.com/djylb/authdns/internal/canonical"
	"github.com/miekg/dns"
)

// A transfer may split a delta across any number of DNS messages. Only a
// complete RFC 1995 sequence or a complete full image can escape this builder.
type incoming struct {
	origin      string
	base        *Snapshot
	limits      Limits
	records     []dns.RR
	wireBytes   int64
	recordBytes int64
	target      *dns.SOA
	incremental bool
	targetSeen  bool
}

func (in *incoming) receive(answer []dns.RR, wireBytes int) (*Snapshot, error) {
	in.wireBytes += int64(wireBytes)
	if in.limits.MessageBytes > 0 && wireBytes > in.limits.MessageBytes || in.wireBytes > in.limits.Bytes || len(answer) > in.limits.Records-len(in.records) {
		return nil, ErrLimit
	}
	for i, rr := range answer {
		in.recordBytes += int64(dns.Len(rr))
		if in.recordBytes > in.limits.Bytes {
			return nil, ErrLimit
		}
		soa, isSOA := rr.(*dns.SOA)
		if isSOA && (soa.Hdr.Class != dns.ClassINET || !sameName(soa.Hdr.Name, in.origin)) {
			return nil, ErrResponse
		}
		in.records = append(in.records, rr)
		switch len(in.records) {
		case 1:
			if !isSOA {
				return nil, ErrResponse
			}
			in.target = soa
			if in.base != nil && !SerialAfter(soa.Serial, in.base.Serial()) {
				if soa.Serial != in.base.Serial() {
					return nil, ErrSerial
				}
				if len(answer) != 1 || !equalSOA(soa, in.base.soa) {
					return nil, ErrResponse
				}
				return in.base, nil
			}
			continue
		case 2:
			in.incremental = in.base != nil && isSOA
		}
		if !isSOA {
			continue
		}
		if in.incremental {
			if soa.Serial != in.target.Serial {
				continue
			}
			// The new SOA of the last delta precedes its additions. A second
			// copy of that SOA terminates the response.
			if !in.targetSeen {
				in.targetSeen = true
				continue
			}
		}
		if i != len(answer)-1 || !equalSOA(soa, in.target) {
			return nil, ErrResponse
		}
		if !in.incremental {
			return importedSnapshot(in.origin, in.records)
		}
		return in.apply()
	}
	return nil, nil
}

func equalSOA(a, b *dns.SOA) bool {
	return a.Hdr.Ttl == b.Hdr.Ttl && dns.IsDuplicate(a, b)
}

// apply edits an isolated index. Keep unchanged records in their original
// order and append additions in transfer order so exports are reproducible.
func (in *incoming) apply() (*Snapshot, error) {
	records := make([]dns.RR, 1, len(in.base.body)+1)
	records[0] = in.target
	index := make(map[string]int, len(in.base.body))
	for i, rr := range in.base.body {
		index[in.base.keys[i]] = len(records)
		records = append(records, rr)
	}
	current := in.base.soa
	deleting := false
	for _, rr := range in.records[1 : len(in.records)-1] {
		if soa, ok := rr.(*dns.SOA); ok {
			if deleting {
				if !SerialAfter(soa.Serial, current.Serial) ||
					soa.Serial != in.target.Serial && !SerialAfter(in.target.Serial, soa.Serial) {
					return nil, ErrSerial
				}
				current = soa
			} else if !equalSOA(soa, current) {
				return nil, fmt.Errorf("%w: IXFR base SOA mismatch", ErrResponse)
			}
			deleting = !deleting
			continue
		}
		if rr.Header().Class != dns.ClassINET || !dns.IsSubDomain(in.origin, rr.Header().Name) {
			return nil, ErrResponse
		}
		key, err := recordKey(rr)
		if err != nil {
			return nil, err
		}
		position, exists := index[key]
		if deleting != exists {
			return nil, fmt.Errorf("%w: IXFR record conflicts with base", ErrResponse)
		}
		if deleting {
			records[position] = nil
			delete(index, key)
		} else {
			index[key] = len(records)
			records = append(records, rr)
		}
	}
	if deleting || !equalSOA(current, in.target) {
		return nil, ErrResponse
	}
	records = slices.DeleteFunc(records, func(rr dns.RR) bool { return rr == nil })
	if len(records) > in.limits.Records {
		return nil, ErrLimit
	}
	snapshot, err := NewSnapshot(in.origin, records)
	if err != nil {
		return nil, err
	}
	if snapshot.bytes > in.limits.Bytes {
		return nil, ErrLimit
	}
	return snapshot, nil
}

// Use uncompressed wire data so textual variations such as hexadecimal case
// do not turn a deletion into a missing record. PackRR writes the RR header.
func recordKey(rr dns.RR) (string, error) {
	owned := dns.Copy(rr)
	if canonical.Normalize(owned) != nil {
		return "", ErrResponse
	}
	wire := make([]byte, dns.Len(owned))
	end, err := dns.PackRR(owned, wire, 0, nil, false)
	if err != nil {
		return "", err
	}
	return string(wire[:end]), nil
}
