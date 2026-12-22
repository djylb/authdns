package transfer

import (
	"fmt"
	"slices"

	"github.com/djylb/authdns/internal/canonical"
	"github.com/miekg/dns"
)

// ErrSerialConflict means a full transfer changed the zone without
// advancing its SOA serial.
const ErrSerialConflict transferError = "transfer: different content at the same serial"

// Reconcile compares a complete transfer with s while its SOA lease holds.
// It returns the newer image, or s itself for identical content in any order.
// Equal serials with different content return ErrSerialConflict. Older and
// unordered serials return ErrSerial.
func (s *Snapshot) Reconcile(image *Snapshot) (*Snapshot, error) {
	if s == nil || s.soa == nil || image == nil || image.soa == nil || s.origin != image.origin {
		return nil, ErrSnapshot
	}
	if err := s.checkSerial(image.Serial()); err != nil {
		return nil, err
	}
	if image.Serial() != s.Serial() {
		return image, nil
	}
	// NewSnapshot has already canonicalized and deduplicated the wire keys.
	if image.soaWire != s.soaWire || len(image.keys) != len(s.keys) {
		return nil, ErrSerialConflict
	}
	if !slices.Equal(image.keys, s.keys) {
		keys := make(map[string]struct{}, len(s.keys))
		for _, key := range s.keys {
			keys[key] = struct{}{}
		}
		for _, key := range image.keys {
			if _, ok := keys[key]; !ok {
				return nil, ErrSerialConflict
			}
		}
	}
	return s, nil
}

func (s *Snapshot) checkSerial(serial uint32) error {
	if serial != s.Serial() && !SerialAfter(serial, s.Serial()) {
		return ErrSerial
	}
	return nil
}

// A transfer may split a delta across any number of DNS messages. Only a
// complete RFC 1995 sequence or a complete full image can escape this builder.
type incoming struct {
	origin      string
	base        *Snapshot
	limits      FetchLimits
	records     []dns.RR
	wireBytes   int64
	recordBytes int64
	target      *dns.SOA
	incremental bool
	targetSeen  bool
}

func (in *incoming) receive(answer []dns.RR, wireBytes int) (*Snapshot, error) {
	in.wireBytes += int64(wireBytes)
	if in.wireBytes > in.limits.Bytes {
		return nil, exceeded("bytes")
	}
	if len(answer) > in.limits.Records-len(in.records) {
		return nil, exceeded("records")
	}
	for i, rr := range answer {
		in.recordBytes += int64(dns.Len(rr))
		if in.recordBytes > in.limits.Bytes {
			return nil, exceeded("bytes")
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
			if in.base != nil {
				if err := in.base.checkSerial(soa.Serial); err != nil {
					return nil, err
				}
				// RFC 1995 section 2 confirms the current version with one
				// SOA. A longer reply must supply a complete image.
				if soa.Serial == in.base.Serial() && len(answer) == 1 {
					if !equalSOA(soa, in.base.soa) {
						return nil, ErrBase
					}
					return in.base, nil
				}
			}
			continue
		case 2:
			in.incremental = in.base != nil && isSOA
			if in.incremental && in.target.Serial == in.base.Serial() {
				return nil, ErrResponse
			}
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
			image, err := importedSnapshot(in.origin, in.records)
			if err != nil || in.base == nil {
				return image, err
			}
			return in.base.Reconcile(image)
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
					return nil, fmt.Errorf("%w: unordered changes", ErrResponse)
				}
				current = soa
			} else if !equalSOA(soa, current) {
				return nil, ErrBase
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
			return nil, ErrBase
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
		return nil, exceeded("records")
	}
	snapshot, err := NewSnapshot(in.origin, records)
	if err != nil {
		return nil, err
	}
	if snapshot.bytes > in.limits.Bytes {
		return nil, exceeded("bytes")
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
