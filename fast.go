package authdns

import (
	"bytes"
	"encoding/binary"

	"github.com/miekg/dns"
)

func (z *Zone) compileFast() error {
	if z.proofs != nil || !z.validUntil.IsZero() {
		return nil
	}
	z.fast = make(map[rrkey][]byte)
	for name, sets := range z.nodes {
		if z.cut(name) != "" {
			continue
		}
		if _, found := z.dname(name); found {
			continue
		}
		for _, typeID := range []uint16{dns.TypeA, dns.TypeAAAA} {
			key := rrkey{name: name, typeID: typeID}
			if len(sets[typeID]) == 0 || z.dynamic[key] != nil {
				continue
			}
			query := new(dns.Msg)
			query.SetQuestion(name, typeID)
			query.Id, query.RecursionDesired = 0, false
			reply := new(dns.Msg)
			reply.SetReply(query)
			reply.Authoritative, reply.Compress = true, true
			reply.Answer = sets[typeID]
			wire, err := reply.Pack()
			if err != nil {
				return err
			}
			if len(wire) <= dns.MinMsgSize {
				z.fast[key] = wire
			}
		}
	}
	return nil
}

// simpleQuestion accepts only uncompressed, ordinary ASCII names and no EDNS.
// Every other valid packet takes the mature codec path; this is not a second
// general DNS parser. dst lives on the caller's stack and no key is retained.
func simpleQuestion(packet []byte, dst *[255]byte) (int, uint16, bool) {
	if len(packet) < 17 || binary.BigEndian.Uint16(packet[2:4]) & ^uint16(0x0110) != 0 || binary.BigEndian.Uint16(packet[4:6]) != 1 || binary.BigEndian.Uint32(packet[6:10]) != 0 || binary.BigEndian.Uint16(packet[10:12]) != 0 {
		return 0, 0, false
	}
	n, offset := 0, 12
	for {
		if offset >= len(packet) {
			return 0, 0, false
		}
		length := int(packet[offset])
		offset++
		if length == 0 {
			if n == 0 {
				dst[0], n = '.', 1
			}
			break
		}
		if length > 63 || offset+length >= len(packet) || n+length+1 > len(dst) {
			return 0, 0, false
		}
		for _, char := range packet[offset : offset+length] {
			if char < 33 || char > 126 || char == '.' || char == '\\' {
				return 0, 0, false
			}
			if char >= 'A' && char <= 'Z' {
				char += 'a' - 'A'
			}
			dst[n] = char
			n++
		}
		dst[n] = '.'
		n++
		offset += length
	}
	if offset+4 != len(packet) || binary.BigEndian.Uint16(packet[offset+2:]) != dns.ClassINET {
		return 0, 0, false
	}
	return n, binary.BigEndian.Uint16(packet[offset:]), true
}

func fastReply(view *catalog, dst, packet []byte) ([]byte, bool) {
	var nameBuffer [255]byte
	length, typeID, ok := simpleQuestion(packet, &nameBuffer)
	if !ok || (typeID != dns.TypeA && typeID != dns.TypeAAAA) {
		return dst, false
	}
	name := nameBuffer[:length]
	zone := fastZone(view, name)
	if zone == nil {
		return dst, false
	}
	// Conversion at the map access is temporary and does not allocate, even
	// for the longest supported name. Returning a string from the parser
	// would force a heap allocation; an intermediate long string can too.
	template := zone.fast[rrkey{name: string(name), typeID: typeID}]
	if template == nil {
		return dst, false
	}
	start := len(dst)
	// append handles arbitrary overlap. Copy all request bytes before touching
	// the header, then append the answer (which only references the template).
	dst = append(dst, packet...)
	out := dst[start:]
	out[2] |= 0x84
	copy(out[6:8], template[6:8])
	dst = append(dst, template[len(packet):]...)
	return dst, true
}

func fastZone(view *catalog, name []byte) *Zone {
	// The fast parser accepts no escaped dots, so byte offsets are label
	// boundaries. DS parent-side selection is irrelevant to the A/AAAA path.
	for offset := 0; offset < len(name); {
		if zone := view.zones[string(name[offset:])]; zone != nil {
			return zone
		}
		dot := bytes.IndexByte(name[offset:], '.')
		if dot < 0 {
			return nil
		}
		offset += dot + 1
	}
	return view.zones["."]
}
