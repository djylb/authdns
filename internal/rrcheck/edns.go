package rrcheck

import (
	"encoding/binary"

	"github.com/miekg/dns"
)

// ValidSubnetWire checks option lengths before IP decoding pads or trims bytes.
// Skip names without following pointers. The DNS decoder validates the names.
func ValidSubnetWire(raw []byte) bool {
	if len(raw) < 12 || binary.BigEndian.Uint16(raw[10:]) == 0 {
		return true
	}
	offset := 12
	for section := 4; section <= 10; section += 2 {
		for range binary.BigEndian.Uint16(raw[section:]) {
			for {
				if offset >= len(raw) {
					return true
				}
				n := int(raw[offset])
				offset++
				if n == 0 {
					break
				}
				if n >= 192 {
					offset++
					break
				}
				if n > 63 {
					return true
				}
				offset += n
			}
			if section == 4 {
				offset += 4
				continue
			}
			if offset+10 > len(raw) {
				return true
			}
			kind := binary.BigEndian.Uint16(raw[offset:])
			n := int(binary.BigEndian.Uint16(raw[offset+8:]))
			offset += 10
			if offset+n > len(raw) {
				return kind != dns.TypeOPT
			}
			if section == 10 && kind == dns.TypeOPT && !validOptions(raw[offset:offset+n]) {
				return false
			}
			offset += n
		}
	}
	return offset == len(raw)
}

func validOptions(data []byte) bool {
	seen := false
	for len(data) > 0 {
		if len(data) < 4 {
			return false
		}
		code, n := binary.BigEndian.Uint16(data), int(binary.BigEndian.Uint16(data[2:]))
		data = data[4:]
		if n > len(data) {
			return false
		}
		if code == dns.EDNS0SUBNET {
			if seen || n < 4 {
				return false
			}
			seen = true
			family, bits := binary.BigEndian.Uint16(data), int(data[2])
			if family != 1 && family != 2 || family == 1 && bits > 32 || bits > 128 || n != 4+(bits+7)/8 || data[3] != 0 {
				return false
			}
			if bits%8 != 0 && data[n-1]<<(bits%8) != 0 {
				return false
			}
		}
		data = data[n:]
	}
	return true
}
