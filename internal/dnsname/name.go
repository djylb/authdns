// Package dnsname shares presentation-format DNS name normalization.
package dnsname

import (
	"fmt"

	"github.com/miekg/dns"
)

type invalidNameError string

func (e invalidNameError) Error() string { return string(e) }

const errInvalid invalidNameError = "dnsname: invalid name"

// Canonical returns an absolute presentation-format name with ASCII letters
// lowercased inside the decoded labels. Equivalent escaped octets compare
// equal. Empty names and wire names longer than 255 octets are rejected.
// The function does not apply IDNA to user-facing Unicode names.
func Canonical(name string) (string, error) {
	if name == "" {
		return "", errInvalid
	}
	if simpleAbsolute(name) {
		return name, nil
	}
	var wire [256]byte
	end, err := dns.PackDomainName(dns.Fqdn(name), wire[:], 0, nil, false)
	if err != nil {
		return "", fmt.Errorf("%w: %w", errInvalid, err)
	}
	if end > 255 {
		return "", errInvalid
	}
	for off := 0; off < end; {
		length := int(wire[off])
		off++
		for next := off + length; off < next; off++ {
			if wire[off] >= 'A' && wire[off] <= 'Z' {
				wire[off] += 'a' - 'A'
			}
		}
	}
	canonical, _, err := dns.UnpackDomainName(wire[:end], 0)
	if err != nil {
		return "", fmt.Errorf("%w: %w", errInvalid, err)
	}
	return canonical, nil
}

// Parent returns the parent of an absolute presentation-format name. The
// input should already be canonical. The root and empty names have no parent.
// NextLabel respects escaped dots without splitting labels or allocating.
func Parent(name string) string {
	if name == "." || name == "" {
		return ""
	}
	index, end := dns.NextLabel(name, 0)
	if end {
		return "."
	}
	return name[index:]
}

// simpleAbsolute recognizes names already in canonical form. Every escape,
// uppercase letter or other presentation character goes through the codec.
func simpleAbsolute(name string) bool {
	if len(name) < 2 || len(name) > 254 || name[len(name)-1] != '.' {
		return false
	}
	start := 0
	for i := range len(name) {
		c := name[i]
		switch {
		case c == '.':
			if i == start || i-start > 63 {
				return false
			}
			start = i + 1
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_', c == '*':
		default:
			return false
		}
	}
	return true
}
