package dnsname

import (
	"errors"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestCanonical(t *testing.T) {
	for _, test := range []struct{ input, want string }{
		{".", "."},
		{"relative", "relative."},
		{"WWW.Example.TEST.", "www.example.test."},
		{`\087WW.\069xample.\084est.`, "www.example.test."},
		{`left\.RIGHT.example.`, `left\.right.example.`},
		{`left\046RIGHT.example.`, `left\.right.example.`},
		{`slash\092NAME.example.`, `slash\\name.example.`},
		{`\000.A.example.`, `\000.a.example.`},
		{"*ordinary.Example.", "*ordinary.example."},
	} {
		actual, err := Canonical(test.input)
		if err != nil || actual != test.want {
			t.Fatalf("Canonical(%q)=%q,%v; want %q", test.input, actual, err, test.want)
		}
		second, err := Canonical(actual)
		if err != nil || second != actual {
			t.Fatalf("canonical name is not stable: %q -> %q (%v)", actual, second, err)
		}
	}
}

func TestCanonicalMaximumAndInvalidNames(t *testing.T) {
	maximum := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." +
		strings.Repeat("c", 63) + "." + strings.Repeat("d", 48) + ".example.test."
	actual, err := Canonical(strings.ToUpper(maximum))
	if err != nil || actual != maximum {
		t.Fatalf("maximum name: %q %v", actual, err)
	}
	var wire [256]byte
	if length, packErr := dns.PackDomainName(actual, wire[:], 0, nil, false); packErr != nil || length != 255 {
		t.Fatalf("maximum fixture wire length=%d: %v", length, packErr)
	}
	tooLong := strings.Replace(maximum, strings.Repeat("d", 48), strings.Repeat("d", 49), 1)
	for _, invalid := range []string{"", ".leading.", "empty..label.", strings.Repeat("a", 64) + ".", tooLong} {
		if _, invalidErr := Canonical(invalid); !errors.Is(invalidErr, errInvalid) {
			t.Fatalf("invalid name %q: %v", invalid, invalidErr)
		}
	}
}

func TestParent(t *testing.T) {
	for _, test := range []struct{ input, want string }{
		{"", ""}, {".", ""}, {"example.", "."}, {"www.example.test.", "example.test."},
		{`x.left\.right.example.`, `left\.right.example.`},
		{`left\.right.example.`, "example."},
	} {
		if actual := Parent(test.input); actual != test.want {
			t.Fatalf("Parent(%q)=%q; want %q", test.input, actual, test.want)
		}
	}
}
