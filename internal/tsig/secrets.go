// Package tsig validates shared DNS authentication settings.
package tsig

import (
	"encoding/base64"
	"errors"

	"github.com/djylb/authdns/internal/dnsname"
	"github.com/miekg/dns"
)

// Secrets canonicalizes keys and validates encoded secret lengths.
func Secrets(input map[string]string) (map[string]string, error) {
	secrets := make(map[string]string, len(input))
	for key, secret := range input {
		var err error
		key, err = dnsname.Canonical(key)
		if err != nil {
			return nil, errors.New("TSIG key name")
		}
		bytes, err := base64.StdEncoding.DecodeString(secret)
		if err != nil || len(bytes) < 32 {
			return nil, errors.New("TSIG key length or encoding")
		}
		if _, exists := secrets[key]; exists {
			return nil, errors.New("duplicate canonical key name")
		}
		secrets[key] = secret
	}
	return secrets, nil
}

// Algorithm pins a single algorithm per endpoint. SHA-1 requires explicit opt-in.
func Algorithm(name string) (string, error) {
	if name == "" {
		return dns.HmacSHA256, nil
	}
	name = dns.CanonicalName(name)
	switch name {
	case dns.HmacSHA224, dns.HmacSHA256, dns.HmacSHA384, dns.HmacSHA512, dns.HmacSHA1:
		return name, nil
	default:
		return "", errors.New("unsupported TSIG algorithm")
	}
}
