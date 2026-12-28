// Package transaction authenticates and signs complete DNS transactions.
package transaction

import (
	"encoding/base64"
	"errors"

	"github.com/djylb/authdns/internal/dnsname"
	"github.com/djylb/authdns/tsig"
	"github.com/miekg/dns"
)

const minimumSecret = 32

// Credential is a validated secret with its pinned canonical algorithm. The
// zero value belongs to an unsigned transaction.
type Credential struct {
	Algorithm string
	Secret    string
}

// MACSize returns the number of octets a signature adds, zero when unsigned.
func (c Credential) MACSize() int { return Size(c.Algorithm) }

// Keyring is an immutable index of credentials by canonical key name.
type Keyring map[string]Credential

// Source permits transaction checks without exposing the policy's map or secrets.
type Source struct {
	lookup func(string) (Credential, bool)
}

// Source pins this keyring for a request.
func (k Keyring) Source() Source {
	return Source{lookup: func(name string) (Credential, bool) {
		c, ok := k[name]
		return c, ok
	}}
}

// NewKeyring validates and indexes keys.
func NewKeyring(keys []tsig.Key) (Keyring, error) {
	ring := make(Keyring, len(keys))
	for _, key := range keys {
		name, err := dnsname.Canonical(key.Name)
		if err != nil {
			return nil, errors.New("TSIG key name")
		}
		secret, err := base64.StdEncoding.DecodeString(key.Secret)
		if err != nil || len(secret) == 0 || len(secret) < minimumSecret && !key.AllowShort {
			return nil, errors.New("TSIG key length or encoding")
		}
		if _, exists := ring[name]; exists {
			return nil, errors.New("duplicate canonical key name")
		}
		algorithm := dns.HmacSHA256
		if key.Algorithm != "" {
			algorithm = dns.CanonicalName(key.Algorithm)
		}
		if Size(algorithm) == 0 {
			return nil, errors.New("unsupported TSIG algorithm")
		}
		ring[name] = Credential{Algorithm: algorithm, Secret: key.Secret}
	}
	return ring, nil
}
