// Package tsig describes the shared secrets that authenticate queries, updates,
// transfers and notifications (RFC 8945).
package tsig

// Key is one shared secret, pinned to one algorithm. A message that names the
// key with another algorithm is rejected with BADKEY.
type Key struct {
	// Name is the key name both peers configured. Equivalent spellings match.
	Name string
	// Algorithm is a dns.HmacSHA* name. The zero value selects HMAC-SHA256.
	// Choose HMAC-SHA1 only for a peer that offers nothing better.
	Algorithm string
	// Secret is the base64-encoded shared secret.
	Secret string
	// AllowShort accepts a secret of fewer than 32 octets. Set it only when
	// the peer dictates the secret.
	AllowShort bool
}
