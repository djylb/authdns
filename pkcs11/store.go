// Package pkcs11 binds DNSSEC key references to opaque token handles.
// Build with cgo to use Open with a native Cryptoki module.
// Open is not available on Windows: the Cryptoki binding does not build there.
package pkcs11

import (
	"context"
	"crypto"
	"io"

	"github.com/djylb/authdns/dnssec"
)

// Store implements dnssec.KeyStore. Stop signers before closing the token.
type Store struct{ token token }

// token gives access to the key pairs that a Store opens.
type token interface {
	io.Closer
	find(label string) (crypto.Signer, error)
}

// Close releases the PKCS#11 sessions.
func (s *Store) Close() error { return s.token.Close() }

// OpenSigner requires a unique token key pair identified by CKA_LABEL.
// Only the crypto.Signer methods are exposed, including for RSA tokens.
func (s *Store) OpenSigner(ctx context.Context, ref string) (crypto.Signer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if ref == "" || s == nil || s.token == nil {
		return nil, dnssec.ErrKey
	}
	k, err := s.token.find(ref)
	if err != nil {
		return nil, err
	}
	if k == nil {
		return nil, dnssec.ErrKey
	}
	return handle{key: k}, nil
}

type handle struct{ key crypto.Signer }

func (h handle) Public() crypto.PublicKey { return h.key.Public() }
func (h handle) Sign(r io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return h.key.Sign(r, msg, opts)
}
