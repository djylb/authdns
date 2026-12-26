//go:build cgo

package pkcs11

// crypto11 stays at v1 for now: the binding behind v2 does not build on Windows.

import (
	"crypto"

	"github.com/djylb/authdns/dnssec"
	"github.com/eclipse-keypont/crypto11"
)

// Open starts a token session pool. Supply the library path, token selector
// and authentication via crypto11.Config. No private key material is read.
func Open(config crypto11.Config) (*Store, error) {
	sessions, err := crypto11.Configure(&config)
	if err != nil {
		return nil, err
	}
	return &Store{token: native{sessions}}, nil
}

// native is a token behind a Cryptoki module.
type native struct{ *crypto11.Context }

func (n native) find(label string) (crypto.Signer, error) {
	keys, err := n.FindKeyPairs(nil, []byte(label))
	if err != nil {
		return nil, err
	}
	if len(keys) != 1 {
		return nil, dnssec.ErrKey
	}
	return keys[0], nil
}
