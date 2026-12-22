//go:build cgo

package pkcs11

import (
	"crypto"

	"github.com/djylb/authdns/dnssec"
	"github.com/eclipse-keypont/crypto11"
)

// Open starts a token session pool. Supply the library path, token selector
// and authentication via crypto11.Config. No private key material is read.
func Open(config crypto11.Config) (*Store, error) {
	token, err := crypto11.Configure(&config)
	if err != nil {
		return nil, err
	}
	return bind(token), nil
}

func bind(token *crypto11.Context) *Store {
	return &Store{close: token.Close, find: func(label string) (crypto.Signer, error) {
		keys, err := token.FindKeyPairs(nil, []byte(label))
		if err != nil {
			return nil, err
		}
		if len(keys) != 1 {
			return nil, dnssec.ErrKey
		}
		return keys[0], nil
	}}
}
