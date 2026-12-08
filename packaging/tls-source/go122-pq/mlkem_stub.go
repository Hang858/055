package pq

import (
	"encoding/asn1"
	"fmt"
)

// Go 1.22 does not provide crypto/mlkem, so this build has no Go-side KEM
// backend: ML-KEM hybrid groups use the vendored CIRCL implementation.  The
// type and helpers below keep the registry code compiling; END-1024 is served
// by the C registry.

type goKEMBackend struct {
	name    string
	version string
	oid     asn1.ObjectIdentifier
	level   int
}

func (b *goKEMBackend) publicKeySize() int       { return 0 }
func (b *goKEMBackend) privateKeySize() int      { return 0 }
func (b *goKEMBackend) ciphertextSize() int      { return 0 }
func (b *goKEMBackend) sharedSecretSize() int    { return 0 }

func (b *goKEMBackend) generateKey() (pk, sk []byte, err error) {
	return nil, nil, fmt.Errorf("%w: Go KEM backend disabled in this build", ErrNotImplemented)
}

func (b *goKEMBackend) derivePublic(sk []byte) ([]byte, error) {
	return nil, fmt.Errorf("%w: Go KEM backend disabled in this build", ErrNotImplemented)
}

func (b *goKEMBackend) encapsulate(pk []byte) (ct, ss []byte, err error) {
	return nil, nil, fmt.Errorf("%w: Go KEM backend disabled in this build", ErrNotImplemented)
}

func (b *goKEMBackend) decapsulate(sk, ct []byte) ([]byte, error) {
	return nil, fmt.Errorf("%w: Go KEM backend disabled in this build", ErrNotImplemented)
}

var goKEMAlgorithms []*goKEMBackend

func lookupGoKEM(name string) *Algorithm { return nil }

func allGoKEM() []*Algorithm { return nil }
