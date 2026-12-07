//go:build cgo

package endkem1024

/*
#cgo CFLAGS: -O2 -DNDEBUG -w
#include "bridge.h"
*/
import "C"

import (
	"bytes"
	"errors"
	"unsafe"

	"github.com/cloudflare/circl/kem"
)

const (
	Name             = "END-1024"
	PublicKeySize    = int(C.END1024_PUBLIC_KEY_SIZE)
	CiphertextSize   = int(C.END1024_CIPHERTEXT_SIZE)
	SharedKeySize    = int(C.END1024_SHARED_KEY_SIZE)
	PrivateKeySize   = int(C.END1024_PRIVATE_KEY_SIZE)
)

var (
	scheme = &end1024Scheme{}
	errType = errors.New("endkem1024: type mismatch")
)

func Available() bool { return true }
func Scheme() kem.Scheme { return scheme }

type end1024Scheme struct{}

func (*end1024Scheme) Name() string { return Name }
func (*end1024Scheme) PublicKeySize() int { return PublicKeySize }
func (*end1024Scheme) PrivateKeySize() int { return PrivateKeySize }
func (*end1024Scheme) CiphertextSize() int { return CiphertextSize }
func (*end1024Scheme) SharedKeySize() int { return SharedKeySize }
func (*end1024Scheme) SeedSize() int { return 0 }
func (*end1024Scheme) EncapsulationSeedSize() int { return 0 }

func (*end1024Scheme) GenerateKeyPair() (kem.PublicKey, kem.PrivateKey, error) {
	pk := make([]byte, PublicKeySize)
	sk := make([]byte, PrivateKeySize)
	if C.end1024_keypair(
		(*C.uint8_t)(unsafe.Pointer(&pk[0])),
		(*C.uint8_t)(unsafe.Pointer(&sk[0])),
	) != 0 {
		return nil, nil, errors.New("endkem1024: key generation failed")
	}
	pub := &publicKey{data: pk}
	return pub, &privateKey{data: sk, pub: pub}, nil
}

func (*end1024Scheme) Encapsulate(pk kem.PublicKey) ([]byte, []byte, error) {
	p, ok := pk.(*publicKey)
	if !ok || len(p.data) != PublicKeySize {
		return nil, nil, errType
	}
	ct := make([]byte, CiphertextSize)
	ss := make([]byte, SharedKeySize)
	if C.end1024_encaps(
		(*C.uint8_t)(unsafe.Pointer(&ct[0])),
		(*C.uint8_t)(unsafe.Pointer(&ss[0])),
		(*C.uint8_t)(unsafe.Pointer(&p.data[0])),
	) != 0 {
		return nil, nil, errors.New("endkem1024: encapsulation failed")
	}
	return ct, ss, nil
}

func (*end1024Scheme) Decapsulate(sk kem.PrivateKey, ct []byte) ([]byte, error) {
	s, ok := sk.(*privateKey)
	if !ok || len(s.data) != PrivateKeySize || len(ct) != CiphertextSize {
		return nil, errType
	}
	ss := make([]byte, SharedKeySize)
	if C.end1024_decaps(
		(*C.uint8_t)(unsafe.Pointer(&ss[0])),
		(*C.uint8_t)(unsafe.Pointer(&ct[0])),
		(*C.uint8_t)(unsafe.Pointer(&s.data[0])),
	) != 0 {
		return nil, errors.New("endkem1024: decapsulation failed")
	}
	return ss, nil
}

func (*end1024Scheme) UnmarshalBinaryPublicKey(b []byte) (kem.PublicKey, error) {
	if len(b) != PublicKeySize {
		return nil, kem.ErrPubKeySize
	}
	return &publicKey{data: append([]byte(nil), b...)}, nil
}

func (*end1024Scheme) UnmarshalBinaryPrivateKey(b []byte) (kem.PrivateKey, error) {
	if len(b) != PrivateKeySize {
		return nil, kem.ErrPrivKeySize
	}
	data := append([]byte(nil), b...)
	pub := &publicKey{data: append([]byte(nil), data[:PublicKeySize]...)}
	return &privateKey{data: data, pub: pub}, nil
}

func (*end1024Scheme) DeriveKeyPair([]byte) (kem.PublicKey, kem.PrivateKey) {
	panic("endkem1024: deterministic key derivation is not supported")
}

func (*end1024Scheme) EncapsulateDeterministically(kem.PublicKey, []byte) ([]byte, []byte, error) {
	return nil, nil, errors.New("endkem1024: deterministic encapsulation is not supported")
}

type publicKey struct { data []byte }

func (k *publicKey) Scheme() kem.Scheme { return scheme }
func (k *publicKey) MarshalBinary() ([]byte, error) { return append([]byte(nil), k.data...), nil }
func (k *publicKey) Equal(other kem.PublicKey) bool {
	o, ok := other.(*publicKey)
	return ok && bytes.Equal(k.data, o.data)
}

type privateKey struct {
	data []byte
	pub  *publicKey
}

func (k *privateKey) Scheme() kem.Scheme { return scheme }
func (k *privateKey) MarshalBinary() ([]byte, error) { return append([]byte(nil), k.data...), nil }
func (k *privateKey) Equal(other kem.PrivateKey) bool {
	o, ok := other.(*privateKey)
	return ok && bytes.Equal(k.data, o.data)
}
func (k *privateKey) Public() kem.PublicKey { return k.pub }
