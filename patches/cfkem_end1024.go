//go:build cgo

package tls

// SM2 + END-1024 hybrid KEM for the private-use TLS group SM2END1024.
//
// The group concatenates an SM2 KEM share and an END-1024 KEM share in the
// same way as the existing SM2MLKEM512/1024 groups. END-1024 is read from the
// cgo-backed crypto/pq registry installed by packaging/tls-source/enable-end1024.sh.

import (
	"bytes"
	"crypto/pq"
	"fmt"

	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/hybrid"
)

type end1024Scheme struct {
	alg *pq.Algorithm
}

func newSM2END1024Scheme() kem.Scheme {
	a, err := pq.Lookup("END-1024")
	if err != nil || !a.Available() || a.Kind() != pq.KindKEM {
		return nil
	}
	return hybrid.NewHybridScheme("SM2END1024", hybrid.SM2KEM(), &end1024Scheme{alg: a})
}

func (s *end1024Scheme) Name() string               { return "END-1024" }
func (s *end1024Scheme) PublicKeySize() int         { return s.alg.PublicKeySize() }
func (s *end1024Scheme) PrivateKeySize() int        { return s.alg.PrivateKeySize() }
func (s *end1024Scheme) CiphertextSize() int        { return s.alg.CiphertextSize() }
func (s *end1024Scheme) SharedKeySize() int         { return s.alg.SharedSecretSize() }
func (s *end1024Scheme) SeedSize() int              { return 32 }
func (s *end1024Scheme) EncapsulationSeedSize() int { return 32 }

func (s *end1024Scheme) GenerateKeyPair() (kem.PublicKey, kem.PrivateKey, error) {
	kp, err := s.alg.GenerateKey()
	if err != nil {
		return nil, nil, err
	}
	pub := &end1024PublicKey{scheme: s, key: kp.Public}
	return pub, &end1024PrivateKey{scheme: s, key: kp.Private, pub: pub}, nil
}

func (s *end1024Scheme) DeriveKeyPair(seed []byte) (kem.PublicKey, kem.PrivateKey) {
	if len(seed) != s.SeedSize() {
		panic(kem.ErrSeedSize)
	}
	pk, sk, err := s.GenerateKeyPair()
	if err != nil {
		panic(err)
	}
	return pk, sk
}

func (s *end1024Scheme) Encapsulate(pk kem.PublicKey) (ct, ss []byte, err error) {
	p, ok := pk.(*end1024PublicKey)
	if !ok {
		return nil, nil, kem.ErrTypeMismatch
	}
	return s.alg.Encapsulate(p.key)
}

func (s *end1024Scheme) EncapsulateDeterministically(pk kem.PublicKey, seed []byte) (ct, ss []byte, err error) {
	if len(seed) != s.EncapsulationSeedSize() {
		return nil, nil, kem.ErrSeedSize
	}
	return s.Encapsulate(pk)
}

func (s *end1024Scheme) Decapsulate(sk kem.PrivateKey, ct []byte) ([]byte, error) {
	k, ok := sk.(*end1024PrivateKey)
	if !ok {
		return nil, kem.ErrTypeMismatch
	}
	return s.alg.Decapsulate(k.key, ct)
}

func (s *end1024Scheme) UnmarshalBinaryPublicKey(buf []byte) (kem.PublicKey, error) {
	key, err := s.alg.ParsePublicKey(buf)
	if err != nil {
		return nil, err
	}
	return &end1024PublicKey{scheme: s, key: key}, nil
}

func (s *end1024Scheme) UnmarshalBinaryPrivateKey(buf []byte) (kem.PrivateKey, error) {
	key, err := s.alg.ParsePrivateKey(buf)
	if err != nil {
		return nil, err
	}
	pubKey, err := s.alg.DerivePublic(key)
	if err != nil {
		return nil, fmt.Errorf("END-1024 derive public key: %w", err)
	}
	return &end1024PrivateKey{
		scheme: s,
		key:    key,
		pub:    &end1024PublicKey{scheme: s, key: pubKey},
	}, nil
}

type end1024PublicKey struct {
	scheme *end1024Scheme
	key    *pq.PublicKey
}

func (k *end1024PublicKey) Scheme() kem.Scheme             { return k.scheme }
func (k *end1024PublicKey) MarshalBinary() ([]byte, error) { return append([]byte(nil), k.key.Raw...), nil }
func (k *end1024PublicKey) Equal(other kem.PublicKey) bool {
	o, ok := other.(*end1024PublicKey)
	return ok && bytes.Equal(k.key.Raw, o.key.Raw)
}

type end1024PrivateKey struct {
	scheme *end1024Scheme
	key    *pq.PrivateKey
	pub    *end1024PublicKey
}

func (k *end1024PrivateKey) Scheme() kem.Scheme             { return k.scheme }
func (k *end1024PrivateKey) MarshalBinary() ([]byte, error) { return append([]byte(nil), k.key.Raw...), nil }
func (k *end1024PrivateKey) Public() kem.PublicKey          { return k.pub }
func (k *end1024PrivateKey) Equal(other kem.PrivateKey) bool {
	o, ok := other.(*end1024PrivateKey)
	return ok && bytes.Equal(k.key.Raw, o.key.Raw)
}

var _ kem.Scheme = (*end1024Scheme)(nil)
var _ kem.PublicKey = (*end1024PublicKey)(nil)
var _ kem.PrivateKey = (*end1024PrivateKey)(nil)
