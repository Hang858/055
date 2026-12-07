//go:build cgo

package endkem1024

import (
	"bytes"
	"testing"
)

func TestSchemeSizes(t *testing.T) {
	s := Scheme()
	if s.Name() != "END-1024" || s.PublicKeySize() != 1027 || s.PrivateKeySize() != 8195 ||
		s.CiphertextSize() != 832 || s.SharedKeySize() != 32 {
		t.Fatalf("unexpected scheme parameters: %s %d %d %d %d",
			s.Name(), s.PublicKeySize(), s.PrivateKeySize(), s.CiphertextSize(), s.SharedKeySize())
	}
}

func TestRoundTrip(t *testing.T) {
	s := Scheme()
	pk, sk, err := s.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	ct, ss1, err := s.Encapsulate(pk)
	if err != nil {
		t.Fatal(err)
	}
	if len(ct) != s.CiphertextSize() || len(ss1) != s.SharedKeySize() {
		t.Fatalf("bad encapsulation sizes: %d %d", len(ct), len(ss1))
	}
	ss2, err := s.Decapsulate(sk, ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ss1, ss2) {
		t.Fatal("shared secrets differ")
	}

	pb, err := pk.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	sb, err := sk.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if len(pb) != s.PublicKeySize() || len(sb) != s.PrivateKeySize() {
		t.Fatalf("bad marshaled sizes: %d %d", len(pb), len(sb))
	}
	pk2, err := s.UnmarshalBinaryPublicKey(pb)
	if err != nil {
		t.Fatal(err)
	}
	sk2, err := s.UnmarshalBinaryPrivateKey(sb)
	if err != nil {
		t.Fatal(err)
	}
	ct2, ss3, err := s.Encapsulate(pk2)
	if err != nil {
		t.Fatal(err)
	}
	ss4, err := s.Decapsulate(sk2, ct2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ss3, ss4) {
		t.Fatal("shared secrets differ after unmarshal")
	}
	if !pk.Equal(pk2) || !sk.Equal(sk2) {
		t.Fatal("key equality failed")
	}
	if !sk.Public().Equal(pk) {
		t.Fatal("private key public component mismatch")
	}
}

func TestRepeatedRoundTrip(t *testing.T) {
	s := Scheme()
	pk, sk, err := s.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200; i++ {
		ct, ss1, err := s.Encapsulate(pk)
		if err != nil {
			t.Fatalf("encapsulate %d: %v", i, err)
		}
		ss2, err := s.Decapsulate(sk, ct)
		if err != nil {
			t.Fatalf("decapsulate %d: %v", i, err)
		}
		if !bytes.Equal(ss1, ss2) {
			t.Fatalf("shared secret mismatch at iteration %d", i)
		}
	}
}
