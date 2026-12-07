package pqc

import (
	"bytes"
	"testing"
)

// TestEND1024RepeatedRoundTrip exercises many encapsulations with one key.
// END-1024's decoder compares squared norms; storing those norms in int16_t
// overflows and makes roughly 5% of valid ciphertexts decrypt incorrectly.
// This test is the regression guard for that overflow.
func TestEND1024RepeatedRoundTrip(t *testing.T) {
	alg, err := Lookup("END-1024")
	if err != nil {
		t.Fatal(err)
	}
	if !alg.Available() {
		t.Fatal("END-1024 is not linked")
	}
	kp, err := alg.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 500; i++ {
		ct, ss1, err := alg.Encapsulate(kp.Public)
		if err != nil {
			t.Fatalf("encapsulate %d: %v", i, err)
		}
		ss2, err := alg.Decapsulate(kp.Private, ct)
		if err != nil {
			t.Fatalf("decapsulate %d: %v", i, err)
		}
		if !bytes.Equal(ss1, ss2) {
			t.Fatalf("shared secret mismatch at iteration %d", i)
		}
	}
}
