//go:build !cgo

package endkem1024

import "github.com/cloudflare/circl/kem"

const (
	Name           = "END-1024"
	PublicKeySize  = 1027
	CiphertextSize = 832
	SharedKeySize  = 32
	PrivateKeySize = 8195
)

func Available() bool { return false }
func Scheme() kem.Scheme { return nil }
