//go:build !cgo

package tls

import "github.com/cloudflare/circl/kem"

// newSM2END1024Scheme is unavailable in pure-Go cross builds. The group is
// only registered by the cgo-enabled Linux build.
func newSM2END1024Scheme() kem.Scheme { return nil }
