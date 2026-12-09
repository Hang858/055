//go:build !cgo

package pq

import "errors"

// Minimal pure-Go definitions so crypto/tls can be cross-compiled with
// CGO_ENABLED=0. The C-backed registry is unavailable in that build.
var ErrNotImplemented = errors.New("pqc: C registry unavailable in pure-Go build")

type Algorithm struct{}

func Lookup(name string) (*Algorithm, error) { return nil, ErrNotImplemented }
