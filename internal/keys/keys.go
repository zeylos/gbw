// Package keys holds the 64-byte symmetric keys and the unlocked vault key chain.
package keys

import (
	"errors"
	"fmt"

	"github.com/zeylos/gbw/internal/locked"
)

// Len is the size of a key pair: 32 bytes for AES and 32 bytes for HMAC.
const Len = 64

// ErrKeyLength means that a key buffer does not have 64 bytes.
var ErrKeyLength = errors.New("key must have 64 bytes")

// Keys wraps a locked 64-byte buffer. It implements cipherstring.SymmetricKey.
// The creator of a Keys value owns it and must call Destroy.
type Keys struct {
	buf *locked.Buffer
}

// NewKeys takes ownership of buf. On error the caller keeps the ownership.
func NewKeys(buf *locked.Buffer) (Keys, error) {
	if buf == nil || buf.Len() != Len {
		n := 0
		if buf != nil {
			n = buf.Len()
		}
		return Keys{}, fmt.Errorf("%w, found %d", ErrKeyLength, n)
	}
	return Keys{buf: buf}, nil
}

// With calls fn with the AES key and the HMAC key. The slices are valid
// only during the call: fn must not keep them. It returns
// locked.ErrDestroyed after Destroy.
func (k Keys) With(fn func(enc, mac []byte) error) error {
	return k.buf.With(func(p []byte) error {
		if len(p) != Len {
			return fmt.Errorf("%w, found %d", ErrKeyLength, len(p))
		}
		return fn(p[:32:32], p[32:64:64])
	})
}

// Destroy wipes and releases the key memory.
func (k Keys) Destroy() { k.buf.Destroy() }
