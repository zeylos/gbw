package login_test

import (
	"crypto/hkdf"
	"crypto/sha256"
)

func hkdfExpand(p []byte, info string) ([]byte, error) { return hkdf.Expand(sha256.New, p, info, 32) }
