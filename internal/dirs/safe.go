package dirs

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

const (
	safeMaxLen  = 100
	safeHexSize = 16
)

// safe maps any string to a file name part. '_' is always encoded, so it
// can separate two parts without ambiguity.
func safe(s string) string { return safeWith(s, false) }

// safeWith with encodeUpper also encodes ASCII upper-case letters, so that
// two names never differ only by case (case-insensitive file systems).
func safeWith(s string, encodeUpper bool) string {
	if s == "" {
		return "_"
	}
	const hexdigits = "0123456789ABCDEF"
	var b strings.Builder
	leading := true
	truncated := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		keep := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' && !encodeUpper || c >= '0' && c <= '9' ||
			c == '@' || c == '-' || c == '.' && !leading
		if c != '.' {
			leading = false
		}
		n := 1
		if !keep {
			n = 3
		}
		if b.Len()+n > safeMaxLen {
			truncated = true
			break
		}
		if keep {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexdigits[c>>4])
			b.WriteByte(hexdigits[c&15])
		}
	}
	if truncated {
		sum := sha256.Sum256([]byte(s))
		b.WriteString("~" + hex.EncodeToString(sum[:])[:safeHexSize])
	}
	return b.String()
}
