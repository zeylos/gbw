// Package assuan implements the parts of the Assuan protocol that gbw needs to talk to a pinentry program.
//
// The package has no process handling. Text that goes to the peer passes through Escape. A response line is
// read byte by byte, so a secret in a D line goes from the pipe into locked memory without a copy on the heap.
package assuan

import "strings"

// MaxLine is the longest line in bytes. A line that gbw writes, with the final LF, has at most MaxLine bytes.
// A line that gbw reads has at most MaxLine bytes before the LF.
const MaxLine = 1000

const hexUpper = "0123456789ABCDEF"

func needsEscape(b byte) bool { return b == '%' || b < 0x20 || b == 0x7F }

// Escape percent-encodes "%", every byte below 0x20 and 0x7F as %XX with uppercase hex.
// The result has no CR, LF or NUL, so it cannot start a new Assuan command.
func Escape(s string) string {
	n := 0
	for i := 0; i < len(s); i++ {
		if needsEscape(s[i]) {
			n++
		}
	}
	if n == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 2*n)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if needsEscape(c) {
			b.WriteByte('%')
			b.WriteByte(hexUpper[c>>4])
			b.WriteByte(hexUpper[c&15])
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// Unescape decodes every valid %XX pair, with upper or lower case hex. Other text stays unchanged.
func Unescape(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	b := []byte(s)
	return string(b[:decodeInPlace(b)])
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// decodeInPlace decodes %XX inside b and returns the new length. An invalid or truncated sequence stays literal.
func decodeInPlace(b []byte) int {
	w := 0
	for r := 0; r < len(b); r++ {
		c := b[r]
		if c == '%' && r+2 < len(b) {
			if h, ok := hexVal(b[r+1]); ok {
				if l, ok := hexVal(b[r+2]); ok {
					c = h<<4 | l
					r += 2
				}
			}
		}
		b[w] = c
		w++
	}
	return w
}
