package match

import (
	"strings"
	"unicode/utf8"
)

type encodeSet func(r rune) bool

func c0Set(r rune) bool { return r < 0x20 || r > 0x7e }

func fragmentSet(r rune) bool {
	return c0Set(r) || r == ' ' || r == '"' || r == '<' || r == '>' || r == '`'
}

func querySet(r rune) bool {
	return c0Set(r) || r == ' ' || r == '"' || r == '#' || r == '<' || r == '>'
}

func specialQuerySet(r rune) bool { return querySet(r) || r == '\'' }

func pathSet(r rune) bool {
	return fragmentSet(r) || r == '#' || r == '?' || r == '{' || r == '}'
}

func userinfoSet(r rune) bool {
	if pathSet(r) {
		return true
	}
	switch r {
	case '/', ':', ';', '=', '@', '[', '\\', ']', '^', '|':
		return true
	}
	return false
}

const upperHex = "0123456789ABCDEF"

func writeEncoded(b *strings.Builder, r rune, set encodeSet) {
	if r < utf8.RuneSelf && !set(r) {
		b.WriteByte(byte(r))
		return
	}
	var buf [utf8.UTFMax]byte
	n := utf8.EncodeRune(buf[:], r)
	for _, c := range buf[:n] {
		b.WriteByte('%')
		b.WriteByte(upperHex[c>>4])
		b.WriteByte(upperHex[c&15])
	}
}

func percentEncode(s string, set encodeSet) string {
	var b strings.Builder
	for _, r := range s {
		writeEncoded(&b, r, set)
	}
	return b.String()
}

func unhex(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

func percentDecode(s string) []byte {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			h, l := unhex(s[i+1]), unhex(s[i+2])
			if h >= 0 && l >= 0 {
				out = append(out, byte(h<<4|l))
				i += 2
				continue
			}
		}
		out = append(out, s[i])
	}
	return out
}
