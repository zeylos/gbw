// Package sanitize cleans untrusted text before it goes to a terminal, a log, or a dialog.
package sanitize

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxMessageRunes is the length limit of Message.
const MaxMessageRunes = 256

// Message replaces line breaks with spaces, removes control and format characters, replaces invalid UTF-8, and
// limits the length to MaxMessageRunes.
func Message(s string) string {
	s = strings.ToValidUTF8(s, "�")
	var b strings.Builder
	n := 0
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t' || r == '\u2028' || r == '\u2029' || r == '\u0085':
			r = ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			continue
		}
		if n == MaxMessageRunes {
			b.WriteString("...")
			break
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

// Row escapes a value that goes into one line of output. Tab and line feed print as \t and \n.
func Row(s string) string { return escape(s, false, false) }

// Text escapes a multi-line value. A line feed stays. A tab stays when keepTab is true.
func Text(s string, keepTab bool) string { return escape(s, true, keepTab) }

func escape(s string, keepLF, keepTab bool) string {
	if !needsWork(s) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&b, `\x%02x`, s[i])
			i++
			continue
		}
		i += size
		switch {
		case r == '\n' && keepLF, r == '\t' && keepTab:
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\t':
			b.WriteString(`\t`)
		case !needsEscape(r):
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			fmt.Fprintf(&b, `\u{%04x}`, r)
		}
	}
	return b.String()
}

func needsWork(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		if needsEscape(r) {
			return true
		}
	}
	return false
}

// needsEscape lists the code points that Row and Text print as an escape: controls, line and paragraph
// separators, zero-width and direction marks, the byte order mark, and tag characters.
func needsEscape(r rune) bool {
	switch {
	case r < 0x20, r == 0x7f, r >= 0x80 && r <= 0x9f:
	case r >= 0x200b && r <= 0x200f, r == 0x2028, r == 0x2029, r >= 0x202a && r <= 0x202e:
	case r >= 0x2060 && r <= 0x2064, r >= 0x2066 && r <= 0x2069:
	case r == 0xfeff, r >= 0xe0000 && r <= 0xe007f:
	default:
		return false
	}
	return true
}
