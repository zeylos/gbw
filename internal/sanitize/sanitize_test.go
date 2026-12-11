package sanitize

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestMessage(t *testing.T) {
	for in, want := range map[string]string{
		"a\nb\r\nc\td":    "a b  c d",
		"x\x1b[31my\x00":  "x[31my",
		"bad\xffutf":      "bad�utf",
		"zero​width":      "zerowidth",
		"a\u2028b\u2029c": "a b c",
		"  padded  ":      "padded",
		"":                "",
	} {
		if got := Message(in); got != want {
			t.Errorf("Message(%q) = %q, want %q", in, got, want)
		}
	}
	long := Message(strings.Repeat("a", 1000))
	if len([]rune(long)) != MaxMessageRunes+3 || !strings.HasSuffix(long, "...") {
		t.Errorf("long input: %d runes", len([]rune(long)))
	}
}

func TestRowEscapes(t *testing.T) {
	cases := map[string]string{
		"plain é":        "plain é",
		"a\x1b[31mb":     `a\x1b[31mb`,
		"a\tb\nc\rd":     `a\tb\nc\x0dd`,
		"x\x7fy":         `x\x7fy`,
		"c1\u0085\u009f": `c1\u{0085}\u{009f}`,
		"b‮evil⁩":        `b\u{202e}evil\u{2069}`,
		`back\slash`:     `back\slash`,
	}
	for in, want := range cases {
		if got := Row(in); got != want {
			t.Errorf("Row(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTextKeepsLineFeed(t *testing.T) {
	in := "a\n\tb\x1b‪"
	if got, want := Text(in, true), "a\n\tb\\x1b\\u{202a}"; got != want {
		t.Errorf("keepTab: %q, want %q", got, want)
	}
	if got, want := Text(in, false), "a\n\\tb\\x1b\\u{202a}"; got != want {
		t.Errorf("no keepTab: %q, want %q", got, want)
	}
}

func TestRowEscapesSeparatorsZeroWidthAndInvalidBytes(t *testing.T) {
	cases := map[string]string{
		"a\u2028b\u2029c":                 `a\u{2028}b\u{2029}c`,
		"z\u200b\u200c\u200d\u200e\u200f": `z\u{200b}\u{200c}\u{200d}\u{200e}\u{200f}`,
		"w\u2060\u2064\ufeffx":            `w\u{2060}\u{2064}\u{feff}x`,
		"t\U000e0001\U000e007f":           `t\u{e0001}\u{e007f}`,
		"bad\x9bbyte\xff":                 `bad\x9bbyte\xff`,
		"keep \ufffd and \u00ad":          "keep \ufffd and \u00ad",
		"edge\u2065\u200a\u2065":          "edge\u2065\u200a\u2065",
	}
	for in, want := range cases {
		if got := Row(in); got != want {
			t.Errorf("Row(%q) = %q, want %q", in, got, want)
		}
		if got := Text(in, false); got != want {
			t.Errorf("Text(%q) = %q, want %q", in, got, want)
		}
	}
}

func escapedClass(r rune) bool { return needsEscape(r) }

func checkEscaped(t *testing.T, name, in, out string, keepLF, keepTab bool) {
	t.Helper()
	if !utf8.ValidString(out) {
		t.Fatalf("%s(%q) gives invalid UTF-8: %q", name, in, out)
	}
	for _, r := range out {
		if r == '\n' && keepLF || r == '\t' && keepTab {
			continue
		}
		if escapedClass(r) {
			t.Fatalf("%s(%q) keeps U+%04X: %q", name, in, r, out)
		}
	}
}

func FuzzRow(f *testing.F) {
	for _, s := range []string{"", "a\nb", "\x1b[2J", "\u2028", "\xff", "\U000e0041", "\ufeff", "x\u202ey"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) { checkEscaped(t, "Row", s, Row(s), false, false) })
}

func FuzzText(f *testing.F) {
	for _, s := range []string{"", "a\nb\tc", "\x1b[2J", "\u2029", "\xc3", "\U000e0041", "\u200b"} {
		f.Add(s, true)
		f.Add(s, false)
	}
	f.Fuzz(func(t *testing.T, s string, keepTab bool) {
		checkEscaped(t, "Text", s, Text(s, keepTab), true, keepTab)
	})
}
