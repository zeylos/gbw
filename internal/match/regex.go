package match

import (
	"errors"
	"regexp"
	"strings"
	"sync"
)

const (
	rustSpace = `\t-\r \x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}`
	rustWord  = `\p{L}\p{Nl}\p{M}\p{Nd}\p{Pc}\x{200c}\x{200d}`
)

// translateRegex rewrites the Unicode-aware shorthand classes of the Rust regex
// crate (\d, \s, \w and their negations) to explicit Unicode classes for Go.
// A negated shorthand inside a bracket class stays ASCII-only.
func translateRegex(p string) string {
	var b strings.Builder
	inClass := 0
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c == '\\' && i+1 < len(p):
			i++
			e := p[i]
			var cls, neg string
			switch e {
			case 'd', 'D':
				cls, neg = `\p{Nd}`, `\P{Nd}`
			case 's', 'S':
				cls, neg = rustSpace, ""
			case 'w', 'W':
				cls, neg = rustWord, ""
			default:
				b.WriteByte('\\')
				b.WriteByte(e)
				continue
			}
			upper := e == 'D' || e == 'S' || e == 'W'
			switch {
			case !upper && inClass > 0:
				b.WriteString(cls)
			case !upper:
				b.WriteString("[" + cls + "]")
			case neg != "":
				b.WriteString(neg)
			case inClass > 0:
				b.WriteByte('\\')
				b.WriteByte(e)
			default:
				b.WriteString("[^" + cls + "]")
			}
		case c == '[' && inClass == 0:
			inClass = 1
			b.WriteByte(c)
			if i+1 < len(p) && p[i+1] == '^' {
				i++
				b.WriteByte('^')
			}
			if i+1 < len(p) && p[i+1] == ']' {
				i++
				b.WriteString(`\]`)
			}
		case c == '[' && inClass > 0 && i+1 < len(p) && p[i+1] == ':':
			end := strings.Index(p[i:], ":]")
			if end < 0 {
				b.WriteByte(c)
			} else {
				b.WriteString(p[i : i+end+2])
				i += end + 1
			}
		case c == ']' && inClass > 0:
			inClass = 0
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

var (
	rxMu    sync.Mutex
	rxCache = map[string]*regexp.Regexp{}
)

// compileRegex returns nil for a pattern that Go cannot compile. RE2 runs in
// linear time, so a hostile stored pattern needs no extra guard.
func compileRegex(pattern string) *regexp.Regexp {
	rxMu.Lock()
	defer rxMu.Unlock()
	if rx, ok := rxCache[pattern]; ok {
		return rx
	}
	var rx *regexp.Regexp
	var err error
	if rustRejects(pattern) {
		err = errRustRejects
	} else {
		rx, err = regexp.Compile(translateRegex(pattern))
	}
	if err != nil {
		rx = nil
	}
	if len(rxCache) >= 256 {
		clear(rxCache)
	}
	rxCache[pattern] = rx
	return rx
}

var errRustRejects = errors.New("pattern that the Rust regex crate rejects")

// maxRegexDepth is the nest limit of the Rust regex parser. Go allows 1000.
const maxRegexDepth = 250

func isPerlClassLetter(c byte) bool {
	switch c {
	case 'd', 'D', 's', 'S', 'w', 'W':
		return true
	}
	return false
}

// rustRejects reports whether the Rust regex crate refuses the pattern that Go
// accepts, or reads it with another meaning: \Q..\E, octal and digit
// escapes, \< and \> (word boundaries in Rust, literals in Go), a "{" that
// is not a counted repetition (this includes "{,n}"), a class range with a
// perl class endpoint, and a nest depth over 250.
func rustRejects(p string) bool {
	depth, inClass, clsStart := 0, 0, 0
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c == '\\':
			if i+1 >= len(p) {
				return false
			}
			i++
			e := p[i]
			if e >= '0' && e <= '9' || e == 'Q' || e == 'E' || e == '<' || e == '>' {
				return true
			}
			if inClass > 0 && isPerlClassLetter(e) {
				if i+2 < len(p) && p[i+1] == '-' && p[i+2] != ']' {
					return true
				}
				if i-2 > clsStart && p[i-2] == '-' && p[i-3] != '\\' {
					return true
				}
			}
			if e == 'p' || e == 'P' || e == 'x' || e == 'u' || e == 'U' {
				if i+1 < len(p) && p[i+1] == '{' {
					end := strings.IndexByte(p[i:], '}')
					if end < 0 {
						return false
					}
					i += end
				}
			}
		case inClass > 0:
			switch c {
			case '[':
				if i+1 < len(p) && p[i+1] == ':' {
					if end := strings.Index(p[i:], ":]"); end >= 0 {
						i += end + 1
						continue
					}
				}
				inClass++
				depth++
			case ']':
				inClass--
				depth--
			}
		case c == '[':
			inClass, depth = 1, depth+1
			if i+1 < len(p) && p[i+1] == '^' {
				i++
			}
			if i+1 < len(p) && p[i+1] == ']' {
				i++
			}
			clsStart = i + 1
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == '{':
			end := strings.IndexByte(p[i:], '}')
			if end < 0 || !validRepetition(p[i+1:i+end]) {
				return true
			}
			i += end
		}
		if depth > maxRegexDepth {
			return true
		}
	}
	return false
}

func validRepetition(s string) bool {
	lo, hi, comma := s, "", false
	if k := strings.IndexByte(s, ','); k >= 0 {
		lo, hi, comma = s[:k], s[k+1:], true
	}
	digits := func(t string) bool {
		for i := 0; i < len(t); i++ {
			if t[i] < '0' || t[i] > '9' {
				return false
			}
		}
		return true
	}
	return lo != "" && digits(lo) && (!comma || digits(hi))
}
