package diff

import (
	_ "embed"
	"fmt"
	"strings"
	"unicode/utf8"
)

// effLong is the EFF long word list from testdata (origin and licence are in the file header).
//
//go:embed testdata/eff_large_wordlist.txt
var effLongFile string

var effLong = func() map[string]bool {
	m := map[string]bool{}
	for _, l := range strings.Split(effLongFile, "\n") {
		if l != "" && !strings.HasPrefix(l, "#") {
			m[l] = true
		}
	}
	return m
}()

// Shape describes a generated password.
type Shape struct {
	// Kind is all, nosymbols, numbers, nonconf or diceware.
	Kind string
	// Len is the character count, or the word count for diceware.
	Len int
}

const (
	lower   = "abcdefghijklmnopqrstuvwxyz"
	upper   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digits  = "0123456789"
	symbols = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"
)

var alphabets = map[string]string{
	"all":       lower + upper + digits + symbols,
	"nosymbols": lower + upper + digits,
	"numbers":   digits,
	"nonconf":   "34678abcdefhjkmnpqrtuwxy",
}

// Check returns an error when the password does not fit the shape.
func (s Shape) Check(pw string) error {
	if s.Kind == "diceware" {
		words := strings.Split(pw, " ")
		if len(words) != s.Len {
			return fmt.Errorf("diceware: %d words, want %d", len(words), s.Len)
		}
		for _, w := range words {
			if !effLong[w] {
				return fmt.Errorf("diceware: %q is not in the EFF long word list", w)
			}
		}
		return nil
	}
	alpha, ok := alphabets[s.Kind]
	if !ok {
		return fmt.Errorf("unknown shape kind %q", s.Kind)
	}
	if n := utf8.RuneCountInString(pw); n != s.Len {
		return fmt.Errorf("%d characters, want %d", n, s.Len)
	}
	for _, r := range pw {
		if !strings.ContainsRune(alpha, r) {
			return fmt.Errorf("character %q is not in the %s alphabet", r, s.Kind)
		}
	}
	return nil
}

func (s Shape) Token() string { return fmt.Sprintf("<generated:%s:%d>", s.Kind, s.Len) }
