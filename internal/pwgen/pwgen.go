// Package pwgen generates random passwords and passphrases like rbw.
package pwgen

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"github.com/zeylos/gbw/internal/wordlist"
)

// Type selects the alphabet of a generated password.
type Type int

const (
	AllChars Type = iota
	NoSymbols
	Numbers
	NonConfusables
	Diceware
)

const (
	symbols        = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"
	numbers        = "0123456789"
	letters        = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	nonConfusables = "34678abcdefhjkmnpqrtuwxy"
)

func alphabet(kind Type) (string, bool) {
	switch kind {
	case AllChars:
		return symbols + numbers + letters, true
	case NoSymbols:
		return numbers + letters, true
	case Numbers:
		return numbers, true
	case NonConfusables:
		return nonConfusables, true
	}
	return "", false
}

// Generate returns a password of length characters, or length words
// separated by one space for Diceware. Each item is drawn uniformly with
// replacement.
func Generate(kind Type, length int) (string, error) {
	b, err := GenerateBytes(kind, length)
	if err != nil {
		return "", err
	}
	s := string(b)
	clear(b)
	return s, nil
}

// GenerateBytes is like Generate. The caller must wipe the result.
func GenerateBytes(kind Type, length int) ([]byte, error) {
	return generate(rand.Reader, kind, length)
}

func generate(r io.Reader, kind Type, length int) ([]byte, error) {
	if length < 0 {
		return nil, errors.New("password length must not be negative")
	}
	if kind == Diceware {
		return diceware(r, length)
	}
	alpha, ok := alphabet(kind)
	if !ok {
		return nil, fmt.Errorf("unknown password type %d", int(kind))
	}
	out := make([]byte, 0, length)
	for range length {
		i, err := uniform(r, len(alpha))
		if err != nil {
			clear(out)
			return nil, err
		}
		out = append(out, alpha[i])
	}
	return out, nil
}

func diceware(r io.Reader, length int) ([]byte, error) {
	var out []byte
	for n := range length {
		i, err := uniform(r, len(wordlist.EFFLong))
		if err != nil {
			clear(out)
			return nil, err
		}
		if n > 0 {
			out = append(out, ' ')
		}
		out = append(out, wordlist.EFFLong[i]...)
	}
	if out == nil {
		out = []byte{}
	}
	return out, nil
}

// uniform returns a number in [0, n) by rejection sampling, so that no value
// is more likely than another.
func uniform(r io.Reader, n int) (int, error) {
	size := 1
	for max := 256; max < n; max <<= 8 {
		size++
	}
	span := uint64(1) << (8 * uint(size))
	limit := span - span%uint64(n)
	var buf [8]byte
	for {
		if _, err := io.ReadFull(r, buf[:size]); err != nil {
			return 0, fmt.Errorf("failed to read random bytes: %w", err)
		}
		var v uint64
		for _, c := range buf[:size] {
			v = v<<8 | uint64(c)
		}
		if v < limit {
			return int(v % uint64(n)), nil
		}
	}
}
