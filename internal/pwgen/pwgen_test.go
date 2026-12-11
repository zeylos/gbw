package pwgen

import (
	"bytes"
	"errors"
	"io"
	"math"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/zeylos/gbw/internal/wordlist"
)

func seeded(n byte) io.Reader {
	var seed [32]byte
	seed[0] = n
	return rand.NewChaCha8(seed)
}

func hasDuplicate(s string) bool {
	seen := map[rune]bool{}
	for _, c := range s {
		if seen[c] {
			return true
		}
		seen[c] = true
	}
	return false
}

// Port of test_pwgen of rbw, with a fixed random source.
func TestPwgenPort(t *testing.T) {
	for i, tc := range []struct {
		kind Type
		n    int
	}{{AllChars, 50}, {AllChars, 100}, {NoSymbols, 100}, {Numbers, 100}, {NonConfusables, 100}} {
		b, err := generate(seeded(byte(i)), tc.kind, tc.n)
		if err != nil {
			t.Fatal(err)
		}
		if len(b) != tc.n {
			t.Fatalf("len = %d, want %d", len(b), tc.n)
		}
		if !hasDuplicate(string(b)) {
			t.Fatalf("no duplicate in %q", b)
		}
	}
}

func TestPublicSmoke(t *testing.T) {
	for _, k := range []Type{AllChars, NoSymbols, Numbers, NonConfusables, Diceware} {
		s, err := Generate(k, 20)
		if err != nil {
			t.Fatal(err)
		}
		if k == Diceware {
			if n := len(strings.Split(s, " ")); n != 20 {
				t.Fatalf("words = %d", n)
			}
		} else if len(s) != 20 {
			t.Fatalf("len = %d", len(s))
		}
	}
	a, _ := Generate(AllChars, 40)
	b, _ := Generate(AllChars, 40)
	if a == b {
		t.Fatal("two passwords are equal")
	}
}

func TestAlphabets(t *testing.T) {
	cases := []struct {
		kind Type
		want string
	}{
		{AllChars, "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"},
		{NoSymbols, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"},
		{Numbers, "0123456789"},
		{NonConfusables, "34678abcdefhjkmnpqrtuwxy"},
	}
	for _, c := range cases {
		got, ok := alphabet(c.kind)
		if !ok || got != c.want {
			t.Errorf("kind %d: alphabet %q, want %q", c.kind, got, c.want)
		}
	}
	if a, _ := alphabet(AllChars); len(a) != 94 {
		t.Errorf("AllChars has %d characters", len(a))
	}
	// Every character of each alphabet must appear in a long sample.
	for _, c := range cases {
		b, err := generate(seeded(9), c.kind, 20000)
		if err != nil {
			t.Fatal(err)
		}
		for _, ch := range []byte(c.want) {
			if !bytes.Contains(b, []byte{ch}) {
				t.Errorf("kind %d: %q never drawn", c.kind, ch)
			}
		}
		if strings.Trim(string(b), c.want) != "" {
			t.Errorf("kind %d: character outside the alphabet", c.kind)
		}
	}
}

func TestZeroAndNegative(t *testing.T) {
	for _, k := range []Type{AllChars, Diceware} {
		s, err := Generate(k, 0)
		if err != nil || s != "" {
			t.Errorf("kind %d: %q, %v", k, s, err)
		}
	}
	if _, err := Generate(AllChars, -1); err == nil {
		t.Error("negative length must fail")
	}
	if _, err := Generate(Type(99), 5); err == nil {
		t.Error("unknown type must fail")
	}
}

func TestUniformChiSquare(t *testing.T) {
	// n = 94 and 24 do not divide 256; n = 10 does not either.
	for _, n := range []int{10, 24, 52, 62, 94, 7776} {
		const draws = 400000
		counts := make([]int, n)
		r := seeded(byte(n))
		for range draws {
			i, err := uniform(r, n)
			if err != nil {
				t.Fatal(err)
			}
			counts[i]++
		}
		exp := float64(draws) / float64(n)
		var chi float64
		for _, c := range counts {
			d := float64(c) - exp
			chi += d * d / exp
		}
		// Mean is n-1, standard deviation is sqrt(2(n-1)). Allow 8 sigma.
		df := float64(n - 1)
		if limit := df + 8*math.Sqrt(2*df); chi > limit {
			t.Errorf("n=%d: chi-square %.1f above %.1f", n, chi, limit)
		}
	}
}

func TestRejectionSampling(t *testing.T) {
	// n = 10: values 250..255 must be rejected, so the next byte is used.
	r := bytes.NewReader([]byte{255, 250, 253, 7})
	got, err := uniform(r, 10)
	if err != nil || got != 7 {
		t.Fatalf("got %d, %v; want 7", got, err)
	}
	// n = 256 accepts every byte.
	got, err = uniform(bytes.NewReader([]byte{255}), 256)
	if err != nil || got != 255 {
		t.Fatalf("got %d, %v", got, err)
	}
	// n = 7776 uses two bytes; 62208 and above are rejected.
	got, err = uniform(bytes.NewReader([]byte{0xf3, 0x00, 0x00, 0x05}), 7776)
	if err != nil || got != 5 {
		t.Fatalf("got %d, %v; want 5", got, err)
	}
	// Value 62207 is accepted: 62207 mod 7776 = 7775.
	got, err = uniform(bytes.NewReader([]byte{0xf2, 0xff}), 7776)
	if err != nil || got != 7775 {
		t.Fatalf("got %d, %v; want 7775", got, err)
	}
}

func TestDiceware(t *testing.T) {
	member := map[string]bool{}
	for _, w := range wordlist.EFFLong {
		member[w] = true
	}
	b, err := generate(seeded(3), Diceware, 12)
	if err != nil {
		t.Fatal(err)
	}
	words := strings.Split(string(b), " ")
	if len(words) != 12 {
		t.Fatalf("words = %d", len(words))
	}
	for _, w := range words {
		if !member[w] {
			t.Errorf("%q is not in the list", w)
		}
	}
	one, _ := generate(seeded(3), Diceware, 1)
	if strings.Contains(string(one), " ") {
		t.Error("one word must not contain a space")
	}
}

type failingReader struct{ left int }

func (f *failingReader) Read(p []byte) (int, error) {
	if f.left == 0 {
		return 0, errors.New("boom")
	}
	n := min(len(p), f.left)
	f.left -= n
	for i := range n {
		p[i] = 1
	}
	return n, nil
}

func TestSourceError(t *testing.T) {
	for _, k := range []Type{AllChars, Diceware} {
		b, err := generate(&failingReader{left: 3}, k, 10)
		if err == nil || b != nil {
			t.Errorf("kind %d: got %q, %v", k, b, err)
		}
	}
	if _, err := generate(bytes.NewReader(nil), Numbers, 1); err == nil {
		t.Error("empty source must fail")
	}
}
