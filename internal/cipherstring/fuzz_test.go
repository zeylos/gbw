package cipherstring_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	cs "github.com/zeylos/gbw/internal/cipherstring"
)

func seedCorpus(f *testing.F) {
	iv, ct, mac := b64(make([]byte, 16)), b64(make([]byte, 16)), b64(make([]byte, 32))
	for _, s := range []string{
		"", "2.", "2.a|b", "2." + iv + "|" + ct, "2." + iv + "|" + ct + "|" + mac,
		"2." + iv + "|" + ct + "|" + mac + "|" + mac, "2." + iv + "|" + ct + "|" + b64(make([]byte, 31)),
		"-1." + iv, "２." + iv, "02." + iv, "2 ." + iv, "10.x", "/.x", "\x00.x", "0.x", "1.x", "3.x", "5.x", "7.x",
		"4." + b64(make([]byte, 256)), "6." + b64(make([]byte, 256)) + "|" + mac, "4.", "2.." + iv, "2." + iv + "\n|" + ct + "|" + mac,
		strings.Repeat("9", 100) + ".x",
	} {
		f.Add(s)
	}
	for _, v := range staticVectors {
		f.Add(v.cs)
	}
}

func FuzzParse(f *testing.F) {
	seedCorpus(f)
	f.Fuzz(func(t *testing.T, s string) {
		c, err := cs.Parse(s)
		if err != nil {
			if !errors.Is(err, cs.ErrInvalid) && !errors.Is(err, cs.ErrTooOld) && !errors.Is(err, cs.ErrUnsupportedType) {
				t.Fatalf("untyped error: %v", err)
			}
			return
		}
		c2, err := cs.Parse(c.String())
		if err != nil || c2.String() != c.String() {
			t.Fatalf("String does not re-parse: %v", err)
		}
		if c.IsSymmetric() && !c.Equal(c2) || !c.IsSymmetric() && c2.Type() != cs.TypeRSAOAEPSHA1 {
			t.Fatalf("re-parse differs: %q", s)
		}
	})
}

func FuzzDecryptSymmetric(f *testing.F) {
	seedCorpus(f)
	k := testKey{mustHex(staticVectors[0].enc), mustHex(staticVectors[0].mac)}
	valid := map[string]bool{staticVectors[0].cs: true}
	// The fixed IV keeps the seeds equal in the coordinator and the worker processes.
	for _, n := range []int{0, 5, 15} {
		padded := append(bytes.Repeat([]byte{'x'}, n), bytes.Repeat([]byte{byte(16 - n)}, 16-n)...)
		s := macOnly(f, k, padded).String()
		valid[s] = true
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		c, err := cs.Parse(s)
		if err != nil {
			return
		}
		pt, err := c.DecryptSymmetric(k)
		// A random string cannot carry a valid MAC under this key. Only a seeded valid vector can succeed.
		if err == nil && !valid[s] {
			t.Fatalf("plaintext without valid MAC: %q", s)
		}
		if err != nil && pt != nil {
			t.Fatal("plaintext returned with error")
		}
		if buf, err := c.DecryptSymmetricLocked(k); err == nil {
			buf.Destroy()
		}
	})
}

func FuzzUnpad(f *testing.F) {
	for _, b := range [][]byte{{}, {1}, {2, 2}, {0}, {16}, {0x69, 3, 3, 3}, make([]byte, 33)} {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		n, ok := cs.Unpad(b)
		if !ok {
			return
		}
		pad := len(b) - n
		if pad < 1 || pad > 16 {
			t.Fatalf("pad %d", pad)
		}
		for _, c := range b[n:] {
			if int(c) != pad {
				t.Fatal("pad bytes differ")
			}
		}
	})
}
