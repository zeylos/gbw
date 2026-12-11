package wordlist

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

// The hash is the SHA-256 of the file written from the EFF_LONG array of
// src/wordlist.rs of rbw 1.15.0: one word per line, one final newline.
const wantSHA256 = "6d557f0693958fb5e650b68b5bee585eb82cf4da32965505c789e924743bc522"

func TestEFFLong(t *testing.T) {
	if len(EFFLong) != 7776 {
		t.Fatalf("count = %d, want 7776", len(EFFLong))
	}
	if EFFLong[0] != "abacus" || EFFLong[1] != "abdomen" || EFFLong[len(EFFLong)-1] != "zoom" {
		t.Fatalf("first or last words wrong: %q %q %q", EFFLong[0], EFFLong[1], EFFLong[7775])
	}
	seen := make(map[string]bool, len(EFFLong))
	for i, w := range EFFLong {
		if w == "" || strings.ContainsAny(w, " \t\r\n") {
			t.Fatalf("word %d is %q", i, w)
		}
		if seen[w] {
			t.Fatalf("duplicate word %q", w)
		}
		seen[w] = true
	}
	sum := sha256.Sum256([]byte(strings.Join(EFFLong, "\n") + "\n"))
	if got := hex.EncodeToString(sum[:]); got != wantSHA256 {
		t.Fatalf("sha256 = %s, want %s", got, wantSHA256)
	}
}
