package cipherstring_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNoBytesEqualInSources(t *testing.T) {
	needle := "bytes" + ".Equal("
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), needle) {
			t.Errorf("%s uses %s; use hmac.Equal or subtle.ConstantTimeCompare", f, needle)
		}
	}
}
