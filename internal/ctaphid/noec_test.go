package ctaphid

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

var bannedCurveImports = []string{
	"crypto/ecdsa", "crypto/elliptic", "crypto/ecdh", "crypto/ed25519", "crypto/hpke",
	"golang.org/x/crypto/curve25519", "golang.org/x/crypto/nacl/box", "golang.org/x/crypto/nacl/sign", "golang.org/x/crypto/ed25519",
}

// bannedImports parses the imports of a source file. The exception: ../ctap/keyagreement.go can import crypto/ecdh.
func bannedImports(path, src string) ([]string, error) {
	f, err := parser.ParseFile(token.NewFileSet(), path, src, parser.ImportsOnly)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		if p == "crypto/ecdh" && filepath.ToSlash(path) == "../ctap/keyagreement.go" {
			continue
		}
		for _, b := range bannedCurveImports {
			if p == b {
				out = append(out, p)
			}
		}
	}
	return out, nil
}

func TestNoEllipticCurveImports(t *testing.T) {
	for _, dir := range []string{".", "../ctap", "../u2f", "ctaphidtest"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			path := filepath.Join(dir, name)
			src, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			found, err := bannedImports(path, string(src))
			if err != nil {
				t.Fatal(err)
			}
			for _, b := range found {
				t.Errorf("%s imports %s: only ../ctap/keyagreement.go can import crypto/ecdh, and no file can import another curve package", path, b)
			}
		}
	}
}

func TestBannedImportsCheckerRefusesBypasses(t *testing.T) {
	for name, c := range map[string]struct{ path, src string }{
		"curve25519":     {"../ctap/zz.go", "package ctap\nimport \"golang.org/x/crypto/curve25519\"\n"},
		"hpke":           {"x.go", "//go:build linux\n\npackage x\nimport _ \"crypto/hpke\"\n"},
		"renamed ecdh":   {"x.go", "package x\nimport xx \"crypto/ecdh\"\n"},
		"dot ecdh":       {"../ctap/other.go", "package ctap\nimport . \"crypto/ecdh\"\n"},
		"nacl box":       {"x.go", "package x\nimport \"golang.org/x/crypto/nacl/box\"\n"},
		"ecdsa in group": {"x.go", "package x\nimport (\n\t\"fmt\"\n\t\"crypto/ecdsa\"\n)\n"},
	} {
		if found, err := bannedImports(c.path, c.src); err != nil || len(found) == 0 {
			t.Errorf("%s: the checker did not refuse the source: %v %v", name, found, err)
		}
	}
	if found, err := bannedImports("../ctap/keyagreement.go", "package ctap\nimport \"crypto/ecdh\"\n"); err != nil || len(found) != 0 {
		t.Errorf("the exception does not work: %v %v", found, err)
	}
}
