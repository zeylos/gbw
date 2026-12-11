package buildcheck

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The one file that can import crypto/ecdh: the P-256 key agreement of the CTAP PIN protocol.
const keyAgreementFile = "internal/ctap/keyagreement.go"

// Curve packages that no gbw source can import. crypto/ecdh and the Ed25519 packages have scoped exceptions.
var curveImports = map[string]bool{
	"crypto/ecdsa": true, "crypto/elliptic": true, "crypto/hpke": true,
	"golang.org/x/crypto/curve25519": true, "golang.org/x/crypto/nacl/box": true, "golang.org/x/crypto/nacl/sign": true,
}

var curveImportPrefixes = []string{
	"crypto/internal/", "filippo.io/", "github.com/cloudflare/circl", "github.com/btcsuite/", "github.com/decred/dcrd/dcrec",
	"github.com/ethereum/go-ethereum/crypto", "github.com/consensys/gnark-crypto",
}

func isCurveImport(p string) bool {
	if curveImports[p] {
		return true
	}
	for _, pre := range curveImportPrefixes {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

// curveImportProblems parses the imports of one source file, without regard to its build tags.
func curveImportProblems(rel, src string) ([]string, error) {
	f, err := parser.ParseFile(token.NewFileSet(), rel, src, parser.ImportsOnly)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		switch {
		case p == "crypto/ecdh" && rel == keyAgreementFile:
		case p == "crypto/ecdh":
			out = append(out, rel+" imports crypto/ecdh: only "+keyAgreementFile+" can import it (the CTAP key agreement)")
		case isCurveImport(p):
			out = append(out, rel+" imports "+p+": gbw has no elliptic curve code")
		case (p == "crypto/ed25519" || p == "golang.org/x/crypto/ed25519") && !strings.HasPrefix(rel, "internal/sshagent/"):
			out = append(out, rel+" imports "+p+": only internal/sshagent may use it (the Ed25519 exception covers the SSH agent keys only)")
		}
	}
	return out, nil
}

// The user rule: gbw has no elliptic curve code of its own, with one exception: the CTAP key agreement
// uses crypto/ecdh from the Go standard library in one file. The Go standard library has some curve code
// (crypto/tls), so a dependency check cannot test this; the test reads the imports of every gbw source,
// in every build tag configuration.
func TestNoEllipticCurveImportsInProduction(t *testing.T) {
	root := moduleRoot(t)
	checked := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if path != root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "testdata" || d.Name() == "vendor" ||
				rel == "internal/testutil" || rel == "internal/mockserver") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		problems, err := curveImportProblems(rel, string(src))
		if err != nil {
			return err
		}
		checked++
		for _, p := range problems {
			t.Error(p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 50 {
		t.Fatalf("only %d source files checked", checked)
	}
}

// Second guard: a banned import is not the only way to verify or create a curve signature. x509.CheckSignature and
// ssh.PublicKey.Verify reach elliptic curve code without one. The TLS certificate verification of the Go
// standard library (crypto/tls, crypto/x509 chain checks in internal/tlspolicy) is out of scope of the rule:
// gbw accepts every standard server certificate. The check reads the selectors of the gbw sources.
func TestNoCurveSignatureCallsInProduction(t *testing.T) {
	root := moduleRoot(t)
	callNames := map[string]bool{"CheckSignature": true, "CheckSignatureFrom": true}
	checked := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if path != root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "testdata" || d.Name() == "vendor" ||
				rel == "internal/testutil" || rel == "internal/mockserver" || rel == "internal/sshagent" || rel == "internal/tlspolicy") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		checked++
		importsSSH := false
		for _, im := range f.Imports {
			if p, _ := strconv.Unquote(im.Path.Value); p == "golang.org/x/crypto/ssh" {
				importsSSH = true
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			name := sel.Sel.Name
			if pkg, ok := sel.X.(*ast.Ident); ok && (pkg.Name == "ecdsa" || pkg.Name == "ed25519") {
				t.Errorf("%s uses %s.%s: no elliptic curve code outside internal/sshagent", rel, pkg.Name, name)
			}
			if callNames[name] || (importsSSH && name == "Verify") {
				t.Errorf("%s uses .%s: it can verify a curve signature; only internal/sshagent may do that", rel, name)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 50 {
		t.Fatalf("only %d source files checked", checked)
	}
}

var allowedECDHNames = map[string]bool{"P256": true, "PrivateKey": true, "PublicKey": true}

func parseFull(name, src string) (*ast.File, error) {
	return parser.ParseFile(token.NewFileSet(), name, src, parser.SkipObjectResolution)
}

// ecdhNames returns the local names that the file binds to crypto/ecdh, and the problems of the import forms.
func ecdhNames(file string, f *ast.File) (map[string]bool, []string) {
	names := map[string]bool{}
	var out []string
	n := 0
	for _, im := range f.Imports {
		if p, _ := strconv.Unquote(im.Path.Value); p != "crypto/ecdh" {
			continue
		}
		n++
		name := "ecdh"
		if im.Name != nil {
			name = im.Name.Name
		}
		if name == "." || name == "_" {
			out = append(out, file+" imports crypto/ecdh with the name "+name)
			continue
		}
		names[name] = true
	}
	if n > 1 {
		out = append(out, file+" imports crypto/ecdh more than one time")
	}
	return names, out
}

// keyAgreementProblems checks the source of keyagreement.go: every name bound to crypto/ecdh can have only the
// selectors P256, PrivateKey and PublicKey. It returns the problems and the number of selector uses.
func keyAgreementProblems(src string) ([]string, int, error) {
	f, err := parseFull(keyAgreementFile, src)
	if err != nil {
		return nil, 0, err
	}
	names, out := ecdhNames(keyAgreementFile, f)
	uses := 0
	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if pkg, ok := sel.X.(*ast.Ident); ok && names[pkg.Name] {
			uses++
			if !allowedECDHNames[sel.Sel.Name] {
				out = append(out, keyAgreementFile+" uses "+pkg.Name+"."+sel.Sel.Name+": only P256, PrivateKey and PublicKey of crypto/ecdh are allowed")
			}
		}
		return true
	})
	return out, uses, nil
}

// The curve scope of keyagreement.go: it uses only the P-256 key agreement of crypto/ecdh. Signature
// code, other curves, and the low-level crypto/ecdh types are not in scope.
func TestKeyAgreementFileUsesOnlyTheAllowedECDHNames(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(moduleRoot(t), filepath.FromSlash(keyAgreementFile)))
	if err != nil {
		t.Fatal(err)
	}
	problems, uses, err := keyAgreementProblems(string(src))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
	if uses == 0 {
		t.Errorf("%s has no ecdh use: the test does not check anything", keyAgreementFile)
	}
}

// ctapExportProblems checks the non-test sources of package ctap (file name to source text). No exported name
// can have an ecdh type, also through an unexported alias, wrapper, or function. An unexported field of a
// struct can have an ecdh type. It returns the problems and the number of exported names checked.
func ctapExportProblems(sources map[string]string) ([]string, int, error) {
	type parsed struct {
		name string
		f    *ast.File
		ecdh map[string]bool
	}
	var files []parsed
	var out []string
	for name, src := range sources {
		f, err := parseFull(name, src)
		if err != nil {
			return nil, 0, err
		}
		names, probs := ecdhNames(name, f)
		out = append(out, probs...)
		files = append(files, parsed{name, f, names})
	}
	tainted := map[string]bool{}
	mentions := func(ecdh map[string]bool, n ast.Node) bool {
		var walk func(ast.Node) bool
		walk = func(n ast.Node) bool {
			found := false
			ast.Inspect(n, func(x ast.Node) bool {
				if found {
					return false
				}
				switch v := x.(type) {
				case *ast.SelectorExpr:
					if id, ok := v.X.(*ast.Ident); ok && (ecdh[id.Name] || tainted[id.Name]) {
						found = true
					} else {
						found = walk(v.X)
					}
					return false
				case *ast.Ident:
					found = tainted[v.Name]
				}
				return !found
			})
			return found
		}
		return walk(n)
	}
	exposed := func(ecdh map[string]bool, st *ast.StructType) bool {
		for _, fld := range st.Fields.List {
			exported := len(fld.Names) == 0
			for _, id := range fld.Names {
				exported = exported || id.IsExported()
			}
			if exported && mentions(ecdh, fld.Type) {
				return true
			}
		}
		return false
	}
	for changed := true; changed; {
		changed = false
		taint := func(name string) {
			if !tainted[name] {
				tainted[name] = true
				changed = true
			}
		}
		for _, p := range files {
			for _, decl := range p.f.Decls {
				switch d := decl.(type) {
				case *ast.FuncDecl:
					if d.Recv == nil && d.Type.Results != nil && mentions(p.ecdh, d.Type.Results) {
						taint(d.Name.Name)
					}
				case *ast.GenDecl:
					for _, spec := range d.Specs {
						switch s := spec.(type) {
						case *ast.TypeSpec:
							if st, ok := s.Type.(*ast.StructType); ok {
								if exposed(p.ecdh, st) {
									taint(s.Name.Name)
								}
							} else if mentions(p.ecdh, s.Type) {
								taint(s.Name.Name)
							}
						case *ast.ValueSpec:
							if s.Type != nil && mentions(p.ecdh, s.Type) {
								for _, id := range s.Names {
									taint(id.Name)
								}
							}
						}
					}
				}
			}
		}
	}
	checked := 0
	for _, p := range files {
		for _, decl := range p.f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Name.IsExported() {
					checked++
					if mentions(p.ecdh, d.Type) {
						out = append(out, p.name+": exported func "+d.Name.Name+" names an ecdh type")
					}
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if !s.Name.IsExported() {
							continue
						}
						checked++
						if st, ok := s.Type.(*ast.StructType); ok {
							if exposed(p.ecdh, st) {
								out = append(out, p.name+": exported field of "+s.Name.Name+" names an ecdh type")
							}
						} else if mentions(p.ecdh, s.Type) {
							out = append(out, p.name+": exported type "+s.Name.Name+" names an ecdh type")
						}
					case *ast.ValueSpec:
						for _, id := range s.Names {
							if id.IsExported() {
								checked++
								if mentions(p.ecdh, s) {
									out = append(out, p.name+": exported value "+id.Name+" names an ecdh type")
								}
							}
						}
					}
				}
			}
		}
	}
	return out, checked, nil
}

// No exported name of package ctap can have an ecdh type: a caller must not need crypto/ecdh.
func TestCTAPExportsNoECDHType(t *testing.T) {
	dir := filepath.Join(moduleRoot(t), "internal", "ctap")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	sources := map[string]string{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		sources[e.Name()] = string(b)
	}
	problems, checked, err := ctapExportProblems(sources)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
	if checked < 20 {
		t.Fatalf("only %d exported names checked", checked)
	}
}
