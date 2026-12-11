package buildcheck

import (
	"strings"
	"testing"
)

func wantProblem(t *testing.T, name string, problems []string, err error, substr string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	for _, p := range problems {
		if strings.Contains(p, substr) {
			return
		}
	}
	t.Errorf("%s: the checker did not refuse the source (problems: %q, want %q)", name, problems, substr)
}

func TestKeyAgreementCheckerRefusesAnotherWayToReachECDH(t *testing.T) {
	cases := map[string]struct{ src, want string }{
		"second renamed import": {`package ctap
import ("crypto/ecdh"; xx "crypto/ecdh")
var _ = ecdh.P256
var _ = xx.X25519()
`, "xx.X25519"},
		"renamed only": {`package ctap
import e "crypto/ecdh"
var _ = e.X25519()
`, "e.X25519"},
		"dot import": {`package ctap
import . "crypto/ecdh"
var _ = X25519()
`, "name ."},
		"blank import": {`package ctap
import _ "crypto/ecdh"
`, "name _"},
		"plain name, other function": {`package ctap
import "crypto/ecdh"
var _ = ecdh.X25519()
`, "ecdh.X25519"},
		"plain name, P384": {`package ctap
import "crypto/ecdh"
var _ = ecdh.P384()
`, "ecdh.P384"},
	}
	for name, c := range cases {
		problems, _, err := keyAgreementProblems(c.src)
		wantProblem(t, name, problems, err, c.want)
	}

	good := `package ctap
import e "crypto/ecdh"
type k struct{ priv *e.PrivateKey; pub *e.PublicKey }
var _ = e.P256().GenerateKey
`
	problems, uses, err := keyAgreementProblems(good)
	if err != nil || len(problems) != 0 || uses != 3 {
		t.Errorf("the checker refused an allowed source: %q, %d uses, %v", problems, uses, err)
	}
}

func TestExportCheckerRefusesHiddenECDHTypes(t *testing.T) {
	const head = "package ctap\nimport \"crypto/ecdh\"\n"
	cases := map[string]string{
		"unexported alias returned":      head + "type pk = *ecdh.PrivateKey\nfunc Leak() pk { return nil }\n",
		"unexported defined type":        head + "type pk ecdh.PrivateKey\nfunc Leak() *pk { return nil }\n",
		"alias of alias":                 head + "type a = *ecdh.PublicKey\ntype b = a\nfunc Leak(x b) {}\n",
		"wrapper struct, exported field": head + "type w struct{ K *ecdh.PrivateKey }\nfunc Leak() w { return w{} }\n",
		"wrapper struct, embedded":       head + "type w struct{ *ecdh.PrivateKey }\nfunc Leak() w { return w{} }\n",
		"nested wrapper":                 head + "type w struct{ K *ecdh.PrivateKey }\ntype v struct{ W w }\nfunc Leak() v { return v{} }\n",
		"exported alias":                 head + "type PK = *ecdh.PrivateKey\n",
		"exported func":                  head + "func Leak() *ecdh.PrivateKey { return nil }\n",
		"exported var":                   head + "var Leak *ecdh.PublicKey\n",
		"exported var through func":      head + "func mk() *ecdh.PublicKey { return nil }\nvar Leak = mk()\n",
		"exported field of exported":     head + "type S struct{ K *ecdh.PrivateKey }\n",
	}
	for name, src := range cases {
		problems, _, err := ctapExportProblems(map[string]string{"x.go": src})
		wantProblem(t, name, problems, err, "ecdh type")
	}

	renamed := map[string]string{"x.go": "package ctap\nimport q \"crypto/ecdh\"\nfunc Leak() *q.PrivateKey { return nil }\n"}
	problems, _, err := ctapExportProblems(renamed)
	wantProblem(t, "renamed import", problems, err, "ecdh type")

	dot := map[string]string{"x.go": "package ctap\nimport . \"crypto/ecdh\"\n"}
	problems, _, err = ctapExportProblems(dot)
	wantProblem(t, "dot import", problems, err, "name .")

	ok := map[string]string{"x.go": head + "type pk = *ecdh.PrivateKey\ntype S struct{ k pk; n int }\nfunc New() *S { return nil }\nfunc (s *S) N() int { return s.n }\n"}
	problems, checked, err := ctapExportProblems(ok)
	if err != nil || len(problems) != 0 || checked != 3 {
		t.Errorf("the checker refused an allowed source: %q, %d checked, %v", problems, checked, err)
	}
}

func TestImportCheckerRefusesOtherCurvePackages(t *testing.T) {
	cases := map[string]struct{ rel, src string }{
		"x/crypto curve25519 in ctap": {"internal/ctap/zz_evil.go", "package ctap\nimport \"golang.org/x/crypto/curve25519\"\n"},
		"hpke behind a build tag":     {"internal/evilpkg/e.go", "//go:build linux && evil\n\npackage evilpkg\nimport _ \"crypto/hpke\"\n"},
		"hpke with an ignore tag":     {"internal/evilpkg/e.go", "//go:build ignore\n\npackage evilpkg\nimport _ \"crypto/hpke\"\n"},
		"nacl box":                    {"cmd/x/main.go", "package main\nimport \"golang.org/x/crypto/nacl/box\"\n"},
		"crypto/ecdsa":                {"internal/a/a.go", "package a\nimport \"crypto/ecdsa\"\n"},
		"crypto/elliptic":             {"internal/a/a.go", "package a\nimport e \"crypto/elliptic\"\n"},
		"circl":                       {"internal/a/a.go", "package a\nimport _ \"github.com/cloudflare/circl/dh/x448\"\n"},
		"edwards25519":                {"internal/a/a.go", "package a\nimport _ \"filippo.io/edwards25519\"\n"},
		"ecdh in another file":        {"internal/ctap/other.go", "package ctap\nimport \"crypto/ecdh\"\n"},
		"ecdh renamed elsewhere":      {"internal/a/a.go", "package a\nimport x \"crypto/ecdh\"\n"},
		"ed25519 outside sshagent":    {"internal/a/a.go", "package a\nimport \"crypto/ed25519\"\n"},
		"x/crypto ed25519":            {"internal/a/a.go", "package a\nimport _ \"golang.org/x/crypto/ed25519\"\n"},
	}
	for name, c := range cases {
		problems, err := curveImportProblems(c.rel, c.src)
		wantProblem(t, name, problems, err, "imports")
	}

	allowed := map[string]struct{ rel, src string }{
		"ecdh in the key agreement": {keyAgreementFile, "package ctap\nimport \"crypto/ecdh\"\n"},
		"ed25519 in sshagent":       {"internal/sshagent/a.go", "package sshagent\nimport \"crypto/ed25519\"\n"},
		"ssh":                       {"internal/a/a.go", "package a\nimport \"golang.org/x/crypto/ssh\"\n"},
	}
	for name, c := range allowed {
		if problems, err := curveImportProblems(c.rel, c.src); err != nil || len(problems) != 0 {
			t.Errorf("%s: the checker refused an allowed import: %q %v", name, problems, err)
		}
	}
}
