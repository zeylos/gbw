package buildcheck

import (
	"debug/buildinfo"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

// The rule is "no cgo in the shipped binary". The test binary can have cgo (plain `go test` and the race detector
// need it), so the guard builds the binary as the Makefile does and reads its build info.
func TestShippedBinaryHasNoCgo(t *testing.T) {
	tool := goTool()
	if tool == "" {
		t.Skip("the go tool is not available")
	}
	out := filepath.Join(t.TempDir(), "gbw")
	cmd := exec.Command(tool, "build", "-trimpath", "-o", out, "./cmd/gbw")
	cmd.Dir = moduleRoot(t)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build failed: %v\n%s", err, b)
	}
	info, err := buildinfo.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range info.Settings {
		if s.Key == "CGO_ENABLED" {
			if s.Value != "0" {
				t.Fatalf("CGO_ENABLED is %q in the shipped binary, must be 0", s.Value)
			}
			return
		}
	}
	t.Fatal("CGO_ENABLED setting not found in the build info of the shipped binary")
}

// With CGO_ENABLED=0, go list hides the cgo files, so this check enables cgo for the listing only.
func TestNoPackageUsesCgo(t *testing.T) {
	tool := goTool()
	if tool == "" {
		t.Skip("the go tool is not available")
	}
	cmd := exec.Command(tool, "list", "-deps", "-f", "{{if and .CgoFiles (not .Standard)}}{{.ImportPath}}{{end}}", "./...")
	cmd.Dir = moduleRoot(t)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=1")
	out, err := cmd.Output()
	if err != nil {
		t.Skipf("go list failed (no module cache or network?): %v", err)
	}
	if pkgs := strings.TrimSpace(string(out)); pkgs != "" {
		t.Errorf("packages with cgo files:\n%s", pkgs)
	}
}

func TestBuiltWithoutCgo(t *testing.T) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("build info is not available")
	}
	settings := map[string]string{}
	for _, s := range info.Settings {
		settings[s.Key] = s.Value
	}
	if settings["-race"] == "true" {
		t.Skip("the race detector needs cgo; TestShippedBinaryHasNoCgo checks the shipped binary")
	}
	v, found := settings["CGO_ENABLED"]
	if !found {
		t.Fatal("CGO_ENABLED setting not found in build info")
	}
	if v != "0" {
		t.Skip("the test binary has cgo; run `make test` (CGO_ENABLED=0) for this check. TestShippedBinaryHasNoCgo checks the shipped binary")
	}
}
