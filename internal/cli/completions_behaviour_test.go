package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var hostileNames = []string{
	"a$(touch MARKER)b", "`touch MARKER`", "x;touch MARKER", "p|touch MARKER", "g*lob", "~root", "{a,b}",
	`q"uote`, "s'quote", "-dash", "a b", "back\\slash", "(paren", "a&touch MARKER",
}

// setupCompletion writes a fake gbw that prints the hostile names, and the generated script.
func setupCompletion(t *testing.T, shell string) (dir, script string) {
	t.Helper()
	if _, err := exec.LookPath(shell); err != nil {
		t.Skipf("%s is not installed", shell)
	}
	dir = t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	var names strings.Builder
	for _, n := range hostileNames {
		names.WriteString(n + "\n")
	}
	fake := "#!/bin/sh\ncase \"$*\" in\n*name,folder,user*) while IFS= read -r l; do printf '%s\\t\\t\\n' \"$l\"; done <<'EOT2'\n" +
		names.String() + "EOT2\n;;\n*name,folder*) while IFS= read -r l; do printf '%s\\t\\n' \"$l\"; done <<'EOT2'\n" +
		names.String() + "EOT2\n;;\nesac\n"
	if err := os.WriteFile(filepath.Join(bin, "gbw"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := genCompletions(NewRootCmd(), &buf, shell); err != nil {
		t.Fatal(err)
	}
	script = filepath.Join(dir, "comp."+shell)
	if err := os.WriteFile(script, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, script
}

func runShell(t *testing.T, dir, shell string, args ...string) []string {
	t.Helper()
	cmd := exec.Command(shell, args...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + filepath.Join(dir, "bin") + ":/usr/bin:/bin", "HOME=" + dir, "TERM=dumb"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s failed: %v\n%s", shell, err, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "MARKER")); err == nil {
		t.Fatalf("%s: completion executed an entry name", shell)
	}
	return strings.Split(strings.TrimRight(string(out), "\n"), "\n")
}

func checkCandidates(t *testing.T, got []string) {
	t.Helper()
	have := map[string]bool{}
	for _, g := range got {
		have[g] = true
	}
	for _, n := range hostileNames {
		if !have[n] {
			t.Errorf("candidate %q missing in %q", n, got)
		}
	}
	if len(got) != len(hostileNames) {
		t.Errorf("got %d candidates, want %d: %q", len(got), len(hostileNames), got)
	}
}

func TestCompletionBashLiteral(t *testing.T) {
	dir, script := setupCompletion(t, "bash")
	prog := `source "$1"
COMP_WORDS=(gbw get ""); COMP_CWORD=2
_gbw_wrapper
printf '%s\n' "${COMPREPLY[@]}"
`
	checkCandidates(t, runShell(t, dir, "bash", "-c", prog, "x", script))
}

func TestCompletionBashPrefix(t *testing.T) {
	dir, script := setupCompletion(t, "bash")
	prog := `source "$1"
COMP_WORDS=(gbw get 'a$('); COMP_CWORD=2
_gbw_wrapper
printf '%s\n' "${COMPREPLY[@]}"
`
	got := runShell(t, dir, "bash", "-c", prog, "x", script)
	if len(got) != 1 || got[0] != "a$(touch MARKER)b" {
		t.Errorf("got %q", got)
	}
}

func TestCompletionZshLiteral(t *testing.T) {
	dir, script := setupCompletion(t, "zsh")
	prog := `compdef() { }
compadd() { [[ "$1" == -- ]] && shift; print -rl -- "$@" }
source "$1"
words=(gbw get ""); CURRENT=3
_gbw_wrapper
`
	checkCandidates(t, runShell(t, dir, "zsh", "-c", prog, "x", script))
}

func TestCompletionFishLiteral(t *testing.T) {
	dir, script := setupCompletion(t, "fish")
	prog := `function commandline; printf '%s\n' gbw get; end
source $argv[1]
__fish_gbw_get_completion_name | while read -l l; string split -f1 \t -- $l; end
`
	checkCandidates(t, runShell(t, dir, "fish", "-c", prog, script))
}
