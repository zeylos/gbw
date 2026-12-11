package edit

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	if os.Getenv("GBW_EDIT_HELPER") == "1" {
		out, err := Edit("contents", "help")
		if err != nil {
			os.Stdout.WriteString("ERR:" + err.Error())
			os.Exit(1)
		}
		os.Stdout.WriteString("OUT:" + out)
		os.Exit(0)
	}
	if os.Getenv("GBW_EDIT_SIGHELPER") == "1" {
		cfg := defaultConfig()
		cfg.isTerminal = func(*os.File) bool { return true }
		cfg.tempBase = func() string { return os.Getenv("GBW_EDIT_BASE") }
		_, err := edit(cfg, "secret", "help")
		os.Stdout.WriteString("ERR:" + err.Error())
		os.Exit(1)
	}
	os.Exit(m.Run())
}

func env(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func script(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func termConfig(t *testing.T, vars map[string]string) (config, string) {
	t.Helper()
	base := t.TempDir()
	cfg := defaultConfig()
	cfg.isTerminal = func(*os.File) bool { return true }
	cfg.lookupEnv = env(vars)
	cfg.tempBase = func() string { return base }
	devnull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { devnull.Close() })
	cfg.stdin, cfg.stdout, cfg.stderr = devnull, devnull, devnull
	return cfg, base
}

func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	left, _ := os.ReadDir(dir)
	if len(left) != 0 {
		t.Errorf("temporary files remain: %v", left)
	}
}

func TestNonTerminalStdinSubprocess(t *testing.T) {
	for _, in := range []string{"pw\nnotes\n", "", "no newline", "# kept\n\u00e9"} {
		cmd := exec.Command(os.Args[0])
		cmd.Env = append(os.Environ(), "GBW_EDIT_HELPER=1", "VISUAL=/nonexistent-editor")
		cmd.Stdin = strings.NewReader(in) // a pipe, not a terminal
		out, err := cmd.Output()
		if err != nil || string(out) != "OUT:"+in {
			t.Errorf("input %q: output %q, %v", in, out, err)
		}
	}
}

func TestNonTerminalStdinErrors(t *testing.T) {
	cfg := defaultConfig()
	cfg.isTerminal = func(*os.File) bool { return false }
	r, w, _ := os.Pipe()
	go func() { w.Write([]byte{'a', 0xff, 'b'}); w.Close() }()
	cfg.stdin = r
	_, err := edit(cfg, "", "")
	if err == nil || err.Error() != "failed to read from stdin: stream did not contain valid UTF-8" {
		t.Errorf("got %v", err)
	}
	r2, w2, _ := os.Pipe()
	go func() { w2.Write([]byte("0123456789")); w2.Close() }()
	cfg.stdin, cfg.maxSize = r2, 5
	if _, err := edit(cfg, "", ""); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("limit: got %v", err)
	}
}

func TestEditorRuns(t *testing.T) {
	dir := t.TempDir()
	rec := filepath.Join(dir, "rec")
	ed := script(t, dir, "fake-ed", `
echo "$1" > `+rec+`.path
stat -c %a "$1" > `+rec+`.filemode
stat -c %a "$(dirname "$1")" > `+rec+`.dirmode
cat "$1" > `+rec+`.seen
printf 'pw\nnote\n' > "$1"`)
	cfg, base := termConfig(t, map[string]string{"EDITOR": ed})
	got, err := edit(cfg, "initial\n", HelpPW)
	if err != nil || got != "pw\nnote\n" {
		t.Fatalf("got %q, %v", got, err)
	}
	seen, _ := os.ReadFile(rec + ".seen")
	if string(seen) != "initial\n"+HelpPW {
		t.Errorf("editor saw %q", seen)
	}
	mode := func(s string) string { b, _ := os.ReadFile(rec + "." + s); return strings.TrimSpace(string(b)) }
	if mode("filemode") != "600" || mode("dirmode") != "700" {
		t.Errorf("modes: file %s dir %s", mode("filemode"), mode("dirmode"))
	}
	path := mode("path")
	if filepath.Base(path) != "gbw" || !strings.HasPrefix(path, base+"/") {
		t.Errorf("path %q", path)
	}
	if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
		t.Error("temporary directory remains")
	}
	assertEmptyDir(t, base)
}

func TestVisualWinsOverEditor(t *testing.T) {
	dir := t.TempDir()
	vis := script(t, dir, "vis", `printf 'visual' > "$1"`)
	ed := script(t, dir, "ed", `printf 'editor' > "$1"`)
	cfg, _ := termConfig(t, map[string]string{"VISUAL": vis, "EDITOR": ed})
	if got, err := edit(cfg, "", ""); err != nil || got != "visual" {
		t.Errorf("got %q, %v", got, err)
	}
	cfg, _ = termConfig(t, map[string]string{"EDITOR": ed})
	if got, err := edit(cfg, "", ""); err != nil || got != "editor" {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestChooseEditor(t *testing.T) {
	cases := []struct {
		vars     map[string]string
		ed, name string
	}{
		{nil, "/usr/bin/vim", "EDITOR"},
		{map[string]string{"EDITOR": "e"}, "e", "EDITOR"},
		{map[string]string{"VISUAL": "v", "EDITOR": "e"}, "v", "VISUAL"},
		{map[string]string{"VISUAL": "", "EDITOR": "e"}, "", "VISUAL"},
	}
	for _, c := range cases {
		ed, name := chooseEditor(env(c.vars))
		if ed != c.ed || name != c.name {
			t.Errorf("%v: got %q %q", c.vars, ed, name)
		}
	}
}

func TestInvalidEditor(t *testing.T) {
	for in, want := range map[string]string{
		"":     "invalid value for $VISUAL: ",
		"/":    "invalid value for $VISUAL: /",
		"a/..": "invalid value for $VISUAL: a/..",
		".":    "invalid value for $VISUAL: .",
	} {
		cfg, base := termConfig(t, map[string]string{"VISUAL": in})
		if _, err := edit(cfg, "", ""); err == nil || err.Error() != want {
			t.Errorf("%q: got %v, want %q", in, err, want)
		}
		assertEmptyDir(t, base)
	}
}

func TestEditorFailure(t *testing.T) {
	dir := t.TempDir()
	ed := script(t, dir, "bad-ed", `printf 'secret' > "$1"; exit 3`)
	cfg, base := termConfig(t, map[string]string{"EDITOR": ed})
	_, err := edit(cfg, "", "")
	if err == nil || !strings.HasPrefix(err.Error(), "failed to run editor "+ed+" "+base+"/.gbw-") ||
		!strings.HasSuffix(err.Error(), "/gbw: ExitStatus(unix_wait_status(768))") {
		t.Errorf("got %v", err)
	}
	assertEmptyDir(t, base)

	killed := script(t, dir, "kill-ed", `kill -9 $$`)
	cfg, base = termConfig(t, map[string]string{"EDITOR": killed})
	if _, err := edit(cfg, "", ""); err == nil || !strings.HasSuffix(err.Error(), "ExitStatus(unix_wait_status(9))") {
		t.Errorf("signal: got %v", err)
	}
	assertEmptyDir(t, base)
}

func TestEditorMissing(t *testing.T) {
	for _, ed := range []string{"/nonexistent/editor", "no-such-editor-xyz"} {
		cfg, base := termConfig(t, map[string]string{"EDITOR": ed})
		_, err := edit(cfg, "", "")
		want := "failed to run editor " + ed + ": No such file or directory (os error 2)"
		if err == nil || err.Error() != want {
			t.Errorf("got %v, want %q", err, want)
		}
		assertEmptyDir(t, base)
	}
	dir := t.TempDir()
	noexec := filepath.Join(dir, "noexec")
	os.WriteFile(noexec, []byte("x"), 0o644)
	cfg, _ := termConfig(t, map[string]string{"EDITOR": noexec})
	_, err := edit(cfg, "", "")
	if err == nil || !strings.HasSuffix(err.Error(), "Permission denied (os error 13)") {
		t.Errorf("got %v", err)
	}
}

func TestShellBranch(t *testing.T) {
	dir := t.TempDir()
	// The `ed --x` shell cases pass no file path, so the script writes to a file in the working directory.
	t.Chdir(t.TempDir())
	rec := filepath.Join(dir, "args")
	ed := script(t, dir, "ed", `printf '%s\n' "$@" > `+rec+`; printf 'done' > "$(eval echo \${$#})"`)
	cfg, base := termConfig(t, map[string]string{"VISUAL": ed + " --flag 'two words' $HOME"})
	got, err := edit(cfg, "", "")
	if err != nil || got != "done" {
		t.Fatalf("got %q, %v", got, err)
	}
	args, _ := os.ReadFile(rec)
	lines := strings.Split(strings.TrimSpace(string(args)), "\n")
	if len(lines) != 4 || lines[0] != "--flag" || lines[1] != "two words" || lines[2] != os.Getenv("HOME") || filepath.Base(lines[3]) != "gbw" {
		t.Errorf("args %q", lines)
	}
	assertEmptyDir(t, base)

	cfg, _ = termConfig(t, map[string]string{"EDITOR": ed + " --x"})
	// A path with a space and a quote must stay one argument.
	base2 := filepath.Join(t.TempDir(), "it's here")
	os.MkdirAll(base2, 0o700)
	cfg.tempBase = func() string { return base2 }
	got, err = edit(cfg, "", "")
	if err != nil || got != "done" {
		t.Errorf("quoted path: %q, %v", got, err)
	}
	assertEmptyDir(t, base2)

	cfg, base = termConfig(t, map[string]string{"EDITOR": ed + " --x; exit 4"})
	if _, err := edit(cfg, "", ""); err == nil || !strings.Contains(err.Error(), "failed to run editor /bin/sh -c "+ed+" --x; exit 4 ") || !strings.HasSuffix(err.Error(), "ExitStatus(unix_wait_status(1024))") {
		t.Errorf("shell failure: %v", err)
	}
	assertEmptyDir(t, base)
}

func TestVimFlags(t *testing.T) {
	bin := t.TempDir()
	for _, name := range []string{"vim", "nvim", "vi", "vimx"} {
		os.MkdirAll(filepath.Join(bin, name+"-dir"), 0o755)
		script(t, filepath.Join(bin, name+"-dir"), name, `printf '%s|' "$@" > "$(dirname "$0")/args"; printf 'x' > "$(eval echo \${$#})"`)
	}
	for name, wantFlags := range map[string]bool{"vim": true, "nvim": true, "vi": false, "vimx": false} {
		ed := filepath.Join(bin, name+"-dir", name)
		cfg, _ := termConfig(t, map[string]string{"EDITOR": ed})
		if _, err := edit(cfg, "", ""); err != nil {
			t.Fatal(err)
		}
		args, _ := os.ReadFile(filepath.Join(bin, name+"-dir", "args"))
		has := strings.HasPrefix(string(args), "-ni|NONE|")
		if has != wantFlags {
			t.Errorf("%s: args %q", name, args)
		}
		if n := strings.Count(string(args), "|"); (wantFlags && n != 3) || (!wantFlags && n != 1) {
			t.Errorf("%s: args %q", name, args)
		}
	}
}

func TestTooLargeEditedFile(t *testing.T) {
	dir := t.TempDir()
	ed := script(t, dir, "ed", `printf '0123456789' > "$1"`)
	cfg, base := termConfig(t, map[string]string{"EDITOR": ed})
	cfg.maxSize = 5
	if _, err := edit(cfg, "", ""); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("got %v", err)
	}
	assertEmptyDir(t, base)
}

func TestEditorRemovesFile(t *testing.T) {
	dir := t.TempDir()
	ed := script(t, dir, "ed", `rm "$1"`)
	cfg, base := termConfig(t, map[string]string{"EDITOR": ed})
	if _, err := edit(cfg, "", ""); err == nil || !strings.HasPrefix(err.Error(), "failed to read edited file:") {
		t.Errorf("got %v", err)
	}
	assertEmptyDir(t, base)
}

func TestZeroFiles(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")
	os.MkdirAll(sub, 0o700)
	var held []*os.File
	for _, p := range []string{filepath.Join(dir, "a"), filepath.Join(sub, "b.swp")} {
		os.WriteFile(p, []byte("secret secret"), 0o600)
		f, _ := os.Open(p)
		defer f.Close()
		held = append(held, f)
	}
	zeroFiles(dir)
	for _, f := range held {
		b := make([]byte, 64)
		n, _ := f.Read(b)
		if n != 13 || strings.Trim(string(b[:n]), "\x00") != "" {
			t.Errorf("not zeroed: %q", b[:n])
		}
	}
}

func TestExclusiveCreate(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "gbw")
	os.Symlink(filepath.Join(dir, "target"), p)
	if err := writeNew(p, "x"); err == nil {
		t.Error("writeNew must not follow or replace an existing path")
	}
	if _, err := os.Stat(filepath.Join(dir, "target")); err == nil {
		t.Error("symlink target was created")
	}
}

func TestTempBase(t *testing.T) {
	d := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", d)
	if got := tempBase(); got != d {
		t.Errorf("got %q", got)
	}
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	want := filepath.Join(tmp, "gbw-"+strconv.Itoa(os.Geteuid()))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(d, "missing"))
	if got := tempBase(); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	t.Setenv("XDG_RUNTIME_DIR", "")
	if got := tempBase(); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if st, err := os.Stat(want); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("fallback root: %v %v", st, err)
	}
}

func TestBaseName(t *testing.T) {
	for in, want := range map[string]string{
		"vim": "vim", "/usr/bin/vim": "vim", "/usr/bin/vim/": "vim", "./vim": "vim", "a/vim/.": "vim",
		"": "", "/": "", ".": "", "..": "", "a/..": "", "./.": "",
	} {
		if got := baseName(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestShellQuote(t *testing.T) {
	for in, want := range map[string]string{
		"/run/user/1000/.gbw-123/gbw": "/run/user/1000/.gbw-123/gbw",
		"/a b/gbw":                    "'/a b/gbw'",
		"/it's/gbw":                   `'/it'\''s/gbw'`,
		"/a$b":                        "'/a$b'",
		"":                            "''",
	} {
		if got := shellQuote(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
