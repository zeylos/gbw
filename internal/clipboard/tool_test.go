package clipboard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const secret = "s3cr3t-Pa55w0rd"

// writeTool installs a shell script that records argv, environment and stdin.
func writeTool(t *testing.T, dir, name, body string) string {
	t.Helper()
	script := "#!/bin/sh\nd=$(dirname \"$0\")\n" + body
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

const recordBody = `printf '%s\n' "$@" > "$d/argv"
env > "$d/env"
cat > "$d/stdin"
`

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func fakeLook(dir string) func(string) (string, error) {
	return func(n string) (string, error) {
		p := filepath.Join(dir, n)
		if _, err := os.Stat(p); err != nil {
			return "", err
		}
		return p, nil
	}
}

func TestSecretOnlyInStdin(t *testing.T) {
	dir := t.TempDir()
	writeTool(t, dir, "xclip", recordBody)
	base := []string{"PATH=/usr/bin:/bin", "DISPLAY=:agent"}
	b, err := detect("linux", map[string]string{"DISPLAY": ":client", "XAUTHORITY": "/x/auth", "XDG_RUNTIME_DIR": "/evil"}, fakeLook(dir), base)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Copy(t.Context(), []byte(secret)); err != nil {
		t.Fatal(err)
	}
	if got := read(t, filepath.Join(dir, "stdin")); got != secret {
		t.Fatalf("stdin = %q", got)
	}
	if got := read(t, filepath.Join(dir, "argv")); got != "-selection\nclipboard\n-in\n" {
		t.Fatalf("argv = %q", got)
	}
	env := read(t, filepath.Join(dir, "env"))
	for _, want := range []string{"DISPLAY=:client", "XAUTHORITY=/x/auth"} {
		if !strings.Contains(env, want) {
			t.Errorf("env lacks %s", want)
		}
	}
	for _, bad := range []string{secret, ":agent", "/evil"} {
		if strings.Contains(env, bad) {
			t.Errorf("env contains %q", bad)
		}
	}
	if strings.Contains(read(t, filepath.Join(dir, "argv")), secret) {
		t.Error("argv holds the secret")
	}
}

func TestClearVariants(t *testing.T) {
	dir := t.TempDir()
	writeTool(t, dir, "xsel", recordBody)
	b, _ := detect("linux", map[string]string{"DISPLAY": ":0"}, fakeLook(dir), os.Environ())
	if err := b.Clear(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := read(t, filepath.Join(dir, "argv")); got != "--clipboard\n--clear\n" {
		t.Fatalf("argv = %q", got)
	}

	dir = t.TempDir()
	writeTool(t, dir, "xclip", recordBody)
	b, _ = detect("linux", map[string]string{"DISPLAY": ":0"}, fakeLook(dir), os.Environ())
	if err := b.Clear(t.Context()); err != nil {
		t.Fatal(err)
	}
	if read(t, filepath.Join(dir, "stdin")) != "" || !strings.Contains(read(t, filepath.Join(dir, "argv")), "-in") {
		t.Fatal("xclip clear must copy empty input")
	}
}

func TestPaste(t *testing.T) {
	dir := t.TempDir()
	writeTool(t, dir, "wl-copy", recordBody)
	writeTool(t, dir, "wl-paste", `printf '%s\n' "$@" > "$d/pargv"; printf %s hello`)
	b, err := detect("linux", map[string]string{"WAYLAND_DISPLAY": "w"}, fakeLook(dir), os.Environ())
	if err != nil {
		t.Fatal(err)
	}
	out, err := b.Paste(t.Context())
	if err != nil || string(out) != "hello" {
		t.Fatalf("paste = %q, %v", out, err)
	}
	if got := read(t, filepath.Join(dir, "pargv")); got != "--no-newline\n" {
		t.Fatalf("argv = %q", got)
	}
}

func TestToolFailureHidesSecret(t *testing.T) {
	dir := t.TempDir()
	writeTool(t, dir, "xclip", "cat >/dev/null\necho \"$d\" >&2\nexit 3\n")
	b, _ := detect("linux", map[string]string{"DISPLAY": ":0"}, fakeLook(dir), os.Environ())
	err := b.Copy(t.Context(), []byte(secret))
	if err == nil || !strings.Contains(err.Error(), "xclip") || strings.Contains(err.Error(), secret) {
		t.Fatalf("err = %v", err)
	}
}

func TestToolTimeoutNoGoroutineLeak(t *testing.T) {
	dir := t.TempDir()
	writeTool(t, dir, "xclip", "exec sleep 30\n")
	b, _ := detect("linux", map[string]string{"DISPLAY": ":0"}, fakeLook(dir), os.Environ())
	b.(*toolBackend).timeout = 200 * time.Millisecond
	before := runtime.NumGoroutine()
	start := time.Now()
	err := b.Copy(t.Context(), []byte(secret))
	if !errors.Is(err, ErrTimeout) || strings.Contains(err.Error(), secret) {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 4*time.Second {
		t.Fatal("too slow")
	}
	for i := 0; i < 50 && runtime.NumGoroutine() > before; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before {
		t.Fatalf("goroutines: %d before, %d after", before, n)
	}
}

func TestForkedToolDoesNotBlock(t *testing.T) {
	dir := t.TempDir()
	writeTool(t, dir, "xclip", "cat >/dev/null\nsleep 5 &\nexit 0\n")
	b, _ := detect("linux", map[string]string{"DISPLAY": ":0"}, fakeLook(dir), os.Environ())
	start := time.Now()
	if err := b.Copy(t.Context(), []byte(secret)); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("Copy waited for the background child")
	}
}

func TestCancelledContext(t *testing.T) {
	dir := t.TempDir()
	writeTool(t, dir, "xclip", "exec sleep 30\n")
	b, _ := detect("linux", map[string]string{"DISPLAY": ":0"}, fakeLook(dir), os.Environ())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := b.Copy(ctx, []byte("x")); err == nil {
		t.Fatal("want error")
	}
}
