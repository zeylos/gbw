package pinentry

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveProgram(t *testing.T) {
	for in, want := range map[string]string{"": "pinentry", "pinentry-gtk-2": "pinentry-gtk-2", "/usr/bin/pinentry": "/usr/bin/pinentry"} {
		if got, err := resolveProgram(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"./x", "bin/pinentry", "../pinentry", "~/pinentry", "a/b"} {
		_, err := resolveProgram(in)
		if !errors.Is(err, ErrProgramPath) || !strings.Contains(err.Error(), `"pinentry"`) {
			t.Errorf("%q: %v", in, err)
		}
	}
}

func TestRelativeProgramNotStarted(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	script := "#!/bin/sh\ntouch " + marker + "\n"
	if err := os.WriteFile(filepath.Join(dir, "x"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	if _, err := New("./x").GetPin(context.Background(), Request{}); !errors.Is(err, ErrProgramPath) {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("program ran")
	}
}

func TestProgramFromCurrentDirectoryRefused(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	if err := os.WriteFile(filepath.Join(dir, "localpin"), []byte("#!/bin/sh\ntouch "+marker+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	t.Setenv("PATH", ".")
	_, err := New("localpin").GetPin(context.Background(), Request{})
	if !errors.Is(err, exec.ErrDot) {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("program ran")
	}
}
