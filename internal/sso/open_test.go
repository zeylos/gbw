package sso

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestOpenURLRefusals(t *testing.T) {
	for _, u := range []string{"http://evil.example/", "file:///etc/passwd", "javascript:alert(1)", "-x", "", "ftp://x", "https://", "http://192.0.2.1:80/", "http://localhost.evil.example/", "//x"} {
		if err := checkOpenURL(u); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
	for _, u := range []string{"https://vault.example.com/#/sso?a=b", "http://localhost:8080/#/sso", "http://127.0.0.1:8080", "http://[::1]:8080"} {
		if err := checkOpenURL(u); err != nil {
			t.Errorf("%q: %v", u, err)
		}
	}
}

func TestOpenURLOneArgument(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("xdg-open test")
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "argv")
	script := "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> '" + out + "'; done\n"
	if err := os.WriteFile(filepath.Join(dir, "xdg-open"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	u := "https://vault.example.com/#/sso?clientId=cli&x=a b;c$(id)"
	if err := OpenURL(u); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(out)
	if strings.TrimSuffix(string(b), "\n") != u {
		t.Fatalf("argv %q", b)
	}
	if err := OpenURL("http://evil.example/"); err == nil {
		t.Fatal("non-loopback http accepted")
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatal(err)
	}
}

func TestOpenURLFailures(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip()
	}
	t.Setenv("PATH", t.TempDir())
	if err := OpenURL("https://vault.example.com"); err == nil {
		t.Fatal("missing opener gave no error")
	}
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "xdg-open"), []byte("#!/bin/sh\nexit 3\n"), 0o700)
	t.Setenv("PATH", dir)
	if err := OpenURL("https://vault.example.com"); err == nil {
		t.Fatal("exit 3 gave no error")
	}
}
