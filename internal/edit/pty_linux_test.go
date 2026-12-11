package edit

import (
	"fmt"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func openPty(t *testing.T) (master, slave *os.File) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pty: %v", err)
	}
	if err := unix.IoctlSetPointerInt(int(m.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		m.Close()
		t.Skipf("unlock pty: %v", err)
	}
	n, err := unix.IoctlGetInt(int(m.Fd()), unix.TIOCGPTN)
	if err != nil {
		m.Close()
		t.Skipf("pty number: %v", err)
	}
	s, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		m.Close()
		t.Skipf("open pty slave: %v", err)
	}
	t.Cleanup(func() { s.Close(); m.Close() })
	return m, s
}

func TestIsTerminalPty(t *testing.T) {
	_, slave := openPty(t)
	if !isTerminal(slave) {
		t.Error("pty slave must be a terminal")
	}
	devnull, _ := os.Open(os.DevNull)
	defer devnull.Close()
	if isTerminal(devnull) {
		t.Error("/dev/null must not be a terminal")
	}
	r, w, _ := os.Pipe()
	defer r.Close()
	defer w.Close()
	if isTerminal(r) {
		t.Error("a pipe must not be a terminal")
	}
}

func TestEditWithPtyStdin(t *testing.T) {
	_, slave := openPty(t)
	dir := t.TempDir()
	ed := script(t, dir, "ed", `[ -t 0 ] || exit 9; printf 'from pty editor' > "$1"`)
	cfg := defaultConfig()
	cfg.stdin, cfg.stdout, cfg.stderr = slave, slave, slave
	cfg.lookupEnv = env(map[string]string{"EDITOR": ed})
	base := t.TempDir()
	cfg.tempBase = func() string { return base }
	got, err := edit(cfg, "", "")
	if err != nil || got != "from pty editor" {
		t.Errorf("got %q, %v", got, err)
	}
	assertEmptyDir(t, base)
}
