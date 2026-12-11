package locked

import (
	"bufio"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

const childEnv = "LOCKED_TEST_CHILD"

func TestMain(m *testing.M) {
	switch os.Getenv(childEnv) {
	case "":
		os.Exit(m.Run())
	case "after":
		b, _ := New(100)
		_ = b.With(func(p []byte) error {
			*(*byte)(unsafe.Add(unsafe.Pointer(&p[99]), 1)) = 1
			return nil
		})
	case "before":
		b, _ := New(100)
		_ = b.With(func(p []byte) error {
			*(*byte)(unsafe.Add(unsafe.Pointer(&p[0]), -4096)) = 1
			return nil
		})
	case "inside":
		b, _ := New(100)
		_ = b.With(func(p []byte) error { p[99], p[0] = 1, 1; return nil })
	case "harden":
		if err := HardenProcess(); err != nil {
			os.Stderr.WriteString(err.Error())
			os.Exit(3)
		}
		d, _ := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
		var rl unix.Rlimit
		_ = unix.Getrlimit(unix.RLIMIT_CORE, &rl)
		if d != 0 || rl.Cur != 0 || rl.Max != 0 {
			os.Exit(4)
		}
	}
	os.Exit(0)
}

func runChild(t *testing.T, mode string) error {
	t.Helper()
	err, _ := runChildOut(t, mode)
	return err
}

func runChildOut(t *testing.T, mode string) (error, string) {
	t.Helper()
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), childEnv+"="+mode, "GOTRACEBACK=none")
	out, err := cmd.CombinedOutput()
	return err, string(out)
}

// The Go runtime catches the signal and exits with status 2 and a
// "signal SIGSEGV" report, so the test accepts both forms.
func wantFault(t *testing.T, mode string) {
	t.Helper()
	err, out := runChildOut(t, mode)
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		t.Fatalf("child did not fault: %v", err)
	}
	ws := ee.Sys().(syscall.WaitStatus)
	if ws.Signaled() && (ws.Signal() == syscall.SIGSEGV || ws.Signal() == syscall.SIGBUS) {
		return
	}
	if ws.ExitStatus() == 2 && strings.Contains(out, "fatal error: fault") &&
		(strings.Contains(out, "signal SIGSEGV") || strings.Contains(out, "signal SIGBUS")) {
		return
	}
	t.Fatalf("child status %v; want a memory fault; output: %.300q", ws, out)
}

func TestGuardPageAfter(t *testing.T)  { wantFault(t, "after") }
func TestGuardPageBefore(t *testing.T) { wantFault(t, "before") }

func TestChildInsideBoundsWorks(t *testing.T) {
	if err := runChild(t, "inside"); err != nil {
		t.Fatal(err)
	}
}

func TestHardenProcess(t *testing.T) {
	if err := runChild(t, "harden"); err != nil {
		t.Fatal(err)
	}
}

func TestSmaps(t *testing.T) {
	b, err := New(3 * 4096)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Destroy()
	var start uintptr
	_ = b.With(func(p []byte) error {
		p[0] = 1
		start = uintptr(unsafe.Pointer(&p[0]))
		return nil
	})

	f, err := os.Open("/proc/self/smaps")
	if err != nil {
		t.Skip(err)
	}
	defer f.Close()
	var inMap, sawLocked, sawDD, found bool
	var lockedKB int
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '-'); i > 0 && !strings.Contains(line[:i], ":") && strings.Contains(line, " ") {
			lo, e1 := strconv.ParseUint(line[:i], 16, 64)
			rest := line[i+1:]
			hi, e2 := strconv.ParseUint(rest[:strings.IndexByte(rest, ' ')], 16, 64)
			inMap = e1 == nil && e2 == nil && uintptr(lo) <= start && start < uintptr(hi)
			found = found || inMap
			continue
		}
		if !inMap {
			continue
		}
		if v, ok := strings.CutPrefix(line, "Locked:"); ok {
			lockedKB, _ = strconv.Atoi(strings.Fields(v)[0])
			sawLocked = true
		}
		if v, ok := strings.CutPrefix(line, "VmFlags:"); ok {
			for _, fl := range strings.Fields(v) {
				if fl == "dd" {
					sawDD = true
				}
			}
		}
	}
	if !found || !sawLocked {
		t.Fatal("mapping not found in smaps")
	}
	if !sawDD {
		t.Error("dd flag missing")
	}
	if !b.Locked() {
		t.Skip("mlock failed here (RLIMIT_MEMLOCK)")
	}
	if lockedKB == 0 {
		t.Error("Locked is 0 although mlock succeeded")
	}
}
