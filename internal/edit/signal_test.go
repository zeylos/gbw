package edit

import (
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func TestSignalRemovesTempDir(t *testing.T) {
	sigs := map[string]syscall.Signal{"INT": syscall.SIGINT, "TERM": syscall.SIGTERM, "HUP": syscall.SIGHUP, "QUIT": syscall.SIGQUIT}
	for name, sig := range sigs {
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			cmd := exec.Command(os.Args[0])
			cmd.Env = append(os.Environ(), "GBW_EDIT_SIGHELPER=1", "GBW_EDIT_BASE="+base, "VISUAL="+script(t, t.TempDir(), "ed", "exec sleep 30"))
			cmd.Stdin = nil
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(5 * time.Second)
			for {
				if left, _ := os.ReadDir(base); len(left) > 0 {
					break
				}
				if time.Now().After(deadline) {
					_ = cmd.Process.Kill()
					t.Fatal("temporary directory never appeared")
				}
				time.Sleep(10 * time.Millisecond)
			}
			time.Sleep(300 * time.Millisecond)
			_ = cmd.Process.Signal(sig)
			err := cmd.Wait()
			ee, ok := err.(*exec.ExitError)
			if !ok || ee.ExitCode() != 128+int(sig) {
				t.Errorf("exit: %v, want status %d", err, 128+int(sig))
			}
			assertEmptyDir(t, base)
		})
	}
}
