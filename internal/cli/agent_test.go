package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/zeylos/gbw/internal/agentproc"
)

type blockServer struct{ ready chan struct{} }

func (b *blockServer) Ready() <-chan struct{} { return b.ready }
func (b *blockServer) Serve(ctx context.Context) error {
	close(b.ready)
	<-ctx.Done()
	return nil
}

func agentTestEnv(t *testing.T) {
	t.Helper()
	tmp, err := os.MkdirTemp("", "gb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(tmp) })
	t.Setenv("HOME", tmp)
	t.Setenv("GBW_PROFILE", "x")
	os.Unsetenv("GBW_PROFILE")
	for _, k := range []string{"XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_RUNTIME_DIR"} {
		d := filepath.Join(tmp, k)
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv(k, d)
	}
	old := unix.Umask(0o022)
	unix.Umask(old)
	t.Cleanup(func() { unix.Umask(old) })
}

func TestAgentCommandIsHidden(t *testing.T) {
	cmd := NewRootCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--help"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "\n  agent ") {
		t.Fatalf("help lists the agent command:\n%s", out.String())
	}
	if c, _, err := cmd.Find([]string{"agent"}); err != nil || c.Name() != "agent" || c.Flags().Lookup("no-daemonize") == nil {
		t.Fatalf("agent command: %v %v", c, err)
	}
}

func TestAgentCommandServerError(t *testing.T) {
	agentTestEnv(t)
	old := newAgentServer
	t.Cleanup(func() { newAgentServer = old })
	newAgentServer = func(agentproc.ServerOptions) (agentproc.Server, error) { return nil, errors.New("no core") }
	var out, errb bytes.Buffer
	if code := Execute([]string{"--profile", "p", "agent", "--no-daemonize"}, &out, &errb); code != 1 {
		t.Fatalf("exit code %d", code)
	}
	if !strings.Contains(errb.String(), "no core") {
		t.Fatalf("stderr %q", errb.String())
	}
}

func TestAgentCommandAlreadyRunningExits23(t *testing.T) {
	agentTestEnv(t)
	oldNew, oldExit := newAgentServer, exitProcess
	t.Cleanup(func() { newAgentServer, exitProcess = oldNew, oldExit })
	first := &blockServer{ready: make(chan struct{})}
	newAgentServer = func(agentproc.ServerOptions) (agentproc.Server, error) { return first, nil }
	done := make(chan int, 1)
	go func() {
		var o, e bytes.Buffer
		done <- Execute([]string{"--profile", "p", "agent", "--no-daemonize"}, &o, &e)
	}()
	<-first.ready

	var got int
	exitProcess = func(c int) { got = c }
	var out, errb bytes.Buffer
	Execute([]string{"--profile", "p", "agent", "--no-daemonize"}, &out, &errb)
	if got != agentproc.ExitAlreadyRunning {
		t.Fatalf("exit code %d", got)
	}
	syscall.Kill(os.Getpid(), syscall.SIGTERM)
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("first agent exit code %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first agent did not stop")
	}
}
