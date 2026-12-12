package agentproc_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/zeylos/gbw/internal/agentproc"
	"github.com/zeylos/gbw/internal/dirs"
	"github.com/zeylos/gbw/internal/ipc"
)

const (
	devVersion   = "0.0.0-dev"
	otherVersion = "9.9.9-test"
	stubbornEnv  = "GBW_TEST_STUBBORN"
)

var (
	buildDir  string
	gbwBin    string
	otherBin  string
	buildErr  error
	moduleDir string
)

func TestMain(m *testing.M) {
	if os.Getenv(stubbornEnv) != "" {
		stubbornHelper()
		return
	}
	code := 1
	func() {
		var err error
		buildDir, err = os.MkdirTemp("", "gbwbin")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return
		}
		defer os.RemoveAll(buildDir)
		if buildDir, err = filepath.EvalSymlinks(buildDir); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return
		}
		moduleDir, _ = filepath.Abs("../..")
		gbwBin = filepath.Join(buildDir, "gbw")
		otherBin = filepath.Join(buildDir, "gbw-other")
		buildErr = build(gbwBin, "")
		if buildErr == nil {
			buildErr = build(otherBin, "-X github.com/zeylos/gbw/internal/version.version="+otherVersion)
		}
		code = m.Run()
		if left := agentPIDs(); len(left) > 0 && code == 0 {
			fmt.Fprintf(os.Stderr, "leftover agent processes: %v\n", left)
			for _, p := range left {
				syscall.Kill(p, syscall.SIGKILL)
			}
			code = 1
		}
	}()
	os.Exit(code)
}

// build compiles gbw without cgo. It uses the real agent when internal/agent exists, else the fake agent.
func build(out, ldflags string) error {
	// Without VCS data the binary has the same version string as the test process.
	args := []string{"build", "-buildvcs=false", "-o", out}
	if _, err := os.Stat(filepath.Join(moduleDir, "internal", "agent")); err != nil {
		args = append(args, "-tags", "gbwfakeagent")
	}
	if ldflags != "" {
		args = append(args, "-ldflags", ldflags)
	}
	args = append(args, "./cmd/gbw")
	cmd := exec.Command("go", args...)
	cmd.Dir = moduleDir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("go build: %v\n%s", err, b)
	}
	return nil
}

// agentPIDs lists the processes that run one of the test binaries.
func agentPIDs() []int {
	if runtime.GOOS != "linux" || buildDir == "" {
		return nil
	}
	ents, _ := os.ReadDir("/proc")
	var pids []int
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		// The agent is not dumpable, so a non-root user cannot read /proc/<pid>/exe.
		cmdline, err := os.ReadFile("/proc/" + e.Name() + "/cmdline")
		if err != nil {
			continue
		}
		argv0, _, _ := strings.Cut(string(cmdline), "\x00")
		if argv0 == gbwBin || argv0 == otherBin {
			if b, _ := os.ReadFile("/proc/" + e.Name() + "/stat"); bytes.Contains(b, []byte(") Z ")) {
				continue
			}
			pids = append(pids, pid)
		}
	}
	return pids
}

func needBinary(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("process tests need /proc")
	}
	if buildErr != nil {
		t.Fatal(buildErr)
	}
}

// startable returns paths and options, and stops the agent at the end of the test.
func startable(t *testing.T) (dirs.Paths, agentproc.EnsureOptions) {
	t.Helper()
	needBinary(t)
	paths := testPaths(t)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = agentproc.Stop(ctx, paths)
		b, err := os.ReadFile(paths.PIDFile())
		if err != nil {
			return
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil {
			return
		}
		for _, p := range agentPIDs() {
			if p == pid {
				syscall.Kill(p, syscall.SIGKILL)
			}
		}
	})
	return paths, agentproc.EnsureOptions{Profile: testProfile, Paths: paths, Version: devVersion, Executable: gbwBin}
}

func pidOf(t *testing.T, paths dirs.Paths) int {
	t.Helper()
	b, err := os.ReadFile(paths.PIDFile())
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatalf("pidfile %q", b)
	}
	return pid
}

func waitGone(t *testing.T, pid int) {
	t.Helper()
	for range 500 {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil || bytes.Contains(b, []byte(") Z ")) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("process %d still runs", pid)
}

func TestEnsureStartsAndReuses(t *testing.T) {
	paths, o := startable(t)
	ctx := context.Background()
	if agentproc.Running(paths) {
		t.Fatal("agent runs before Ensure")
	}
	if st, err := agentproc.Status(ctx, paths); err != nil || st != (ipc.StatusInfo{}) {
		t.Fatalf("status without agent: %+v %v", st, err)
	}
	if err := agentproc.Ensure(ctx, o); err != nil {
		t.Fatal(err)
	}
	pid := pidOf(t, paths)
	if err := agentproc.Ensure(ctx, o); err != nil {
		t.Fatal(err)
	}
	if pidOf(t, paths) != pid {
		t.Fatal("second Ensure started a new agent")
	}
	if !agentproc.Running(paths) {
		t.Fatal("Running is false")
	}
	if st, err := agentproc.Status(ctx, paths); err != nil || st.Profile != testProfile {
		t.Fatalf("status %+v %v", st, err)
	}
	if n := len(agentPIDs()); n != 1 {
		t.Fatalf("%d agent processes", n)
	}
}

func TestEnsureParallelStartsOneAgent(t *testing.T) {
	paths, o := startable(t)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- agentproc.Ensure(context.Background(), o)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	var n int
	for range 200 {
		if n = len(agentPIDs()); n == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if n != 1 {
		t.Fatalf("%d agent processes", n)
	}
	_ = paths
}

func TestStopRemovesSocketAndPidfile(t *testing.T) {
	paths, o := startable(t)
	ctx := context.Background()
	if err := agentproc.Stop(ctx, paths); err != nil {
		t.Fatalf("Stop without agent: %v", err)
	}
	if err := agentproc.Ensure(ctx, o); err != nil {
		t.Fatal(err)
	}
	pid := pidOf(t, paths)
	if err := agentproc.Stop(ctx, paths); err != nil {
		t.Fatal(err)
	}
	waitGone(t, pid)
	for _, p := range []string{paths.Socket(), paths.PIDFile()} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s still exists: %v", p, err)
		}
	}
	if err := agentproc.Stop(ctx, paths); err != nil {
		t.Fatalf("second Stop: %v", err)
	}
}

func TestVersionMismatchRestartsAgent(t *testing.T) {
	paths, o := startable(t)
	ctx := context.Background()
	old := o
	old.Executable, old.Version = otherBin, otherVersion
	if err := agentproc.Ensure(ctx, old); err != nil {
		t.Fatal(err)
	}
	pid := pidOf(t, paths)
	var notice bytes.Buffer
	o.Stderr = &notice
	if err := agentproc.Ensure(ctx, o); err != nil {
		t.Fatalf("Ensure after upgrade: %v", err)
	}
	waitGone(t, pid)
	want := "gbw: the agent had version " + otherVersion + "; started a new agent with version " + devVersion + "\n"
	if notice.String() != want {
		t.Fatalf("notice %q", notice.String())
	}
	if v, err := agentproc.AgentVersion(ctx, paths.Socket()); err != nil || v != devVersion {
		t.Fatalf("version %q %v", v, err)
	}
	notice.Reset()
	if err := agentproc.Ensure(ctx, o); err != nil || notice.Len() != 0 {
		t.Fatalf("second Ensure: %v, notice %q", err, notice.String())
	}
}

func TestVersionMismatchRestartsOnce(t *testing.T) {
	paths, o := startable(t)
	ctx := context.Background()
	old := o
	old.Executable, old.Version = otherBin, otherVersion
	if err := agentproc.Ensure(ctx, old); err != nil {
		t.Fatal(err)
	}
	pid := pidOf(t, paths)
	// The new agent is the same program, so it reports the old version again.
	o.Executable = otherBin
	var notice bytes.Buffer
	o.Stderr = &notice
	err := agentproc.Ensure(ctx, o)
	want := "client protocol version is " + devVersion + " but agent protocol version is " + otherVersion
	if err == nil || err.Error() != want {
		t.Fatalf("got %v", err)
	}
	if notice.Len() != 0 {
		t.Fatalf("notice %q", notice.String())
	}
	if newPID, err := os.ReadFile(paths.PIDFile()); err == nil && strings.TrimSpace(string(newPID)) == strconv.Itoa(pid) {
		t.Fatal("agent was not restarted")
	}
	waitGone(t, pid)
	if n := len(agentPIDs()); n != 0 {
		for range 200 {
			if n = len(agentPIDs()); n == 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if n != 0 {
			t.Fatalf("%d agent processes after the failed restart", n)
		}
	}
}

func TestVersionMismatchParallelRestartsOnce(t *testing.T) {
	paths, o := startable(t)
	ctx := context.Background()
	old := o
	old.Executable, old.Version = otherBin, otherVersion
	if err := agentproc.Ensure(ctx, old); err != nil {
		t.Fatal(err)
	}
	var notices [6]bytes.Buffer
	errs := make(chan error, len(notices))
	for i := range notices {
		oi := o
		oi.Stderr = &notices[i]
		go func() { errs <- agentproc.Ensure(ctx, oi) }()
	}
	for range notices {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	var n int
	for i := range notices {
		if notices[i].Len() > 0 {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d notices, want 1", n)
	}
	if v, err := agentproc.AgentVersion(ctx, paths.Socket()); err != nil || v != devVersion {
		t.Fatalf("version %q %v", v, err)
	}
}

func TestDaemonProcessAttributes(t *testing.T) {
	paths, o := startable(t)
	t.Setenv("LD_PRELOAD", "/nonexistent/evil.so")
	t.Setenv("SSH_AUTH_SOCK", "/tmp/ssh-secret")
	t.Setenv("GODEBUG", "madvdontneed=1")
	t.Setenv("SECRET_TOKEN", "hunter2")
	// A marker in agent.out must survive: the log files are appended, not truncated.
	if err := dirs.EnsurePrivateDir(paths.Data); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.AgentStdout(), []byte("marker\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := agentproc.Ensure(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	pid := pidOf(t, paths)
	proc := fmt.Sprintf("/proc/%d/", pid)

	if sid, err := unix.Getsid(pid); err != nil || sid != pid {
		t.Fatalf("session id %d (err %v), want %d", sid, err, pid)
	}
	// A non-dumpable process makes cwd, fd and environ readable by root only.
	inspect := os.Geteuid() == 0
	if inspect {
		if cwd, _ := os.Readlink(proc + "cwd"); cwd != "/" {
			t.Fatalf("cwd %q", cwd)
		}
		if in, _ := os.Readlink(proc + "fd/0"); in != "/dev/null" {
			t.Fatalf("stdin %q", in)
		}
		if out, _ := os.Readlink(proc + "fd/1"); out != paths.AgentStdout() {
			t.Fatalf("stdout %q", out)
		}
		if e, _ := os.Readlink(proc + "fd/2"); e != paths.AgentStderr() {
			t.Fatalf("stderr %q", e)
		}
	} else {
		if _, err := os.Readlink(proc + "exe"); !errors.Is(err, fs.ErrPermission) {
			t.Fatalf("exe readlink error %v, want a permission error (agent must not be dumpable)", err)
		}
		t.Log("not root: the cwd, fd and environ checks need root")
	}
	for _, p := range []string{paths.AgentStdout(), paths.AgentStderr(), paths.PIDFile()} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", p, fi, err)
		}
	}
	if b, _ := os.ReadFile(paths.AgentStdout()); !strings.HasPrefix(string(b), "marker\n") {
		t.Fatalf("agent.out was truncated: %q", b)
	}
	if inspect {
		env, err := os.ReadFile(proc + "environ")
		if err != nil {
			t.Fatal(err)
		}
		vars := strings.Split(string(env), "\x00")
		for _, bad := range []string{"LD_PRELOAD=", "SSH_AUTH_SOCK=", "GODEBUG=", "SECRET_TOKEN="} {
			for _, v := range vars {
				if strings.HasPrefix(v, bad) {
					t.Fatalf("agent environment has %s", bad)
				}
			}
		}
		if !contains(vars, "GOTRACEBACK=none") || !contains(vars, "HOME="+os.Getenv("HOME")) {
			t.Fatalf("agent environment %q", vars)
		}
	}
	// Dumpable cannot be read as root (the /proc owner is root anyway), so
	// the test reads the core file limit that HardenProcess sets in the same call.
	lim, _ := os.ReadFile(proc + "limits")
	var core string
	for _, l := range strings.Split(string(lim), "\n") {
		if strings.HasPrefix(l, "Max core file size") {
			core = strings.Join(strings.Fields(l), " ")
		}
	}
	if core != "Max core file size 0 0 bytes" {
		t.Fatalf("core limit line %q", core)
	}
}

func contains(vars []string, v string) bool {
	for _, x := range vars {
		if x == v {
			return true
		}
	}
	return false
}

func runForeground(t *testing.T) (*exec.Cmd, *bytes.Buffer) {
	t.Helper()
	cmd := exec.Command(gbwBin, "--profile", testProfile, "agent", "--no-daemonize")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	return cmd, &stderr
}

func waitRunning(t *testing.T, paths dirs.Paths) {
	t.Helper()
	for range 500 {
		if agentproc.Running(paths) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("agent did not start")
}

func TestSigtermExitsZeroAndRemovesFiles(t *testing.T) {
	needBinary(t)
	paths := testPaths(t)
	cmd, _ := runForeground(t)
	waitRunning(t, paths)
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("exit: %v", err)
	}
	for _, p := range []string{paths.Socket(), paths.PIDFile()} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s still exists: %v", p, err)
		}
	}
}

func TestSecondForegroundAgentExits23(t *testing.T) {
	needBinary(t)
	paths := testPaths(t)
	runForeground(t)
	waitRunning(t, paths)
	cmd := exec.Command(gbwBin, "--profile", testProfile, "agent", "--no-daemonize")
	err := cmd.Run()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 23 {
		t.Fatalf("second agent: %v", err)
	}
}

func TestEnsureReportsStartupErrorWithDirectory(t *testing.T) {
	paths, o := startable(t)
	if err := dirs.EnsurePrivateDir(paths.Runtime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(paths.Runtime, 0o755); err != nil {
		t.Fatal(err)
	}
	err := agentproc.Ensure(context.Background(), o)
	if err == nil || !strings.Contains(err.Error(), paths.Runtime) {
		t.Fatalf("got %v", err)
	}
}

func writeScript(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "agent.sh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestStarterProtocolFailures(t *testing.T) {
	needBinary(t)
	cases := []struct {
		name, script, want string
	}{
		{"early death", "exit 3", "failed to run the agent"},
		{"startup text", `printf '\001boom text' >&3; exit 1`, "boom text"},
		{"timeout", "exec sleep 30", "not ready"},
		{"lost race without agent", "exit 23", "not running"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			defer agentproc.SetTimeouts(500*time.Millisecond, time.Second, time.Second)()
			paths := testPaths(t)
			o := agentproc.EnsureOptions{Profile: testProfile, Paths: paths, Version: devVersion, Executable: writeScript(t, c.script)}
			err := agentproc.Ensure(context.Background(), o)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want text %q", err, c.want)
			}
		})
	}
}

func TestExecutableMustResolve(t *testing.T) {
	paths := testPaths(t)
	o := agentproc.EnsureOptions{Profile: testProfile, Paths: paths, Version: devVersion, Executable: "/nonexistent/gbw"}
	if err := agentproc.Ensure(context.Background(), o); err == nil {
		t.Fatal("unresolvable executable accepted")
	}
	o.Executable = t.TempDir()
	if err := agentproc.Ensure(context.Background(), o); err == nil {
		t.Fatal("directory accepted as executable")
	}
}

func TestEnsureCancelledContext(t *testing.T) {
	paths := testPaths(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	o := agentproc.EnsureOptions{Profile: testProfile, Paths: paths, Version: devVersion, Executable: "/bin/true"}
	if err := agentproc.Ensure(ctx, o); err == nil {
		t.Fatal("cancelled context accepted")
	}
}

// stubbornHelper is an agent process that ignores quit and ends only at SIGTERM.
func stubbornHelper() {
	p, err := dirs.ForProfile(testProfile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	err = agentproc.RunDaemon(context.Background(), agentproc.DaemonOptions{
		Profile: testProfile, Paths: p, Version: devVersion, Foreground: true,
		NewServer: func(o agentproc.ServerOptions) (agentproc.Server, error) {
			return &stubborn{o: o, ready: make(chan struct{})}, nil
		},
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

type stubborn struct {
	o     agentproc.ServerOptions
	ready chan struct{}
}

func (s *stubborn) Ready() <-chan struct{} { return s.ready }

func (s *stubborn) Serve(ctx context.Context) error {
	l, err := ipc.Listen(s.o.Paths.Socket())
	if err != nil {
		return err
	}
	defer l.Close()
	close(s.ready)
	return l.Serve(ctx, ipc.HandlerFunc(func(context.Context, *ipc.Conn, ipc.Request) ipc.Response { return ipc.Ack() }))
}

func TestStopEscalatesToSigterm(t *testing.T) {
	needBinary(t)
	paths := testPaths(t)
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), stubbornEnv+"=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	waitRunning(t, paths)
	defer agentproc.SetTimeouts(time.Second, 300*time.Millisecond, 5*time.Second)()
	if err := agentproc.Stop(context.Background(), paths); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("helper exit: %v", err)
	}
}
