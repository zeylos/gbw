package pinentry

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	envHelper = "GBW_PINENTRY_HELPER"
	envOut    = "GBW_PINENTRY_OUT"
)

var fakeBin string

func TestMain(m *testing.M) {
	if mode := os.Getenv(envHelper); mode != "" {
		helperMain(mode)
		os.Exit(0)
	}
	dir, err := os.MkdirTemp("", "pinentry-test-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fakeBin = filepath.Join(dir, "fakepinentry")
	build := exec.Command("go", "build", "-o", fakeBin, "github.com/zeylos/gbw/internal/testutil/fakepinentry/cmd/fakepinentry")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build fakepinentry: %v\n%s", err, out)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// helperMain is a small pinentry that the test binary runs when envHelper is set.
// Modes: dump, long:N, hang, message, messageclose, byehang.
func helperMain(mode string) {
	out := os.Getenv(envOut)
	in := bufio.NewReader(os.Stdin)
	fmt.Println("OK greeting")
	if mode == "dump" {
		b, _ := json.Marshal(map[string]any{"argv": os.Args[1:], "env": os.Environ()})
		_ = os.WriteFile(out, b, 0o600)
	}
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			return
		}
		cmd, _, _ := strings.Cut(strings.TrimSuffix(line, "\n"), " ")
		switch {
		case cmd == "BYE":
			fmt.Println("OK bye")
			if mode == "byehang" {
				time.Sleep(time.Minute)
			}
			return
		case cmd == "GETPIN" && mode == "hang", cmd == "CONFIRM" && mode == "message":
			recordPids(out)
			time.Sleep(time.Minute)
			return
		case cmd == "CONFIRM" && mode == "messageclose":
			recordPids(out)
			fmt.Println("ERR 83886179 closed")
			return
		case cmd == "GETPIN" && strings.HasPrefix(mode, "long:"):
			n, _ := strconv.Atoi(strings.TrimPrefix(mode, "long:"))
			for left := n; left > 0; left -= 900 {
				fmt.Println("D " + strings.Repeat("a", min(left, 900)))
			}
			fmt.Println("OK")
		case cmd == "GETPIN":
			fmt.Println("D secret")
			fmt.Println("OK")
		default:
			fmt.Println("OK")
		}
	}
}

func recordPids(path string) {
	gc := exec.Command("sleep", "300")
	_ = gc.Start()
	_ = os.WriteFile(path, []byte(fmt.Sprintf("%d\n%d\n", os.Getpid(), gc.Process.Pid)), 0o600)
}

// helperProgram returns the path of a program that runs the test binary as a helper in the given mode.
func helperProgram(t *testing.T, mode string) (program, outFile string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	outFile = filepath.Join(dir, "out")
	script := filepath.Join(dir, "pinentry-helper")
	body := fmt.Sprintf("#!/bin/sh\nexec env %s=%s %s=%s %q \"$@\"\n", envHelper, mode, envOut, outFile, exe)
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	return script, outFile
}

func readPids(t *testing.T, path string) (pid, grandchild int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		b, err := os.ReadFile(path)
		if f := strings.Fields(string(b)); err == nil && len(f) == 2 {
			pid, _ = strconv.Atoi(f[0])
			grandchild, _ = strconv.Atoi(f[1])
			return pid, grandchild
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("helper did not record its pids")
	return 0, 0
}

// procState returns the state letter of a process, or 0 when the process does not exist.
func procState(pid int) byte {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	s := string(b)
	return s[strings.LastIndexByte(s, ')')+2]
}

func waitGone(t *testing.T, label string, pid int, allowZombie bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st := procState(pid)
		if st == 0 || (allowZombie && st == 'Z') {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s (pid %d) is still there, state %c", label, pid, procState(pid))
}
