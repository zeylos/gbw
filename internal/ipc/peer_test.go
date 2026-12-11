package ipc

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const childEnv = "GBW_IPC_TEST_CHILD"

func TestMain(m *testing.M) {
	switch os.Getenv(childEnv) {
	case "dial":
		childDial(os.Getenv("GBW_IPC_TEST_PATH"))
		return
	case "serve":
		childServe()
		return
	}
	os.Exit(m.Run())
}

func childDial(path string) {
	c, err := net.Dial("unix", path)
	if err != nil {
		fmt.Println("DIALERR", err)
		return
	}
	defer c.Close()
	c.Write([]byte(`{"type":"decrypt","cipherstring":"x"}` + "\n"))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, err := io.ReadAll(c)
	if len(b) > 0 {
		fmt.Printf("DATA %q\n", b)
		return
	}
	fmt.Println("NODATA", err)
}

func childServe() {
	d, err := os.MkdirTemp("/tmp", "gis")
	if err != nil {
		fmt.Println("FAIL", err)
		return
	}
	defer os.RemoveAll(d)
	l, err := Listen(filepath.Join(d, "s"))
	if err != nil {
		fmt.Println("FAIL", err)
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { io.Copy(io.Discard, os.Stdin); cancel() }()
	fmt.Println("READY", l.Path())
	l.Serve(ctx, echoHandler())
}

func asNobody(t *testing.T, env ...string) *exec.Cmd {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("/tmp", "gip")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	os.Chmod(dir, 0o755)
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "t.test")
	if err := os.WriteFile(bin, data, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin)
	cmd.Dir = dir
	cmd.Env = append([]string{"PATH=/usr/bin:/bin"}, env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	return cmd
}

func TestServerRejectsOtherUID(t *testing.T) {
	var calls atomic.Int64
	h := HandlerFunc(func(context.Context, *Conn, Request) Response { calls.Add(1); return Ack() })
	s := start(t, h, nil)
	dir := filepath.Dir(s.path)
	if err := os.Chmod(dir, 0o711); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(s.path, 0o666); err != nil {
		t.Fatal(err)
	}
	cmd := asNobody(t, childEnv+"=dial", "GBW_IPC_TEST_PATH="+s.path)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("child: %v", err)
	}
	got := strings.TrimSpace(string(out))
	if !strings.HasPrefix(got, "NODATA") {
		t.Fatalf("child output %q", got)
	}
	if calls.Load() != 0 {
		t.Error("handler called for a foreign uid")
	}
	// Root is a foreign peer for a server that runs as root only when
	// the uids differ; here server and test client share the uid.
	c, err := Dial(s.path)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

func TestClientRejectsOtherUIDServer(t *testing.T) {
	cmd := asNobody(t, childEnv+"=serve")
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { stdin.Close(); cmd.Wait() }()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "READY ") {
		t.Fatalf("child: %q %v", line, err)
	}
	path := strings.TrimSpace(strings.TrimPrefix(line, "READY "))
	if _, err := Dial(path); !errors.Is(err, ErrUntrustedPeer) {
		t.Fatalf("want ErrUntrustedPeer, got %v", err)
	}
}
