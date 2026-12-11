package sshagent

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/dirs"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func TestSocketMode(t *testing.T) {
	path, _ := startServer(t, newFake(), nil)
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 || fi.Mode()&os.ModeSocket == 0 {
		t.Errorf("mode %v", fi.Mode())
	}
}

func TestNonPrivateDirectoryRefused(t *testing.T) {
	d := t.TempDir()
	os.Chmod(d, 0o755)
	if _, err := Listen(filepath.Join(d, "s")); err == nil {
		t.Fatal("listen in a world readable directory")
	}
}

func TestLiveSocketNotStolen(t *testing.T) {
	path, _ := startServer(t, newFake(), nil)
	if _, err := Listen(path); err == nil {
		t.Fatal("a second listener took a live socket")
	}
	if _, err := net.Dial("unix", path); err != nil {
		t.Fatalf("the live socket broke: %v", err)
	}
}

func TestStaleSocketReplaced(t *testing.T) {
	dir := privateDir(t)
	path := filepath.Join(dir, "s")
	l, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	// Leave the file behind as a crash does.
	l.bound.Listener.Close()
	l2, err := Listen(path)
	if err != nil {
		t.Fatalf("stale socket not replaced: %v", err)
	}
	l2.Close()
	if _, err := os.Lstat(path); err == nil {
		t.Error("socket file stays after close")
	}
}

func TestRegularFileNotRemoved(t *testing.T) {
	dir := privateDir(t)
	path := filepath.Join(dir, "s")
	os.WriteFile(path, []byte("x"), 0o600)
	if _, err := Listen(path); err == nil {
		t.Fatal("listen over a regular file")
	}
	if b, _ := os.ReadFile(path); string(b) != "x" {
		t.Error("file changed")
	}
}

func TestSocketRemovedOnStop(t *testing.T) {
	path := filepath.Join(privateDir(t), "s")
	l, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- l.Serve(ctx, newFake()) }()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); err == nil {
		t.Error("socket stays")
	}
}

func TestPathTooLong(t *testing.T) {
	if _, err := Listen(filepath.Join(privateDir(t), strings.Repeat("a", 120))); err == nil {
		t.Fatal("long path accepted")
	}
	_ = dirs.ErrSocketPath
}

// TestOtherUIDRefused runs a client as uid 65534. It needs root.
func TestOtherUIDRefused(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if os.Getenv("SSHAGENT_CHILD") != "" {
		return
	}
	f := newFake(newEd25519(t, "e", "k"))
	path, _ := startServer(t, f, nil)
	if err := os.Chmod(filepath.Dir(path), 0o711); err != nil {
		t.Skip(err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Skip(err)
	}
	// ssh-keygen -Y sign needs no helper binary; use the test binary itself.
	exe, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	pubDir, err := os.MkdirTemp("", "child")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(pubDir) })
	pub := filepath.Join(pubDir, "child.test")
	if data, err := os.ReadFile(exe); err != nil || os.WriteFile(pub, data, 0o755) != nil {
		t.Skip("cannot copy the test binary")
	}
	os.Chmod(pubDir, 0o755)
	cmd := exec.Command(pub, "-test.run=TestChildClient")
	cmd.Env = append(os.Environ(), "SSHAGENT_CHILD="+path)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	out, err := cmd.CombinedOutput()
	if err != nil && strings.Contains(string(out), "permission denied") {
		t.Skipf("test binary not executable by uid 65534: %s", out)
	}
	if !strings.Contains(string(out), "CHILD-RESULT list-failed") {
		t.Fatalf("child was served: %v\n%s", err, out)
	}
	if !strings.Contains(f.logText(), "refused") {
		t.Errorf("no refusal in log: %s", f.logText())
	}
}

func TestChildClient(t *testing.T) {
	path := os.Getenv("SSHAGENT_CHILD")
	if path == "" {
		t.Skip("helper process")
	}
	c, err := net.Dial("unix", path)
	if err != nil {
		fmt.Println("CHILD-RESULT dial-failed", err)
		return
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := agent.NewClient(c).List(); err != nil {
		fmt.Println("CHILD-RESULT list-failed")
		return
	}
	fmt.Println("CHILD-RESULT served")
}

func heapAlloc() uint64 {
	var m runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m)
	return m.TotalAlloc
}

func TestOversizedMessage(t *testing.T) {
	for _, size := range []uint32{0xFFFFFFFF, 1 << 30, MaxMessage + 1, 16 << 20} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			path, _ := startServer(t, newFake(newEd25519(t, "e", "k")), nil)
			c, err := net.Dial("unix", path)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			before := heapAlloc()
			var hdr [4]byte
			binary.BigEndian.PutUint32(hdr[:], size)
			c.Write(hdr[:])
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
			if n, err := c.Read(make([]byte, 16)); err == nil || n != 0 {
				t.Fatalf("connection stays open: %d %v", n, err)
			}
			if grew := heapAlloc() - before; grew > 4<<20 {
				t.Errorf("the server allocated %d bytes", grew)
			}
		})
	}
}

func TestLargestMessageWorks(t *testing.T) {
	ed := newEd25519(t, "e", "k")
	path, _ := startServer(t, newFake(ed), nil)
	cl, _ := dialClient(t, path)
	data := make([]byte, MaxMessage-200)
	if _, err := cl.Sign(ed.pub, data); err != nil {
		t.Fatal(err)
	}
}

func TestIdleTimeout(t *testing.T) {
	path, _ := startServer(t, newFake(), func(l *Listener) { l.Idle = 150 * time.Millisecond })
	c, _ := net.Dial("unix", path)
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("data from idle connection")
	}
	if time.Since(start) > 3*time.Second {
		t.Error("idle connection lived too long")
	}
}

func TestSlowMessageTimeout(t *testing.T) {
	path, _ := startServer(t, newFake(), func(l *Listener) { l.Frame = 150 * time.Millisecond })
	c, _ := net.Dial("unix", path)
	defer c.Close()
	c.Write([]byte{0, 0, 0, 10, 11})
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("data from a stalled message")
	}
}

func TestIdleConnectionServesAfterPause(t *testing.T) {
	ed := newEd25519(t, "e", "k")
	path, _ := startServer(t, newFake(ed), func(l *Listener) { l.Idle = 2 * time.Second })
	cl, _ := dialClient(t, path)
	cl.List()
	time.Sleep(300 * time.Millisecond)
	if _, err := cl.List(); err != nil {
		t.Fatal(err)
	}
}

func TestGarbageAndTruncated(t *testing.T) {
	ed := newEd25519(t, "e", "k")
	f := newFake(ed)
	path, _ := startServer(t, f, nil)
	inputs := [][]byte{
		{}, {0}, {0, 0, 0}, {0, 0, 0, 0}, {0, 0, 0, 1}, {0, 0, 0, 1, 255}, {0, 0, 0, 5, 13, 1},
		{0, 0, 0, 2, 13, 0}, []byte("GET / HTTP/1.1\r\n\r\n"), make([]byte, 5000),
		{0, 0, 0, 9, 13, 0, 0, 0, 1, 0, 0, 0, 0},
	}
	for i, in := range inputs {
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		c.Write(in)
		c.(*net.UnixConn).CloseWrite()
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 4096)
		for {
			if _, err := c.Read(buf); err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					t.Errorf("input %d: connection not closed", i)
				}
				break
			}
		}
		c.Close()
	}
	cl, _ := dialClient(t, path)
	if _, err := cl.List(); err != nil {
		t.Fatalf("server broken: %v", err)
	}
}

func TestParallelConnections(t *testing.T) {
	ed := newEd25519(t, "e", "k")
	rk := newRSA(t, "r", "r", 3072)
	f := newFake(ed, rk)
	path, _ := startServer(t, f, nil)
	var wg sync.WaitGroup
	errs := make(chan error, 200)
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, err := net.DialTimeout("unix", path, 20*time.Second)
			if err != nil {
				errs <- err
				return
			}
			defer c.Close()
			cl := agent.NewClient(c)
			data := []byte(fmt.Sprint("d", i))
			k := ssh.PublicKey(ed.pub)
			var flags agent.SignatureFlags
			if i%2 == 1 {
				k, flags = rk.pub, agent.SignatureFlagRsaSha256
			}
			sig, err := cl.SignWithFlags(k, data, flags)
			if err != nil {
				errs <- err
				return
			}
			if err := k.Verify(data, sig); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestConnectionLimit(t *testing.T) {
	path, _ := startServer(t, newFake(), func(l *Listener) { l.MaxConns = 2 })
	var cs []net.Conn
	for i := 0; i < 2; i++ {
		c, _ := net.Dial("unix", path)
		cs = append(cs, c)
		c.Write([]byte{0, 0})
	}
	defer func() {
		for _, c := range cs {
			c.Close()
		}
	}()
	time.Sleep(100 * time.Millisecond)
	c, _ := net.Dial("unix", path)
	defer c.Close()
	c.SetDeadline(time.Now().Add(300 * time.Millisecond))
	agent.NewClient(c).List()
	// The third client waits in the backlog until a slot is free.
	c.Close()
	cs[0].Close()
	c2, _ := net.Dial("unix", path)
	defer c2.Close()
	c2.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := agent.NewClient(c2).List(); err != nil {
		t.Fatalf("no slot after close: %v", err)
	}
}
