package ipc

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/dirs"
)

func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "gi")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func echoHandler() Handler {
	return HandlerFunc(func(ctx context.Context, c *Conn, r Request) Response {
		switch r.Action.Type {
		case ActionDecrypt:
			return Response{Type: RespDecrypt, Plaintext: "plain:" + r.Action.Cipherstring}
		case ActionVersion:
			return Response{Type: RespVersion, Version: "test"}
		}
		return Ack()
	})
}

type srv struct {
	l      *Listener
	path   string
	cancel context.CancelFunc
	done   chan error
	once   sync.Once
}

func start(t *testing.T, h Handler, tweak func(*Listener)) *srv {
	t.Helper()
	path := filepath.Join(shortDir(t), "s")
	l, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Logf = func(string, ...any) {}
	if tweak != nil {
		tweak(l)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &srv{l: l, path: path, cancel: cancel, done: make(chan error, 1)}
	go func() { s.done <- l.Serve(ctx, h) }()
	t.Cleanup(func() { s.stop(t) })
	return s
}

func (s *srv) stop(t *testing.T) {
	s.cancel()
	s.once.Do(func() {
		select {
		case <-s.done:
		case <-time.After(5 * time.Second):
			t.Error("Serve did not return")
		}
	})
}

func rawDial(t *testing.T, path string) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(15 * time.Second))
	return c
}

func readResp(t *testing.T, c net.Conn) (Response, error) {
	t.Helper()
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil {
		return Response{}, err
	}
	return DecodeResponse(line[:len(line)-1])
}

func TestClientServerAllActions(t *testing.T) {
	s := start(t, echoHandler(), nil)
	c, err := Dial(s.path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i, req := range requestCases {
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		switch req.Action.Type {
		case ActionDecrypt:
			if resp.Type != RespDecrypt || resp.Plaintext != "plain:"+req.Action.Cipherstring {
				t.Errorf("case %d: %+v", i, resp)
			}
		case ActionVersion:
			if resp.Version != "test" {
				t.Errorf("case %d: %+v", i, resp)
			}
		default:
			if resp.Type != RespAck {
				t.Errorf("case %d: %+v", i, resp)
			}
		}
	}
	c.Wipe()
}

func TestConnValuesAndPeer(t *testing.T) {
	type key struct{}
	h := HandlerFunc(func(ctx context.Context, c *Conn, r Request) Response {
		n, _ := c.Value(key{}).(int)
		c.SetValue(key{}, n+1)
		if c.PeerUID != os.Geteuid() || c.PeerPID != os.Getpid() {
			return Errorf("bad peer %d %d", c.PeerUID, c.PeerPID)
		}
		if want := PeerCommand(os.Getpid()); c.PeerCmd != want || (runtime.GOOS == "linux" && want == "") {
			return Errorf("bad peer command %q", c.PeerCmd)
		}
		return Response{Type: RespVersion, Version: strings.Repeat("x", n+1)}
	})
	s := start(t, h, nil)
	for conn := 0; conn < 2; conn++ {
		c, err := Dial(s.path)
		if err != nil {
			t.Fatal(err)
		}
		for i := 1; i <= 3; i++ {
			r, err := c.Do(Request{Action: Action{Type: ActionVersion}})
			if err != nil || r.Version != strings.Repeat("x", i) {
				t.Fatalf("%v %+v", err, r)
			}
		}
		c.Close()
	}
}

func TestServerAttacks(t *testing.T) {
	const marker = "LEAKMARKER77"
	s := start(t, echoHandler(), nil)
	cases := []struct {
		name  string
		write func(c net.Conn)
	}{
		{"empty line", func(c net.Conn) { c.Write([]byte("\n")) }},
		{"unknown type", func(c net.Conn) { c.Write([]byte(`{"type":"` + marker + `"}` + "\n")) }},
		{"unknown field", func(c net.Conn) { c.Write([]byte(`{"type":"login","` + marker + `":1}` + "\n")) }},
		{"binary garbage", func(c net.Conn) { c.Write([]byte("\x00\xff\xfe" + marker + "\x01\x02\n")) }},
		{"invalid utf8", func(c net.Conn) { c.Write([]byte("{\"type\":\"encrypt\",\"plaintext\":\"\xff" + marker + "\"}\n")) }},
		{"deep nesting", func(c net.Conn) {
			c.Write([]byte(`{"type":"login","a":` + strings.Repeat("[", 200000) + marker + "\n"))
		}},
		{"limit plus one", func(c net.Conn) {
			go c.Write([]byte(strings.Repeat("a", MaxRequestLine+1) + "\n"))
		}},
		{"100 MiB no newline", func(c net.Conn) {
			go func() {
				chunk := []byte(strings.Repeat("a", 1<<20))
				for i := 0; i < 100; i++ {
					if _, err := c.Write(chunk); err != nil {
						return
					}
				}
			}()
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := rawDial(t, s.path)
			tc.write(c)
			line, err := bufio.NewReader(c).ReadBytes('\n')
			if err != nil {
				t.Fatalf("no error response: %v", err)
			}
			resp, err := DecodeResponse(line[:len(line)-1])
			if err != nil || resp.Type != RespError {
				t.Fatalf("%v %+v", err, resp)
			}
			if strings.Contains(string(line), marker) {
				t.Errorf("response echoes the request: %s", line)
			}
			if len(line) > 200 {
				t.Errorf("long error response: %d bytes", len(line))
			}
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
			var buf [64]byte
			for {
				if _, err := c.Read(buf[:]); err != nil {
					break
				}
			}
		})
	}
	c, err := Dial(s.path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if r, err := c.Do(Request{Action: Action{Type: ActionLock}}); err != nil || r.Type != RespAck {
		t.Fatalf("server unusable after the attacks: %v %+v", err, r)
	}
}

func TestLimitedLineIsBoundedByDesign(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	lr := newLineReader(a)
	var written atomic.Int64
	go func() {
		chunk := []byte(strings.Repeat("a", 1<<16))
		for i := 0; i < 1600; i++ {
			n, err := b.Write(chunk)
			written.Add(int64(n))
			if err != nil {
				return
			}
		}
	}()
	_, err := lr.readLine(MaxRequestLine)
	if !errors.Is(err, errLineTooLong) {
		t.Fatal(err)
	}
	if w := written.Load(); w > MaxRequestLine+2*int64(len(lr.buf))+(1<<16) {
		t.Errorf("reader consumed %d bytes before it refused", w)
	}
}

func TestServerMemoryBounded(t *testing.T) {
	s := start(t, echoHandler(), nil)
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.Dial("unix", s.path)
			if err != nil {
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(10 * time.Second))
			chunk := []byte(strings.Repeat("a", 1<<20))
			for j := 0; j < 100; j++ {
				if _, err := c.Write(chunk); err != nil {
					return
				}
			}
		}()
	}
	wg.Wait()
	runtime.ReadMemStats(&m1)
	if d := m1.TotalAlloc - m0.TotalAlloc; d > 8*(8<<20) {
		t.Errorf("allocated %d MiB for 8 oversized requests", d>>20)
	}
}

func TestPipelinedAndSplitRequests(t *testing.T) {
	s := start(t, echoHandler(), nil)
	t.Run("two requests in one write", func(t *testing.T) {
		c := rawDial(t, s.path)
		c.Write([]byte(`{"type":"version"}` + "\n" + `{"type":"decrypt","cipherstring":"x"}` + "\n"))
		br := bufio.NewReader(c)
		for _, want := range []ResponseType{RespVersion, RespDecrypt} {
			line, err := br.ReadBytes('\n')
			if err != nil {
				t.Fatal(err)
			}
			r, err := DecodeResponse(line[:len(line)-1])
			if err != nil || r.Type != want {
				t.Fatalf("%v %+v", err, r)
			}
		}
	})
	t.Run("split over many writes", func(t *testing.T) {
		c := rawDial(t, s.path)
		msg := `{"type":"decrypt","cipherstring":"split"}` + "\n"
		for i := 0; i < len(msg); i++ {
			c.Write([]byte{msg[i]})
		}
		r, err := readResp(t, c)
		if err != nil || r.Plaintext != "plain:split" {
			t.Fatalf("%v %+v", err, r)
		}
	})
}

func TestOversizedResponseReplaced(t *testing.T) {
	h := HandlerFunc(func(ctx context.Context, c *Conn, r Request) Response {
		return Response{Type: RespDecrypt, Plaintext: strings.Repeat("a", MaxResponseLine)}
	})
	s := start(t, h, nil)
	c, _ := Dial(s.path)
	defer c.Close()
	r, err := c.Do(Request{Action: Action{Type: ActionDecrypt, Cipherstring: "x"}})
	if err != nil || r.Type != RespError {
		t.Fatalf("%v %+v", err, r)
	}
}

func TestInvalidHandlerResponse(t *testing.T) {
	s := start(t, HandlerFunc(func(context.Context, *Conn, Request) Response { return Response{} }), nil)
	c, _ := Dial(s.path)
	defer c.Close()
	r, err := c.Do(Request{Action: Action{Type: ActionLock}})
	if err != nil || r.Type != RespError {
		t.Fatalf("%v %+v", err, r)
	}
}

func TestHandlerPanic(t *testing.T) {
	var logged atomic.Bool
	var text atomic.Value
	h := HandlerFunc(func(ctx context.Context, c *Conn, r Request) Response {
		if r.Action.Type == ActionQuit {
			panic("boom SECRET")
		}
		return Ack()
	})
	s := start(t, h, func(l *Listener) {
		l.Logf = func(f string, a ...any) { text.Store(fmt.Sprintf(f, a...)); logged.Store(true) }
	})
	c, _ := Dial(s.path)
	defer c.Close()
	r, err := c.Do(Request{Action: Action{Type: ActionQuit}})
	if err != nil || r.Type != RespError || strings.Contains(r.Error, "boom") {
		t.Fatalf("%v %+v", err, r)
	}
	if !logged.Load() {
		t.Error("panic not logged")
	}
	if got, _ := text.Load().(string); got != "ipc: handler panic (string)" {
		t.Errorf("panic log %q: want the type only, no value and no stack", got)
	}
	if r, err := c.Do(Request{Action: Action{Type: ActionLock}}); err != nil || r.Type != RespAck {
		t.Fatalf("connection dead after panic: %v %+v", err, r)
	}
	c2, err := Dial(s.path)
	if err != nil {
		t.Fatal(err)
	}
	c2.Close()
}

func TestTimeouts(t *testing.T) {
	short := func(l *Listener) {
		l.tm = timeouts{firstByte: 200 * time.Millisecond, line: 400 * time.Millisecond, idle: 600 * time.Millisecond, write: time.Second}
	}
	s := start(t, echoHandler(), short)
	expectClosed := func(t *testing.T, c net.Conn, within time.Duration) {
		t.Helper()
		start := time.Now()
		c.SetReadDeadline(time.Now().Add(within))
		var b [16]byte
		_, err := c.Read(b[:])
		if err != io.EOF && !errors.Is(err, syscall.ECONNRESET) {
			t.Fatalf("want close, got %v", err)
		}
		t.Logf("closed after %v", time.Since(start))
	}
	t.Run("silent client", func(t *testing.T) {
		expectClosed(t, rawDial(t, s.path), 3*time.Second)
	})
	t.Run("one byte per tick", func(t *testing.T) {
		c := rawDial(t, s.path)
		go func() {
			for _, b := range []byte(`{"type":"login"}` + "\n") {
				if _, err := c.Write([]byte{b}); err != nil {
					return
				}
				time.Sleep(100 * time.Millisecond)
			}
		}()
		expectClosed(t, c, 3*time.Second)
	})
	t.Run("idle after a request", func(t *testing.T) {
		c := rawDial(t, s.path)
		c.Write([]byte(`{"type":"login"}` + "\n"))
		if r, err := readResp(t, c); err != nil || r.Type != RespAck {
			t.Fatalf("%v %+v", err, r)
		}
		expectClosed(t, c, 3*time.Second)
	})
	t.Run("slow handler has no deadline", func(t *testing.T) {
		s2 := start(t, HandlerFunc(func(ctx context.Context, c *Conn, r Request) Response {
			time.Sleep(1500 * time.Millisecond)
			return Ack()
		}), short)
		c, _ := Dial(s2.path)
		defer c.Close()
		if r, err := c.Do(Request{Action: Action{Type: ActionLock}}); err != nil || r.Type != RespAck {
			t.Fatalf("%v %+v", err, r)
		}
	})
}

func TestSlowHandlerDoesNotBlockOthers(t *testing.T) {
	release := make(chan struct{})
	h := HandlerFunc(func(ctx context.Context, c *Conn, r Request) Response {
		if r.Action.Type == ActionSync {
			<-release
		}
		return Ack()
	})
	s := start(t, h, nil)
	slow, _ := Dial(s.path)
	defer slow.Close()
	res := make(chan error, 1)
	go func() { _, err := slow.Do(Request{Action: Action{Type: ActionSync}}); res <- err }()
	time.Sleep(100 * time.Millisecond)
	fast, _ := Dial(s.path)
	defer fast.Close()
	if r, err := fast.Do(Request{Action: Action{Type: ActionLock}}); err != nil || r.Type != RespAck {
		t.Fatalf("%v %+v", err, r)
	}
	close(release)
	if err := <-res; err != nil {
		t.Fatal(err)
	}
}

func TestDisconnectCancelsHandler(t *testing.T) {
	started := make(chan struct{})
	returned := make(chan error, 1)
	h := HandlerFunc(func(ctx context.Context, c *Conn, r Request) Response {
		close(started)
		<-ctx.Done()
		returned <- ctx.Err()
		return Ack()
	})
	s := start(t, h, nil)
	c, _ := Dial(s.path)
	go c.Do(Request{Action: Action{Type: ActionUnlock}})
	<-started
	c.Close()
	select {
	case err := <-returned:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("handler context not cancelled")
	}
}

func TestDisconnectWithPipelinedBytesCancels(t *testing.T) {
	started := make(chan struct{})
	returned := make(chan struct{})
	h := HandlerFunc(func(ctx context.Context, c *Conn, r Request) Response {
		close(started)
		<-ctx.Done()
		close(returned)
		return Ack()
	})
	s := start(t, h, nil)
	c := rawDial(t, s.path)
	c.Write([]byte(`{"type":"unlock"}` + "\n" + `{"type":"lock"}` + "\n"))
	<-started
	c.Close()
	select {
	case <-returned:
	case <-time.After(3 * time.Second):
		t.Fatal("handler context not cancelled")
	}
}

func TestShutdownCancelsHandlerAndRemovesSocket(t *testing.T) {
	started := make(chan struct{})
	returned := make(chan struct{})
	h := HandlerFunc(func(ctx context.Context, c *Conn, r Request) Response {
		close(started)
		<-ctx.Done()
		close(returned)
		return Ack()
	})
	s := start(t, h, nil)
	idle := rawDial(t, s.path)
	c, _ := Dial(s.path)
	defer c.Close()
	go c.Do(Request{Action: Action{Type: ActionUnlock}})
	<-started
	s.cancel()
	s.stop(t)
	<-returned
	if _, err := os.Lstat(s.path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("socket still there: %v", err)
	}
	idle.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := idle.Read(make([]byte, 1)); err == nil {
		t.Error("idle connection still open")
	}
	if _, err := Dial(s.path); !errors.Is(err, ErrNotRunning) {
		t.Errorf("Dial after shutdown: %v", err)
	}
}

func TestCloseDoesNotRemoveSuccessorSocket(t *testing.T) {
	dir := shortDir(t)
	path := filepath.Join(dir, "s")
	l1, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(path)
	l2, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	l1.Close()
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("successor socket removed: %v", err)
	}
}

func TestConnectionLimit(t *testing.T) {
	var cur, peak atomic.Int64
	h := HandlerFunc(func(ctx context.Context, c *Conn, r Request) Response {
		n := cur.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		cur.Add(-1)
		return Ack()
	})
	s := start(t, h, func(l *Listener) { l.tm.firstByte = 20 * time.Second })
	var wg sync.WaitGroup
	var failed atomic.Int64
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := Dial(s.path)
			if err != nil {
				failed.Add(1)
				return
			}
			defer c.Close()
			r, err := c.Do(Request{Action: Action{Type: ActionLock}})
			if err != nil || r.Type != RespAck {
				failed.Add(1)
			}
		}()
	}
	wg.Wait()
	if failed.Load() != 0 {
		t.Errorf("%d clients failed", failed.Load())
	}
	if peak.Load() > MaxConns {
		t.Errorf("peak concurrency %d above %d", peak.Load(), MaxConns)
	}
}

func TestConnectionLimitHoldsWithBlockedConns(t *testing.T) {
	s := start(t, echoHandler(), func(l *Listener) { l.maxConns = 4 })
	var held []net.Conn
	for i := 0; i < 4; i++ {
		c := rawDial(t, s.path)
		c.Write([]byte(`{"type":"lock"}` + "\n"))
		if _, err := readResp(t, c); err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	extra, err := Dial(s.path)
	if err != nil {
		t.Fatal(err)
	}
	defer extra.Close()
	got := make(chan error, 1)
	go func() { _, err := extra.Do(Request{Action: Action{Type: ActionLock}}); got <- err }()
	select {
	case <-got:
		t.Fatal("fifth connection served while four are open")
	case <-time.After(300 * time.Millisecond):
	}
	held[0].Close()
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("fifth connection not served after a slot freed")
	}
}

func TestParallelClientsRace(t *testing.T) {
	s := start(t, echoHandler(), nil)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := Dial(s.path)
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			for j := 0; j < 20; j++ {
				r, err := c.Do(Request{Action: Action{Type: ActionDecrypt, Cipherstring: "c"}})
				if err != nil || r.Plaintext != "plain:c" {
					t.Errorf("%v %+v", err, r)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestDialErrors(t *testing.T) {
	dir := shortDir(t)
	if _, err := Dial(filepath.Join(dir, "none")); !errors.Is(err, ErrNotRunning) {
		t.Errorf("missing socket: %v", err)
	}
	stale := filepath.Join(dir, "stale")
	l, _ := net.ListenUnix("unix", &net.UnixAddr{Name: stale, Net: "unix"})
	l.SetUnlinkOnClose(false)
	l.Close()
	if _, err := Dial(stale); !errors.Is(err, ErrNotRunning) {
		t.Errorf("stale socket: %v", err)
	}
}

func TestClientNoResponse(t *testing.T) {
	dir := shortDir(t)
	p := filepath.Join(dir, "x")
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, _ := l.Accept()
		time.Sleep(50 * time.Millisecond)
		c.Close()
	}()
	c, err := Dial(p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Do(Request{Action: Action{Type: ActionLock}}); !errors.Is(err, ErrNoResponse) {
		t.Fatal(err)
	}
}

func TestClientRejectsOversizedResponse(t *testing.T) {
	dir := shortDir(t)
	p := filepath.Join(dir, "x")
	l, _ := net.Listen("unix", p)
	defer l.Close()
	go func() {
		c, _ := l.Accept()
		defer c.Close()
		buf := []byte(strings.Repeat("a", 1<<20))
		for i := 0; i < 17; i++ {
			if _, err := c.Write(buf); err != nil {
				return
			}
		}
	}()
	c, _ := Dial(p)
	defer c.Close()
	if _, err := c.Do(Request{Action: Action{Type: ActionLock}}); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatal(err)
	}
}

func TestClientRejectsOversizedRequest(t *testing.T) {
	s := start(t, echoHandler(), nil)
	c, _ := Dial(s.path)
	defer c.Close()
	_, err := c.Do(Request{Action: Action{Type: ActionEncrypt, Plaintext: strings.Repeat("a", MaxRequestLine)}})
	if err == nil {
		t.Fatal("accepted")
	}
}

func TestListenSocket(t *testing.T) {
	mode := func(t *testing.T, p string) os.FileMode {
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Type() != os.ModeSocket {
			t.Fatalf("not a socket: %v", fi.Mode())
		}
		return fi.Mode().Perm()
	}
	t.Run("mode 0600 under umask 0", func(t *testing.T) {
		old := syscall.Umask(0)
		defer syscall.Umask(old)
		p := filepath.Join(shortDir(t), "s")
		l, err := Listen(p)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		if m := mode(t, p); m != 0o600 {
			t.Errorf("mode %o", m)
		}
		if cur := syscall.Umask(0); cur != 0 {
			t.Errorf("umask not restored: %o", cur)
		}
	})
	t.Run("mode 0600 under umask 022", func(t *testing.T) {
		old := syscall.Umask(0o022)
		defer syscall.Umask(old)
		p := filepath.Join(shortDir(t), "s")
		l, err := Listen(p)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		if m := mode(t, p); m != 0o600 {
			t.Errorf("mode %o", m)
		}
	})
	t.Run("parent mode 0755", func(t *testing.T) {
		d := shortDir(t)
		os.Chmod(d, 0o755)
		p := filepath.Join(d, "s")
		_, err := Listen(p)
		if !errors.Is(err, dirs.ErrNotPrivate) || !strings.Contains(err.Error(), d) {
			t.Fatalf("%v", err)
		}
		if _, err := os.Lstat(p); err == nil {
			t.Error("socket created")
		}
	})
	t.Run("parent is a symlink", func(t *testing.T) {
		d := shortDir(t)
		real := filepath.Join(d, "real")
		os.Mkdir(real, 0o700)
		link := filepath.Join(d, "link")
		os.Symlink(real, link)
		_, err := Listen(filepath.Join(link, "s"))
		if !errors.Is(err, dirs.ErrSymlink) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("parent owned by another uid", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("needs root")
		}
		d := shortDir(t)
		if err := os.Chown(d, 65534, 65534); err != nil {
			t.Skip(err)
		}
		_, err := Listen(filepath.Join(d, "s"))
		if !errors.Is(err, dirs.ErrOwner) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("regular file untouched", func(t *testing.T) {
		d := shortDir(t)
		p := filepath.Join(d, "s")
		os.WriteFile(p, []byte("precious"), 0o600)
		_, err := Listen(p)
		if !errors.Is(err, ErrNotSocket) {
			t.Fatalf("%v", err)
		}
		if b, _ := os.ReadFile(p); string(b) != "precious" {
			t.Error("file changed")
		}
	})
	t.Run("symlink to a socket untouched", func(t *testing.T) {
		d := shortDir(t)
		target := filepath.Join(d, "t")
		l, _ := Listen(target)
		defer l.Close()
		p := filepath.Join(d, "s")
		os.Symlink(target, p)
		if _, err := Listen(p); !errors.Is(err, ErrNotSocket) {
			t.Fatalf("%v", err)
		}
		if _, err := os.Lstat(target); err != nil {
			t.Error("target removed")
		}
	})
	t.Run("directory at the path", func(t *testing.T) {
		d := shortDir(t)
		p := filepath.Join(d, "s")
		os.Mkdir(p, 0o700)
		if _, err := Listen(p); !errors.Is(err, ErrNotSocket) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("stale socket replaced", func(t *testing.T) {
		d := shortDir(t)
		p := filepath.Join(d, "s")
		old, _ := net.ListenUnix("unix", &net.UnixAddr{Name: p, Net: "unix"})
		old.SetUnlinkOnClose(false)
		old.Close()
		l, err := Listen(p)
		if err != nil {
			t.Fatal(err)
		}
		l.Close()
	})
	t.Run("live socket", func(t *testing.T) {
		d := shortDir(t)
		p := filepath.Join(d, "s")
		l1, err := Listen(p)
		if err != nil {
			t.Fatal(err)
		}
		defer l1.Close()
		if _, err := Listen(p); !errors.Is(err, ErrAlreadyRunning) {
			t.Fatalf("%v", err)
		}
		if _, err := os.Lstat(p); err != nil {
			t.Error("live socket removed")
		}
	})
	t.Run("path too long", func(t *testing.T) {
		d := shortDir(t)
		_, err := Listen(filepath.Join(d, strings.Repeat("a", 120)))
		if !errors.Is(err, dirs.ErrSocketPath) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("missing parent", func(t *testing.T) {
		if _, err := Listen(filepath.Join(shortDir(t), "nope", "s")); err == nil {
			t.Fatal("accepted")
		}
	})
}

func TestShutdownRemovesSocket(t *testing.T) {
	s := start(t, echoHandler(), nil)
	if _, err := os.Lstat(s.path); err != nil {
		t.Fatal(err)
	}
	s.stop(t)
	if _, err := os.Lstat(s.path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("socket remains: %v", err)
	}
}

func TestDecryptPlaintextBytesWipedAfterWrite(t *testing.T) {
	var kept []byte
	h := HandlerFunc(func(ctx context.Context, c *Conn, r Request) Response {
		if kept != nil {
			return Ack()
		}
		kept = []byte("s3cret \"q\" <&> \n \xff end")
		return DecryptResponse(kept)
	})
	s := start(t, h, nil)
	c, err := Dial(s.path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r, err := c.Do(Request{Action: Action{Type: ActionDecrypt, Cipherstring: "x"}})
	if err != nil || r.Plaintext != "s3cret \"q\" <&> \n \ufffd end" {
		t.Fatalf("%v %+v", err, r)
	}
	// The server wipes after the write. The second response comes from the same goroutine, so the wipe is done.
	if _, err := c.Do(Request{Action: Action{Type: ActionVersion}}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(kept, make([]byte, len(kept))) {
		t.Fatalf("plaintext not wiped: %q", kept)
	}
}

func ssoHandler(urls ...string) Handler {
	return HandlerFunc(func(ctx context.Context, c *Conn, r Request) Response {
		for _, u := range urls {
			c.Notify(SSOURLResponse(u))
		}
		return Ack()
	})
}

func TestInterimURLReachesTheCallbackBeforeTheFinalResponse(t *testing.T) {
	s := start(t, ssoHandler("https://x.example/a"), nil)
	c, err := Dial(s.path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var got []string
	c.OnSSOURL = func(u string) { got = append(got, u) }
	resp, err := c.Do(Request{Action: Action{Type: ActionLogin}})
	if err != nil || resp.Type != RespAck {
		t.Fatalf("%+v %v", resp, err)
	}
	if len(got) != 1 || got[0] != "https://x.example/a" {
		t.Fatalf("urls %q", got)
	}
	resp, err = c.Do(Request{Action: Action{Type: ActionVersion}})
	if err != nil || resp.Type != RespAck || len(got) != 2 {
		t.Fatalf("second request: %+v %v %q", resp, err, got)
	}
}

func TestInterimURLDroppedWithoutCallback(t *testing.T) {
	s := start(t, ssoHandler("https://x.example/a"), nil)
	c, err := Dial(s.path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if resp, err := c.Do(Request{Action: Action{Type: ActionLogin}}); err != nil || resp.Type != RespAck {
		t.Fatalf("%+v %v", resp, err)
	}
}

func TestServerLimitsInterimFrames(t *testing.T) {
	var urls []string
	for i := 0; i < MaxInterimFrames+3; i++ {
		urls = append(urls, "https://x.example/"+fmt.Sprint(i))
	}
	s := start(t, ssoHandler(urls...), nil)
	c, err := Dial(s.path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	n := 0
	c.OnSSOURL = func(string) { n++ }
	if resp, err := c.Do(Request{Action: Action{Type: ActionLogin}}); err != nil || resp.Type != RespAck {
		t.Fatalf("%+v %v", resp, err)
	}
	if n != MaxInterimFrames {
		t.Fatalf("%d frames, want %d", n, MaxInterimFrames)
	}
}

func TestClientRefusesTooManyInterimFrames(t *testing.T) {
	path := filepath.Join(shortDir(t), "s")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		bufio.NewReader(c).ReadBytes('\n')
		for i := 0; i < MaxInterimFrames+2; i++ {
			c.Write([]byte(`{"type":"sso_url","url":"https://x.example/"}` + "\n"))
		}
		c.Write([]byte(`{"type":"ack"}` + "\n"))
	}()
	c, err := Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Do(Request{Action: Action{Type: ActionLogin}}); err == nil {
		t.Fatal("too many interim frames accepted")
	}
}

func TestNotifyRefusesFinalTypesAndNoClient(t *testing.T) {
	if err := (&Conn{}).Notify(SSOURLResponse("https://x.example/")); !errors.Is(err, ErrNotifyNoPeer) {
		t.Fatalf("notify without a client: %v", err)
	}
	c := &Conn{send: func(Response) bool { return true }}
	if !errors.Is(c.Notify(Ack()), ErrNotifyFinal) || !errors.Is(c.Notify(ErrorResponse("x")), ErrNotifyFinal) {
		t.Fatal("a final response type was sent as an interim frame")
	}
}

func TestNotifyReportsLongURLTooManyFramesAndWriteFailure(t *testing.T) {
	sent := 0
	c := &Conn{send: func(Response) bool { sent++; return true }}
	long := "https://x.example/" + strings.Repeat("a", MaxURLLen)
	if err := c.Notify(SSOURLResponse(long)); !errors.Is(err, ErrNotifyInvalid) || sent != 0 {
		t.Fatalf("long URL: %v, sent %d", err, sent)
	}
	if err := c.Notify(SSOURLResponse("https://x.example/\nforged")); !errors.Is(err, ErrNotifyInvalid) {
		t.Fatalf("line feed in URL: %v", err)
	}
	for i := 0; i < MaxInterimFrames; i++ {
		if err := c.Notify(SSOURLResponse("https://x.example/")); err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
	}
	if err := c.Notify(SSOURLResponse("https://x.example/")); !errors.Is(err, ErrNotifyTooMany) || sent != MaxInterimFrames {
		t.Fatalf("frame over the limit: %v, sent %d", err, sent)
	}
	bad := &Conn{send: func(Response) bool { return false }}
	if err := bad.Notify(SSOURLResponse("https://x.example/")); !errors.Is(err, ErrNotifyWrite) {
		t.Fatalf("write failure: %v", err)
	}
}
