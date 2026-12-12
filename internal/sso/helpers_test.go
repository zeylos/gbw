package sso

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var spawned sync.Map // testing.TB -> *sync.WaitGroup

// spawn runs f in a goroutine that ends before the test ends; each f must be bounded in time.
func spawn(t testing.TB, f func()) {
	wg := new(sync.WaitGroup)
	if v, loaded := spawned.LoadOrStore(t, wg); loaded {
		wg = v.(*sync.WaitGroup)
	} else {
		// Each test waits for Obtain, so every Add runs before the cleanup waits.
		t.Cleanup(func() { wg.Wait(); spawned.Delete(t) })
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		f()
	}()
}

var portCounter atomic.Int32

// nextPort returns a port of the range 19300-19379 for one test server.
func nextPort() int { return 19300 + int(portCounter.Add(1)-1)%80 }

type logSink struct {
	mu    sync.Mutex
	lines []string
}

func (l *logSink) Logf(f string, a ...any) {
	l.mu.Lock()
	l.lines = append(l.lines, fmt.Sprintf(f, a...))
	l.mu.Unlock()
}

func (l *logSink) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

// ssoParams returns the query of the fragment of a browser URL.
func ssoParams(t testing.TB, raw string) url.Values {
	t.Helper()
	_, frag, ok := strings.Cut(raw, "#/sso?")
	if !ok {
		t.Fatalf("no sso fragment in %q", raw)
	}
	q, err := url.ParseQuery(frag)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

// raw sends the bytes to the port and returns the status line code, the headers, and the body.
func raw(t testing.TB, port int, req string) (int, http.Header, string) {
	t.Helper()
	var lastErr error
	for i := 0; i < 3; i++ {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
		if err != nil {
			lastErr = err
			continue
		}
		_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		_, _ = io.WriteString(c, req)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			c.Close()
			lastErr = err
			continue
		}
		b, _ := io.ReadAll(resp.Body)
		c.Close()
		return resp.StatusCode, resp.Header, string(b)
	}
	t.Helper()
	t.Logf("raw request failed: %v", lastErr)
	return 0, nil, ""
}

func get(t testing.TB, port int, target, host string) (int, http.Header, string) {
	if host == "" {
		host = fmt.Sprintf("localhost:%d", port)
	}
	return raw(t, port, "GET "+target+" HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n")
}

type result struct {
	res Result
	err error
}

// run starts Obtain with a browser function and returns the result channel.
func run(ctx context.Context, o Options) <-chan result {
	ch := make(chan result, 1)
	go func() {
		r, err := Obtain(ctx, o)
		ch <- result{r, err}
	}()
	return ch
}

func wait(t testing.TB, ch <-chan result) result {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(20 * time.Second):
		t.Fatal("Obtain did not return")
		return result{}
	}
}

func bind(t testing.TB, port int) {
	t.Helper()
	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("port %d not free: %v", port, err)
	}
	ln.Close()
}
