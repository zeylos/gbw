package api

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/locked"
)

// Some hosts refuse connections to ports that the kernel picks for port 0, and let
// two listeners bind the same port. A counter gives each listener its own port in this process.
var nextPort atomic.Uint32

func fixedListener() net.Listener {
	for i := 0; i < 100; i++ {
		port := 18800 + int(nextPort.Add(1)%100)
		if ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port)); err == nil {
			return ln
		}
	}
	panic("no free port")
}

func newServer(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(h)
	_ = s.Listener.Close()
	s.Listener = fixedListener()
	s.Start()
	t.Cleanup(s.Close)
	return s
}

type captured struct {
	Method, Path, Query string
	Header              http.Header
	Body                []byte
}

type stub struct {
	mu     sync.Mutex
	got    []captured
	status int
	body   string
}

func (s *stub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.got = append(s.got, captured{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Clone(), b})
	status, body := s.status, s.body
	s.mu.Unlock()
	if status == 0 {
		status = 200
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func (s *stub) last(t *testing.T) captured {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.got) == 0 {
		t.Fatal("no request")
	}
	return s.got[len(s.got)-1]
}

func (s *stub) set(status int, body string) {
	s.mu.Lock()
	s.status, s.body = status, body
	s.mu.Unlock()
}

func clientFor(t *testing.T, srv *httptest.Server, d Doer) *Client {
	t.Helper()
	if d == nil {
		d = srv.Client()
	}
	c, err := New(Options{HTTP: d, BaseURL: srv.URL + "/api", IdentityURL: srv.URL + "/identity",
		NotificationsURL: srv.URL + "/notifications", UIURL: srv.URL, DeviceID: "11111111-2222-3333-4444-555555555555", Version: "9.9.9"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func hashBuf(t *testing.T) *locked.Buffer {
	t.Helper()
	b, err := locked.FromBytes([]byte("0123456789abcdef0123456789abcdef\xfb\xff"[:32]))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Destroy)
	return b
}

func ctx(t *testing.T) context.Context {
	t.Helper()
	c, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return c
}
