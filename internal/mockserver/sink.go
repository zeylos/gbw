package mockserver

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// Sink is a second server that records the requests that it gets. Use it as the target of a redirect.
type Sink struct {
	hs   *httptest.Server
	mu   sync.Mutex
	reqs []SinkRequest
}

// SinkRequest is one request that the Sink got.
type SinkRequest struct {
	Method, Path string
	Header       http.Header
	Body         []byte
}

// NewSink starts a sink server and registers its shutdown with t.Cleanup.
func NewSink(t testing.TB) *Sink {
	t.Helper()
	s := &Sink{}
	s.hs = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		s.mu.Lock()
		s.reqs = append(s.reqs, SinkRequest{Method: r.Method, Path: r.URL.Path, Header: r.Header.Clone(), Body: b})
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
	}))
	if l := listen(""); l != nil {
		_ = s.hs.Listener.Close()
		s.hs.Listener = l
	}
	s.hs.Start()
	t.Cleanup(s.hs.Close)
	return s
}

// URL is the base URL of the sink.
func (s *Sink) URL() string { return s.hs.URL }

// Requests returns the recorded requests.
func (s *Sink) Requests() []SinkRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]SinkRequest(nil), s.reqs...)
}

// ReceivedCredentials reports whether any request carried an Authorization header, a cookie,
// or a header or body with a password, token or API secret.
func (s *Sink) ReceivedCredentials() bool {
	for _, r := range s.Requests() {
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("auth-email") != "" {
			return true
		}
		b := strings.ToLower(string(r.Body))
		for _, k := range []string{"password", "refresh_token", "client_secret", "twofactortoken", "masterpasswordhash"} {
			if strings.Contains(b, k) {
				return true
			}
		}
	}
	return false
}
