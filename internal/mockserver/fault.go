package mockserver

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
)

// Response is a complete HTTP response of the real handler or of a fault.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// Call is the context that a fault receives. The fault can write its own response,
// or call Real and send a changed copy of the real response.
type Call struct {
	W   http.ResponseWriter
	R   *http.Request
	Req *Request

	srv  *Server
	real *Response
}

// Done is closed when the server closes or the client leaves.
func (c *Call) Done() <-chan struct{} {
	ch := make(chan struct{})
	go func() {
		select {
		case <-c.srv.done:
		case <-c.R.Context().Done():
		}
		close(ch)
	}()
	return ch
}

// Real runs the real handler once and returns its response.
func (c *Call) Real() *Response {
	if c.real != nil {
		return c.real
	}
	rec := httptest.NewRecorder()
	c.srv.mux.ServeHTTP(rec, c.R)
	res := rec.Result()
	c.real = &Response{Status: res.StatusCode, Header: res.Header.Clone(), Body: rec.Body.Bytes()}
	return c.real
}

// Send writes the response. A missing Content-Length is set from the body.
func (c *Call) Send(r *Response) {
	h := c.W.Header()
	for k, v := range r.Header {
		h[k] = append([]string(nil), v...)
	}
	if h.Get("Content-Length") == "" {
		h.Set("Content-Length", strconv.Itoa(len(r.Body)))
	}
	c.W.WriteHeader(r.Status)
	_, _ = c.W.Write(r.Body)
}

// Fault replaces or changes the response to the requests that it matches.
// The zero values of the match fields match all requests.
type Fault struct {
	// Method and Path select the request. A Path that ends with "*" is a prefix.
	Method, Path string
	// NthCall fires the fault only at the nth matching request (1 is the first).
	NthCall int
	// Limit is the maximum number of times that the fault fires. Zero means no limit.
	Limit int
	// Email restricts the fault to the requests of one account.
	Email string
	// Match is an extra filter.
	Match func(*Request) bool
	// Apply writes the response.
	Apply func(*Call)
}

// On sets the method and the path of the fault.
func (f Fault) On(method, path string) Fault { f.Method, f.Path = method, path; return f }

// AtCall fires the fault only at the nth matching request.
func (f Fault) AtCall(n int) Fault { f.NthCall = n; return f }

// Once fires the fault one time only.
func (f Fault) Once() Fault { f.Limit = 1; return f }

// ForAccount restricts the fault to one account.
func (f Fault) ForAccount(email string) Fault { f.Email = email; return f }

// Where adds a filter. All filters must match.
func (f Fault) Where(fn func(*Request) bool) Fault {
	prev := f.Match
	f.Match = func(r *Request) bool { return (prev == nil || prev(r)) && fn(r) }
	return f
}

func (f *Fault) matches(r *Request) bool {
	if f.Method != "" && !strings.EqualFold(f.Method, r.Method) {
		return false
	}
	if p := f.Path; p != "" {
		if pre, ok := strings.CutSuffix(p, "*"); ok {
			if !strings.HasPrefix(r.Path, pre) {
				return false
			}
		} else if p != r.Path {
			return false
		}
	}
	if f.Email != "" && lowerEmail(f.Email) != r.Account {
		return false
	}
	return f.Match == nil || f.Match(r)
}

// FaultHandle is a registered fault.
type FaultHandle struct {
	fault Fault

	mu      sync.Mutex
	matched int
	fired   int
	removed bool
}

// Matched is the number of requests that matched the fault.
func (h *FaultHandle) Matched() int { h.mu.Lock(); defer h.mu.Unlock(); return h.matched }

// Fired is the number of requests that the fault changed.
func (h *FaultHandle) Fired() int { h.mu.Lock(); defer h.mu.Unlock(); return h.fired }

// Remove stops the fault.
func (h *FaultHandle) Remove() { h.mu.Lock(); h.removed = true; h.mu.Unlock() }

// Fault registers a fault. Faults are checked in the order of registration, and the first one that fires wins.
func (s *Server) Fault(f Fault) *FaultHandle {
	if f.Apply == nil {
		s.t.Fatal("mockserver: fault without Apply")
	}
	h := &FaultHandle{fault: f}
	s.reqMu.Lock()
	s.faults = append(s.faults, h)
	s.reqMu.Unlock()
	return h
}

// ClearFaults removes all faults.
func (s *Server) ClearFaults() {
	s.reqMu.Lock()
	s.faults = nil
	s.reqMu.Unlock()
}

func (s *Server) pickFault(r *Request) *FaultHandle {
	s.reqMu.Lock()
	hs := append([]*FaultHandle(nil), s.faults...)
	s.reqMu.Unlock()
	for _, h := range hs {
		h.mu.Lock()
		if h.removed || !h.fault.matches(r) {
			h.mu.Unlock()
			continue
		}
		h.matched++
		fire := (h.fault.NthCall == 0 || h.matched == h.fault.NthCall) &&
			(h.fault.Limit == 0 || h.fired < h.fault.Limit)
		if fire {
			h.fired++
		}
		h.mu.Unlock()
		if fire {
			return h
		}
	}
	return nil
}
