package mockserver

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Request is one logged request.
type Request struct {
	Method   string
	Path     string
	RawQuery string
	Header   http.Header
	Body     []byte
	// Form holds the parsed body of a form request.
	Form url.Values
	// JSON holds the parsed body of a JSON request. Numbers are json.Number.
	JSON any
	// Account is the email of the account that the request names or authenticates. It can be empty.
	Account string
	// Status is the status code that the server wrote.
	Status int
	Time   time.Time

	srv *Server
}

func (s *Server) logRequest(r *http.Request, body []byte) *Request {
	rec := &Request{
		Method: r.Method, Path: r.URL.Path, RawQuery: r.URL.RawQuery,
		Header: r.Header.Clone(), Body: body, Time: s.Now(), srv: s,
	}
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	switch {
	case strings.Contains(ct, "x-www-form-urlencoded"):
		rec.Form, _ = url.ParseQuery(string(body))
	case strings.Contains(ct, "json") && len(body) > 0:
		var v any
		dec := json.NewDecoder(strings.NewReader(string(body)))
		dec.UseNumber()
		if dec.Decode(&v) == nil {
			rec.JSON = v
		}
	}
	rec.Account = s.requestAccount(rec)
	s.reqMu.Lock()
	s.reqs = append(s.reqs, rec)
	s.reqMu.Unlock()
	return rec
}

func (s *Server) requestAccount(rec *Request) string {
	if tok, ok := strings.CutPrefix(rec.Header.Get("Authorization"), "Bearer "); ok {
		s.mu.Lock()
		at := s.access[tok]
		s.mu.Unlock()
		if at != nil {
			return at.acct.email
		}
	}
	if rec.Form != nil {
		if u := parseForm(rec.Form).str("username"); u != "" {
			return lowerEmail(u)
		}
	}
	if m, ok := rec.JSON.(map[string]any); ok {
		for _, k := range []string{"email", "Email"} {
			if e, ok := m[k].(string); ok {
				return lowerEmail(e)
			}
		}
	}
	return lowerEmail(decodeAuthEmail(rec.Header.Get("auth-email")))
}

func (r *Request) setStatus(code int) {
	r.srv.reqMu.Lock()
	r.Status = code
	r.srv.reqMu.Unlock()
}

// Requests returns a copy of the request log.
func (s *Server) Requests() []Request {
	s.reqMu.Lock()
	defer s.reqMu.Unlock()
	out := make([]Request, len(s.reqs))
	for i, r := range s.reqs {
		c := *r
		c.Header = r.Header.Clone()
		c.srv = nil
		out[i] = c
	}
	return out
}

// RequestsTo returns the logged requests with this method and path. An empty method matches all methods.
func (s *Server) RequestsTo(method, path string) []Request {
	var out []Request
	for _, r := range s.Requests() {
		if (method == "" || r.Method == method) && r.Path == path {
			out = append(out, r)
		}
	}
	return out
}

// ResetRequests clears the request log.
func (s *Server) ResetRequests() {
	s.reqMu.Lock()
	s.reqs = nil
	s.reqMu.Unlock()
}
