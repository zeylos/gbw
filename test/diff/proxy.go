package diff

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Proxy forwards the requests of the tool to the server. It adds the field encryptedFor to
// cipher writes. Vaultwarden 1.37.5 rejects a cipher write without this field with HTTP 422,
// and rbw 1.15.0 does not send it. Reads and all other calls pass unchanged.
type Proxy struct {
	URL string
	ln  net.Listener
	srv *http.Server

	mu       sync.Mutex
	inserted []string
	logFile  *os.File
}

// Mark writes a label line to the request log. It does nothing when GBW_DIFF_PROXY_LOG is unset.
func (p *Proxy) Mark(label string) { p.logf("== %s", label) }

func (p *Proxy) logf(format string, args ...any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.logFile != nil {
		fmt.Fprintf(p.logFile, time.Now().Format("15:04:05.000")+" "+format+"\n", args...)
	}
}

// safeTokenFields hold no secret. Other fields of the token request show only their name.
var safeTokenFields = map[string]bool{"grant_type": true, "scope": true, "client_id": true, "deviceType": true,
	"deviceName": true, "deviceIdentifier": true, "twoFactorProvider": true, "twoFactorRemember": true}

func describeTokenForm(body []byte) string {
	v, err := url.ParseQuery(string(body))
	if err != nil {
		return "unparsable form"
	}
	var parts []string
	for _, k := range slices.Sorted(maps.Keys(v)) {
		if safeTokenFields[k] {
			parts = append(parts, k+"="+strings.Join(v[k], ","))
		} else {
			parts = append(parts, k)
		}
	}
	return strings.Join(parts, " ")
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) { w.status = code; w.ResponseWriter.WriteHeader(code) }

// Unwrap lets the reverse proxy reach Hijack and Flush, which the websocket upgrade needs.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Inserted lists the requests ("METHOD path") where the proxy added encryptedFor. A tool that sends the field
// itself leaves this list empty. TestDiff requires an empty list for gbw.
func (p *Proxy) Inserted() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.inserted)
}

func (p *Proxy) note(r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.inserted = append(p.inserted, r.Method+" "+r.URL.Path)
}

var cipherWritePath = regexp.MustCompile(`^/api/ciphers(/create|/[0-9a-fA-F-]{36})?$`)

// StartProxy listens on a free local port and forwards to target.
func StartProxy(target string) (*Proxy, error) {
	tu, err := url.Parse(target)
	if err != nil {
		return nil, err
	}
	rp := httputil.NewSingleHostReverseProxy(tu)
	orig := rp.Director
	p := &Proxy{}
	rp.Director = func(r *http.Request) {
		orig(r)
		if addEncryptedFor(r) {
			p.note(r)
		}
	}
	ln, err := listenFree()
	if err != nil {
		return nil, err
	}
	if path := os.Getenv("GBW_DIFF_PROXY_LOG"); path != "" {
		if f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
			p.logFile = f
		}
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p.logFile == nil {
			rp.ServeHTTP(w, r)
			return
		}
		detail := ""
		if r.URL.Path == "/identity/connect/token" && r.Body != nil {
			body, _ := io.ReadAll(r.Body)
			_ = r.Body.Close()
			r.Body = io.NopCloser(bytes.NewReader(body))
			detail = " " + describeTokenForm(body)
		}
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		rp.ServeHTTP(sw, r)
		p.logf("%s %s -> %d%s", r.Method, r.URL.Path, sw.status, detail)
	})
	p.URL, p.ln, p.srv = "http://"+ln.Addr().String(), ln, &http.Server{Handler: h}
	go func() { _ = p.srv.Serve(ln) }()
	return p, nil
}

// listenFree tries fixed ports. A listener on port 0 can report a wrong port on some hosts.
func listenFree() (net.Listener, error) {
	var last error
	for port := 18500; port < 18600; port++ {
		ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
		if err == nil {
			return ln, nil
		}
		last = err
	}
	return nil, last
}

func (p *Proxy) Close() error {
	if p.logFile != nil {
		defer p.logFile.Close()
	}
	return p.srv.Close()
}

// addEncryptedFor adds the field to a cipher write and reports whether it did.
func addEncryptedFor(r *http.Request) bool {
	if (r.Method != http.MethodPost && r.Method != http.MethodPut) || !cipherWritePath.MatchString(r.URL.Path) {
		return false
	}
	user := tokenSubject(r.Header.Get("Authorization"))
	if user == "" || r.Body == nil {
		return false
	}
	body, err := io.ReadAll(r.Body)
	_ = r.Body.Close()
	if err != nil {
		return false
	}
	added := false
	set := func(m map[string]json.RawMessage) bool {
		if _, ok := m["encryptedFor"]; ok {
			return false
		}
		q, _ := json.Marshal(user)
		m["encryptedFor"] = q
		added = true
		return true
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(body, &m) == nil {
		// The create call with a collection wraps the cipher.
		if inner, ok := m["cipher"]; ok {
			var c map[string]json.RawMessage
			if json.Unmarshal(inner, &c) == nil && set(c) {
				m["cipher"], _ = json.Marshal(c)
			}
		} else {
			set(m)
		}
		if nb, err := json.Marshal(m); err == nil && added {
			body = nb
		}
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	r.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return added
}

func tokenSubject(authorization string) string {
	tok, ok := strings.CutPrefix(authorization, "Bearer ")
	if !ok {
		return ""
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var c struct {
		Sub string `json:"sub"`
	}
	if json.Unmarshal(payload, &c) != nil {
		return ""
	}
	return c.Sub
}
