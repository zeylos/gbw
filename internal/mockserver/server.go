// Package mockserver is a fake Bitwarden server for tests. It keeps its state in memory.
//
// The server uses the Vaultwarden 1.37 source as the model for the wire format and the
// validation. It is independent of the client code: it uses only the seed crypto of
// internal/testutil/seed. A fault injection layer turns it into a hostile server.
package mockserver

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Flavor selects the error shapes and some behaviour of the server.
type Flavor int

const (
	// Vaultwarden is the default. Errors have the shape of Vaultwarden.
	Vaultwarden Flavor = iota
	// Official has the error shapes of the official Bitwarden server.
	Official
)

// Options configure a Server.
type Options struct {
	// TLS makes the server speak HTTPS with an RSA certificate. TLSConfig then limits curves or versions.
	TLS       bool
	TLSConfig *tls.Config
	Flavor    Flavor
	// PreloginPascalCase makes the prelogin answer use PascalCase keys.
	PreloginPascalCase bool
	// WebAuthnOfficialShape selects the Fido2 assertion options of the official server.
	// The Official flavor selects it as well.
	WebAuthnOfficialShape bool
	// LenientEncryptedFor accepts a cipher write without the field encryptedFor.
	// Vaultwarden 1.37 rejects such a write with HTTP 422, and rbw 1.15.0 does not send it.
	LenientEncryptedFor bool
	// Now is the clock of the server. The default is time.Now.
	Now func() time.Time
	// ListenAddr overrides the listen address. By default the server listens on 127.0.0.1 with port 0, and on
	// an explicit port of the range of SetPortRange (default 19000-19999) when port 0 does not accept connections.
	ListenAddr string
	// AccessTokenTTL is the life of an access token. The default is 2 hours.
	AccessTokenTTL time.Duration
	// PasskeyStyle selects the wire details of the passkey login. The default follows Flavor.
	PasskeyStyle PasskeyStyle
	// PasskeyRPID and PasskeyOrigin override the relying party of the passkey login. The defaults are the ones of the
	// WebAuthn two-factor factor.
	PasskeyRPID, PasskeyOrigin string
}

// Server is the mock server. All methods are safe for concurrent use.
type Server struct {
	t    testing.TB
	opt  Options
	hs   *httptest.Server
	mux  *http.ServeMux
	done chan struct{}

	mu       sync.Mutex
	accounts []*Account
	byEmail  map[string]*Account
	orgs     []*Org
	access   map[string]*accessToken
	refresh  map[string]*refreshToken
	sso      map[string]*ssoCode
	notify   http.Handler
	hub      hubState

	passkeyTokens map[string]*passkeyToken
	passkeyFaults PasskeyFaults
	passkeyReason string

	reqMu  sync.Mutex
	reqs   []*Request
	faults []*FaultHandle

	closeOnce sync.Once
}

// New starts a server and registers its shutdown with t.Cleanup.
func New(t testing.TB, opt Options) *Server {
	t.Helper()
	s := &Server{
		t: t, opt: opt, done: make(chan struct{}),
		byEmail: map[string]*Account{}, access: map[string]*accessToken{},
		refresh: map[string]*refreshToken{}, sso: map[string]*ssoCode{},
	}
	if s.opt.Now == nil {
		s.opt.Now = time.Now
	}
	if s.opt.AccessTokenTTL == 0 {
		s.opt.AccessTokenTTL = 2 * time.Hour
	}
	if s.opt.Flavor == Official {
		s.opt.WebAuthnOfficialShape = true
	}
	s.mux = http.NewServeMux()
	s.routes()
	s.hs = httptest.NewUnstartedServer(http.HandlerFunc(s.serve))
	s.hs.Config.ErrorLog = log.New(io.Discard, "", 0)
	if l := listen(opt.ListenAddr); l != nil {
		_ = s.hs.Listener.Close()
		s.hs.Listener = l
	}
	if opt.TLS {
		cfg := &tls.Config{}
		if opt.TLSConfig != nil {
			cfg = opt.TLSConfig.Clone()
		}
		cfg.Certificates = []tls.Certificate{serverCert(t)}
		s.hs.TLS = cfg
		s.hs.StartTLS()
	} else {
		s.hs.Start()
	}
	t.Cleanup(s.Close)
	return s
}

// URL is the base URL of the server without a trailing slash.
func (s *Server) URL() string { return s.hs.URL }

// Close stops the server. It releases the requests that a fault holds open.
func (s *Server) Close() {
	s.closeOnce.Do(func() {
		close(s.done)
		s.hs.CloseClientConnections()
		s.hs.Close()
	})
}

// CertPool holds the CA certificate of the TLS mode. It is nil in plain mode.
func (s *Server) CertPool() *x509.CertPool {
	if !s.opt.TLS {
		return nil
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert(s.t))
	return pool
}

// CACertPEM is the CA certificate of the TLS mode in PEM form.
func (s *Server) CACertPEM() []byte {
	if !s.opt.TLS {
		return nil
	}
	return caPEM(s.t)
}

// Client is an HTTP client that trusts the server certificate.
func (s *Server) Client() *http.Client {
	if !s.opt.TLS {
		return &http.Client{Timeout: 90 * time.Second}
	}
	return &http.Client{
		Timeout:   90 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: s.CertPool()}},
	}
}

// Now returns the time of the server clock.
func (s *Server) Now() time.Time { return s.opt.Now() }

// HandleNotifications registers the handler of /notifications/hub. The default answers 501.
func (s *Server) HandleNotifications(h http.Handler) {
	s.mu.Lock()
	s.notify = h
	s.mu.Unlock()
}

func (s *Server) routes() {
	m := s.mux
	m.HandleFunc("POST /identity/accounts/prelogin", s.handlePrelogin)
	m.HandleFunc("POST /identity/accounts/prelogin/password", s.handlePrelogin)
	m.HandleFunc("POST /identity/connect/token", s.handleToken)
	m.HandleFunc("POST /api/two-factor/send-email-login", s.handleSendEmailLogin)
	m.HandleFunc("GET /identity/accounts/webauthn/assertion-options", s.handlePasskeyOptions)
	m.HandleFunc("GET /api/webauthn", s.handlePasskeyList)
	m.HandleFunc("POST /api/webauthn/attestation-options", s.handlePasskeyAttestationOptions)
	m.HandleFunc("POST /api/webauthn", s.handlePasskeyCreate)
	m.HandleFunc("GET /api/sync", s.handleSync)
	m.HandleFunc("GET /api/folders", s.handleFolders)
	m.HandleFunc("POST /api/folders", s.handleFolderCreate)
	m.HandleFunc("PUT /api/folders/{id}", s.handleFolderUpdate)
	m.HandleFunc("POST /api/folders/{id}", s.handleFolderUpdate)
	m.HandleFunc("DELETE /api/folders/{id}", s.handleFolderDelete)
	m.HandleFunc("GET /api/ciphers/{id}", s.handleCipherGet)
	m.HandleFunc("POST /api/ciphers", s.handleCipherCreate)
	m.HandleFunc("POST /api/ciphers/create", s.handleCipherCreateShared)
	m.HandleFunc("PUT /api/ciphers/{id}", s.handleCipherUpdate)
	m.HandleFunc("POST /api/ciphers/{id}", s.handleCipherUpdate)
	m.HandleFunc("DELETE /api/ciphers/{id}", s.handleCipherDelete)
	m.HandleFunc("PUT /api/ciphers/{id}/delete", s.handleCipherSoftDelete)
	m.HandleFunc("PUT /api/ciphers/{id}/restore", s.handleCipherRestore)
	m.HandleFunc("GET /alive", s.handleAlive)
	m.HandleFunc("GET /api/alive", s.handleAlive)
	m.HandleFunc("GET /api/config", s.handleConfig)
	m.HandleFunc("/notifications/hub", s.handleNotifications)
	m.HandleFunc("/notifications/hub/", s.handleNotifications)
}

func (s *Server) handleNotifications(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	h := s.notify
	s.mu.Unlock()
	if h != nil {
		h.ServeHTTP(w, r)
		return
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "notifications are not implemented", http.StatusNotImplemented)
		return
	}
	s.serveHub(w, r)
}

const maxRequestBody = 64 << 20

// serve logs the request, applies a matching fault and runs the real handler.
func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, maxRequestBody))
	_ = r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(body))
	rec := s.logRequest(r, body)
	sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	if f := s.pickFault(rec); f != nil {
		c := &Call{W: sw, R: r, Req: rec, srv: s}
		f.fault.Apply(c)
		rec.setStatus(sw.status)
		return
	}
	s.mux.ServeHTTP(sw, r)
	rec.setStatus(sw.status)
}

type statusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (w *statusWriter) WriteHeader(code int) {
	if !w.wrote {
		w.status, w.wrote = code, true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	w.wrote = true
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("mockserver: the connection cannot be hijacked")
	}
	w.wrote = true
	return h.Hijack()
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (s *Server) handleAlive(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.Now().UTC().Format("2006-01-02T15:04:05.000000Z"))
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	base := "http://" + r.Host
	if s.opt.TLS {
		base = "https://" + r.Host
	}
	writeJSON(w, http.StatusOK, obj{
		"object": "config", "version": "2026.6.0", "gitHash": "mockserver",
		"server":        obj{"name": "Vaultwarden", "url": "https://github.com/dani-garcia/vaultwarden"},
		"environment":   obj{"vault": base, "api": base + "/api", "identity": base + "/identity", "notifications": base + "/notifications", "sso": ""},
		"featureStates": obj{}, "push": obj{"pushTechnology": 0, "vapidPublicKey": nil},
		"settings": obj{"disableUserRegistration": false, "suppressOnboardingInterstitials": false},
	})
}

func lowerEmail(e string) string { return strings.ToLower(strings.TrimSpace(e)) }

var (
	portMu     sync.Mutex
	portLo     = 19000
	portHi     = 19999
	portNext   = -1
	portRanged bool
)

// SetPortRange sets the range of explicit loopback ports that servers use when port 0 does not work.
// Call it before the first New, for example in TestMain, so that two test packages never share a range.
func SetPortRange(lo, hi int) {
	portMu.Lock()
	defer portMu.Unlock()
	portLo, portHi, portNext, portRanged = lo, hi, -1, true
}

// listen returns a listener that accepts connections, or nil to keep the default one.
func listen(addr string) net.Listener {
	if addr != "" {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			return nil
		}
		return l
	}
	if l, err := net.Listen("tcp", "127.0.0.1:0"); err == nil {
		if reachableListener(l) {
			return l
		}
		_ = l.Close()
	}
	return listenCounter()
}

// listenCounter binds an explicit loopback port. Some hosts refuse connections to a port from port 0.
func listenCounter() net.Listener {
	portMu.Lock()
	defer portMu.Unlock()
	size := portHi - portLo + 1
	if size <= 0 {
		return nil
	}
	if portNext < 0 {
		portNext = 0
		if !portRanged {
			portNext = (os.Getpid() * 37) % size
		}
	}
	for i := 0; i < size; i++ {
		port := portLo + (portNext+i)%size
		l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			continue
		}
		portNext = (portNext + i + 1) % size
		if reachableListener(l) {
			return l
		}
		_ = l.Close()
	}
	return nil
}

// reachableListener checks a full round trip, because a connect alone is not enough on some hosts.
func reachableListener(l net.Listener) bool {
	if tl, ok := l.(*net.TCPListener); ok {
		// A black-holed connection never reaches Accept: the deadline ends the probe.
		_ = tl.SetDeadline(time.Now().Add(2 * time.Second))
		defer func() { _ = tl.SetDeadline(time.Time{}) }()
	}
	got := make(chan bool, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			got <- false
			return
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		b := make([]byte, 1)
		_, err = c.Read(b)
		got <- err == nil && b[0] == 'x'
	}()
	c, err := net.DialTimeout("tcp", l.Addr().String(), time.Second)
	if err != nil {
		_ = l.Close()
		<-got
		return false
	}
	_, _ = c.Write([]byte("x"))
	ok := <-got
	_ = c.Close()
	return ok
}
