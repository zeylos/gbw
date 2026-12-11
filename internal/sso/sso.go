// Package sso obtains the authorization code of the SSO login (rbw api.rs obtain_sso_code). A local HTTP server
// on the loopback interface receives the browser redirect. Every local process and every web page of the user can
// reach it, so the server accepts one request shape only and ignores everything else.
package sso

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/zeylos/gbw/internal/api"
)

// Limits of the callback server.
const (
	DefaultTimeout = 5 * time.Minute
	// MaxBadRequests is the number of counted requests after which Obtain gives up. A request is counted only when
	// it has the right host, path, and method but a wrong or missing state or code. This only bounds the work.
	MaxBadRequests = 1000
	maxCodeLen     = 4096
	maxHeaderBytes = 8 << 10
	// readTimeout is short so that idle connections free their slot soon.
	readTimeout = 2 * time.Second
	ioTimeout   = 10 * time.Second
	maxConns    = 256
	randomLen   = 64
	// maxLoggedIgnored bounds the log lines about requests that are not counted.
	maxLoggedIgnored = 20
)

// Errors of Obtain. The texts are the texts of rbw (error.rs).
var (
	ErrNoFreePort = errors.New("failed to find free port")
	ErrBrowser    = errors.New("failed to open web browser")
	ErrCallback   = errors.New("failed to process sso callback")
	ErrTimeout    = errors.New("timed out waiting for the sso callback")
)

// Options configure Obtain.
type Options struct {
	UIURL string
	SSOID string
	// Ports are the loopback ports to try, in order. The default is 8065 to 8069, as rbw.
	Ports []int
	// OpenBrowser opens the URL. The default is the platform opener.
	OpenBrowser func(url string) error
	// OnURL receives the authorize URL before the browser open attempt. The URL holds the state: the caller must
	// show it to the user only. When OnURL is set, a failed browser open is not an error and Obtain still waits.
	OnURL func(url string) error
	// Timeout is the time to wait for the callback. The default is five minutes.
	Timeout time.Duration
	// Logf receives log lines. They never hold the code, the verifier, the state, or the URL.
	Logf func(format string, args ...any)

	// listenHook receives each listener that Obtain opens.
	listenHook func(net.Listener)
	listen     func(network, addr string) (net.Listener, error)
	maxBad     int
}

// Result is the outcome of a successful callback.
type Result struct {
	Code         string
	CodeVerifier string
	RedirectURI  string
}

// Obtain runs the browser flow and returns the authorization code.
func Obtain(ctx context.Context, o Options) (Result, error) {
	logf := o.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	ports := o.Ports
	if len(ports) == 0 {
		ports = []int{8065, 8066, 8067, 8068, 8069}
	}
	open := o.OpenBrowser
	if open == nil {
		open = OpenURL
	}
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	state, err := randomAlnum(randomLen)
	if err != nil {
		return Result{}, err
	}
	verifier, err := randomAlnum(randomLen)
	if err != nil {
		return Result{}, err
	}

	lns, port, err := listenFirst(ports, o.listen)
	if err != nil {
		return Result{}, err
	}
	for _, ln := range lns {
		if o.listenHook != nil {
			o.listenHook(ln)
		}
		logf("sso: callback server listens on %s", ln.Addr())
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	h := newHandler(state, port, logf)
	if o.maxBad > 0 {
		h.maxBad = int32(o.maxBad)
	}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: readTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      ioTimeout,
		IdleTimeout:       ioTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
	}
	srv.SetKeepAlivesEnabled(false)
	var served sync.WaitGroup
	for _, ln := range lns {
		served.Add(1)
		go func() {
			defer served.Done()
			_ = srv.Serve(limitListener(ln, maxConns))
		}()
	}
	graceful := false
	defer func() {
		if graceful {
			// The success page needs time to leave the socket; Shutdown closes the listener at once.
			sc, stop := context.WithTimeout(context.Background(), 2*time.Second)
			defer stop()
			_ = srv.Shutdown(sc)
		}
		_ = srv.Close()
		served.Wait()
	}()

	redirectURI := "http://localhost:" + strconv.Itoa(port)
	authURL := api.SSOURL(o.UIURL, o.SSOID, state, api.SSOChallenge(verifier), redirectURI)
	if o.OnURL != nil {
		if err := o.OnURL(authURL); err != nil {
			return Result{}, fmt.Errorf("the SSO URL cannot be shown: %w", err)
		}
	}
	if err := open(authURL); err != nil {
		if o.OnURL == nil {
			return Result{}, fmt.Errorf("%w: %w", ErrBrowser, err)
		}
		logf("sso: the browser did not open, waiting for the callback")
	} else {
		logf("sso: browser opened, waiting for the callback")
	}

	select {
	case code := <-h.code:
		graceful = true
		return Result{Code: code, CodeVerifier: verifier, RedirectURI: redirectURI}, nil
	case <-h.abort:
		return Result{}, fmt.Errorf("%w (too many invalid requests)", ErrCallback)
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return Result{}, fmt.Errorf("%w after %s", ErrTimeout, timeout)
		}
		return Result{}, ctx.Err()
	}
}

// listenFirst binds the loopback addresses of the first free port: IPv4 and IPv6. The browser can resolve
// "localhost" to either, so a process that holds one of them would get the code if the agent left it unbound.
// A machine with no IPv6 loopback gets IPv4 only.
func listenFirst(ports []int, listen func(network, addr string) (net.Listener, error)) ([]net.Listener, int, error) {
	if listen == nil {
		listen = net.Listen
	}
	for _, p := range ports {
		if p < 1 || p > 65535 {
			continue
		}
		ps := strconv.Itoa(p)
		l4, err := listen("tcp4", net.JoinHostPort("127.0.0.1", ps))
		if err != nil {
			continue
		}
		l6, err := listen("tcp6", net.JoinHostPort("::1", ps))
		switch {
		case err == nil:
			return []net.Listener{l4, l6}, p, nil
		case noIPv6(err):
			return []net.Listener{l4}, p, nil
		}
		l4.Close()
	}
	return nil, 0, fmt.Errorf("%w in %s", ErrNoFreePort, portRange(ports))
}

// noIPv6 reports whether the error means that the machine has no IPv6 loopback address.
func noIPv6(err error) bool {
	return errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EPROTONOSUPPORT)
}

func portRange(ports []int) string {
	contiguous := true
	for i := 1; i < len(ports); i++ {
		if ports[i] != ports[i-1]+1 {
			contiguous = false
		}
	}
	if contiguous && len(ports) > 0 {
		return fmt.Sprintf("(%d..%d)", ports[0], ports[len(ports)-1]+1)
	}
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.Itoa(p)
	}
	return "(" + strings.Join(s, ", ") + ")"
}

const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// randomAlnum draws bytes below 248 (4 * 62) only, so that every character has the same probability.
func randomAlnum(n int) (string, error) {
	out := make([]byte, 0, n)
	buf := make([]byte, n*2)
	for len(out) < n {
		if _, err := rand.Read(buf); err != nil {
			return "", fmt.Errorf("sso: random: %w", err)
		}
		for _, b := range buf {
			if b < 248 && len(out) < n {
				out = append(out, alnum[int(b)%62])
			}
		}
	}
	return string(out), nil
}

// challengeS256 is the PKCE S256 transform (RFC 7636 section 4.2).
func challengeS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// handler is the callback endpoint. It sends the first genuine code and counts all other requests.
type handler struct {
	state string
	hosts [2]string
	logf  func(string, ...any)

	code  chan string
	abort chan struct{}

	mu      sync.Mutex
	done    bool
	bad     atomic.Int32
	maxBad  int32
	ignored atomic.Int32
}

func newHandler(state string, port int, logf func(string, ...any)) *handler {
	p := strconv.Itoa(port)
	return &handler{
		state:  state,
		hosts:  [2]string{"localhost:" + p, "127.0.0.1:" + p},
		maxBad: MaxBadRequests,
		logf:   logf,
		code:   make(chan string, 1),
		abort:  make(chan struct{}),
	}
}

const (
	successPage = "<!doctype html><html><head><meta charset=\"utf-8\"><title>Success | gbw</title></head><body>" +
		"<h1>Successfully authenticated with gbw</h1><p>You can close this tab and return to the terminal.</p></body></html>"
	failurePage = "<!doctype html><html><head><meta charset=\"utf-8\"><title>Failed | gbw</title></head><body>" +
		"<h1>The login with gbw failed</h1><p>You can close this tab and return to the terminal.</p></body></html>"
)

func reply(w http.ResponseWriter, status int, body string) {
	hd := w.Header()
	hd.Set("Content-Type", "text/html; charset=utf-8")
	hd.Set("Cache-Control", "no-store")
	hd.Set("Content-Security-Policy", "default-src 'none'")
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Referrer-Policy", "no-referrer")
	hd.Set("Connection", "close")
	if status == http.StatusMethodNotAllowed {
		hd.Set("Allow", http.MethodGet)
	}
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

// ignore answers a request that does not have the shape of the callback. It is not counted: any web page or
// local process can send such requests, and they must not end the login.
func (h *handler) ignore(w http.ResponseWriter, status int, why string) {
	reply(w, status, failurePage)
	if h.ignored.Add(1) <= maxLoggedIgnored {
		h.logf("sso: ignored a request (%s)", why)
	}
}

// reject answers a request with the right shape and a wrong state or code. It counts toward MaxBadRequests.
func (h *handler) reject(w http.ResponseWriter, why string) {
	reply(w, http.StatusBadRequest, failurePage)
	n := h.bad.Add(1)
	h.logf("sso: ignored a request (%s)", why)
	if n == h.maxBad {
		close(h.abort)
	}
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method != http.MethodGet:
		h.ignore(w, http.StatusMethodNotAllowed, "method")
		return
	case r.URL.Path != "/":
		h.ignore(w, http.StatusNotFound, "path")
		return
	case subtle.ConstantTimeCompare([]byte(r.Host), []byte(h.hosts[0]))|
		subtle.ConstantTimeCompare([]byte(r.Host), []byte(h.hosts[1])) != 1:
		h.ignore(w, http.StatusBadRequest, "host")
		return
	}
	code, why := h.query(r)
	if why != "" {
		h.reject(w, why)
		return
	}
	h.mu.Lock()
	first := !h.done
	h.done = true
	h.mu.Unlock()
	if !first {
		reply(w, http.StatusBadRequest, failurePage)
		return
	}
	h.code <- code
	reply(w, http.StatusOK, successPage)
}

// query returns the code of a request with the right state, or a fixed reason for the log.
func (h *handler) query(r *http.Request) (code, why string) {
	q, err := parseQuery(r.URL.RawQuery)
	if err != nil {
		return "", "query"
	}
	cs, ss := q["code"], q["state"]
	if len(cs) != 1 || len(ss) != 1 {
		return "", "parameters"
	}
	// The web vault can append "_identifier=<id>" to the state (rbw does the same split).
	got, _, _ := strings.Cut(ss[0], "_identifier=")
	if subtle.ConstantTimeCompare([]byte(got), []byte(h.state)) != 1 {
		return "", "state"
	}
	c := cs[0]
	if c == "" || len(c) > maxCodeLen {
		return "", "code length"
	}
	for i := 0; i < len(c); i++ {
		if c[i] < 0x21 || c[i] > 0x7e {
			return "", "code characters"
		}
	}
	return c, ""
}
