// Package tlspolicy builds the HTTP client of gbw: TLS 1.3 with post-quantum
// key exchange groups, a client certificate, and no redirect follow.
package tlspolicy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/zeylos/gbw/internal/dirs"
)

// MaxClientCertSize is the size limit of the client certificate file.
const MaxClientCertSize = 1 << 20

// ErrHTTPSProxyWithClientCert means that the proxy of a request has the scheme https while a client certificate is set.
var ErrHTTPSProxyWithClientCert = errors.New("an HTTPS proxy cannot be used together with client_cert_path: the proxy would receive the client certificate")

// ErrInsecureHTTP means that a request used plain http to a non-loopback host.
var ErrInsecureHTTP = errors.New("plain http to a host that is not loopback is refused")

// ErrInsecureTarget means that a plain http request would connect to an address that is not loopback.
var ErrInsecureTarget = errors.New("plain http connection to an address that is not loopback is refused")

// Options sets the TLS policy.
type Options struct {
	// AllowLegacyCurves adds X25519 and P-256 (config key allow_legacy_tls_curves).
	AllowLegacyCurves bool
	// AllowTLS12 sets the minimum version to TLS 1.2 (config key allow_tls12).
	AllowTLS12 bool
	// AllowInsecureHTTP permits plain http to a host that is not loopback.
	AllowInsecureHTTP bool
	// ClientCertPath is one PEM file with the certificate chain and the private key.
	ClientCertPath string
	// Warn receives a message once per host when a connection has no post-quantum group.
	Warn func(msg string)
	// Proxy replaces http.ProxyFromEnvironment. It is for tests.
	Proxy func(*http.Request) (*url.URL, error)
	// RootCAs replaces the system roots. It is for tests.
	RootCAs *x509.CertPool
}

// PolicyError is a handshake failure with a hint about the config key that can help.
type PolicyError struct {
	Host string
	Hint string
	Err  error
}

func (e *PolicyError) Error() string {
	return fmt.Sprintf("TLS handshake with %s failed: %v (%s)", e.Host, e.Err, e.Hint)
}

func (e *PolicyError) Unwrap() error { return e.Err }

func postQuantum(id tls.CurveID) bool {
	switch id {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024:
		return true
	}
	return false
}

func groupName(id tls.CurveID) string {
	switch id {
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	case tls.MLKEM1024:
		return "MLKEM1024"
	case tls.CurveP256:
		return "P-256"
	case tls.CurveP384:
		return "P-384"
	case tls.CurveP521:
		return "P-521"
	case tls.X25519:
		return "X25519"
	case 0:
		return "none"
	}
	return fmt.Sprintf("group %d", uint16(id))
}

func curves(legacy bool) []tls.CurveID {
	// Go ignores this order and prefers its own post-quantum groups.
	c := []tls.CurveID{
		tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024,
		tls.CurveP384, tls.CurveP521,
	}
	if legacy {
		c = append(c, tls.X25519, tls.CurveP256)
	}
	return c
}

// readCertFile reads a regular file that the effective user or root owns. It follows symbolic links: system
// certificate paths are often links. The file is not secret from the config author, so only the size and
// the file type are strict.
func readCertFile(path string) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, &fs.PathError{Op: "fstat", Path: path, Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, fmt.Errorf("%w: %s", dirs.ErrNotRegular, path)
	}
	if uid := int(st.Uid); uid != os.Geteuid() && uid != 0 {
		return nil, fmt.Errorf("%w: %s: owner uid %d, expected %d or 0", dirs.ErrOwner, path, uid, os.Geteuid())
	}
	if st.Size > MaxClientCertSize {
		return nil, fmt.Errorf("%w: %s: %d bytes, limit %d", dirs.ErrTooLarge, path, st.Size, MaxClientCertSize)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxClientCertSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxClientCertSize {
		return nil, fmt.Errorf("%w: %s: limit %d", dirs.ErrTooLarge, path, MaxClientCertSize)
	}
	return data, nil
}

func loadClientCert(path string) (tls.Certificate, error) {
	pemData, err := readCertFile(path)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("client certificate %s: %w", path, err)
	}
	cert, err := tls.X509KeyPair(pemData, pemData)
	for i := range pemData {
		pemData[i] = 0
	}
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("client certificate %s: %w", path, err)
	}
	return cert, nil
}

// NewTransport returns a transport with the TLS policy. It does not refuse plain http: use NewClient.
func NewTransport(o Options) (*http.Transport, error) {
	t, _, err := newTransport(o)
	return t, err
}

type warner struct {
	warn func(string)
	seen sync.Map
}

func (w *warner) check(host string, cs tls.ConnectionState) {
	if w.warn == nil || host == "" || postQuantum(cs.CurveID) {
		return
	}
	if _, dup := w.seen.LoadOrStore(strings.ToLower(host), struct{}{}); dup {
		return
	}
	group := groupName(cs.CurveID)
	if cs.CurveID == 0 {
		group = "none (TLS version " + tls.VersionName(cs.Version) + ")"
	}
	w.warn(fmt.Sprintf("the connection to %s uses the key exchange group %s, which is not post-quantum", host, group))
}

func newTransport(o Options) (*http.Transport, *warner, error) {
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: curves(o.AllowLegacyCurves),
		RootCAs:          o.RootCAs,
	}
	if o.AllowTLS12 {
		cfg.MinVersion = tls.VersionTLS12
	}
	if o.ClientCertPath != "" {
		cert, err := loadClientCert(o.ClientCertPath)
		if err != nil {
			return nil, nil, err
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	w := &warner{warn: o.Warn}
	// The server name is empty for an IP literal: NewClient also checks resp.TLS with the request host.
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		w.check(cs.ServerName, cs)
		return nil
	}
	t := &http.Transport{
		Proxy:                 proxyFunc(o),
		DialContext:           guardedDial,
		TLSClientConfig:       cfg,
		TLSHandshakeTimeout:   30 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          10,
		ForceAttemptHTTP2:     true,
	}
	return t, w, nil
}

// proxyFunc refuses an https proxy when a client certificate is set: Go uses the TLS config of the transport
// for the connection to an https proxy, and the proxy would see the certificate.
func proxyFunc(o Options) func(*http.Request) (*url.URL, error) {
	base := o.Proxy
	if base == nil {
		base = http.ProxyFromEnvironment
	}
	return func(req *http.Request) (*url.URL, error) {
		u, err := base(req)
		if err == nil && u != nil && o.ClientCertPath != "" && strings.EqualFold(u.Scheme, "https") {
			return nil, ErrHTTPSProxyWithClientCert
		}
		return u, err
	}
}

type guard struct {
	next http.RoundTripper
	o    Options
	w    *warner
}

func (g *guard) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme == "http" && !g.o.AllowInsecureHTTP {
		if !isLoopbackHost(req.URL.Hostname()) {
			return nil, fmt.Errorf("%w: %s", ErrInsecureHTTP, req.URL.Host)
		}
		req = req.WithContext(context.WithValue(req.Context(), loopbackOnlyKey{}, true))
	}
	resp, err := g.next.RoundTrip(req)
	if err != nil {
		return nil, g.explain(req, err)
	}
	if resp.TLS != nil {
		g.w.check(req.URL.Hostname(), *resp.TLS)
	}
	return resp, nil
}

func (g *guard) explain(req *http.Request, err error) error {
	msg := err.Error()
	host := req.URL.Host
	switch {
	case strings.Contains(msg, "protocol version not supported"),
		strings.Contains(msg, "server selected unsupported protocol version"):
		if g.o.AllowTLS12 {
			return err
		}
		return &PolicyError{Host: host, Err: err, Hint: "the server did not offer an accepted TLS version (1.3 is required). An attacker in the network path can cause this too. The config key allow_tls12 exists for a server that you control and know to be limited"}
	case strings.Contains(msg, "remote error: tls: handshake failure"),
		strings.Contains(msg, "no ECDHE curve supported"),
		strings.Contains(msg, "server selected unsupported group"):
		if g.o.AllowLegacyCurves {
			return err
		}
		return &PolicyError{Host: host, Err: err, Hint: "the server did not offer an accepted key exchange group. An attacker in the network path can cause this too. The config key allow_legacy_tls_curves exists for a server that you control and know to be limited"}
	}
	return err
}

// NewClient returns an http.Client that applies the TLS policy. It does not follow redirects.
func NewClient(o Options) (*http.Client, error) {
	t, w, err := newTransport(o)
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Transport:     &guard{next: t, o: o, w: w},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback() && !a.Is4In6() && a.Zone() == ""
}

type loopbackOnlyKey struct{}

// Seams for tests.
var (
	lookupAddrs = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
	baseDial = (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext
)

// guardedDial refuses a non-loopback address for a plain http request. It resolves the name itself and dials
// the resolved address, so that a second lookup cannot give another answer.
func guardedDial(ctx context.Context, network, addr string) (net.Conn, error) {
	if only, _ := ctx.Value(loopbackOnlyKey{}).(bool); !only {
		return baseDial(ctx, network, addr)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else if addrs, err = lookupAddrs(ctx, host); err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("%w: %s resolves to no address", ErrInsecureTarget, host)
	}
	for _, a := range addrs {
		if !a.Unmap().IsLoopback() || a.Zone() != "" {
			return nil, fmt.Errorf("%w: %s resolves to %s", ErrInsecureTarget, host, a)
		}
	}
	var lastErr error
	for _, a := range addrs {
		c, err := baseDial(ctx, network, net.JoinHostPort(a.String(), port))
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	return nil, lastErr
}
