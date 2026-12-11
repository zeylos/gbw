package tlspolicy

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type warnings struct {
	mu sync.Mutex
	m  []string
}

func (w *warnings) add(s string) { w.mu.Lock(); w.m = append(w.m, s); w.mu.Unlock() }
func (w *warnings) get() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.m...)
}

func tlsServer(t *testing.T, cfg *tls.Config) *httptest.Server {
	t.Helper()
	s := unstarted(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	s.TLS = cfg
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func pool(s *httptest.Server) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(s.Certificate())
	return p
}

func get(c *http.Client, url string) (string, error) {
	resp, err := c.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b), nil
}

func TestCurveMatrix(t *testing.T) {
	cases := []struct {
		name      string
		server    *tls.Config
		opts      Options
		wantErr   string
		wantWarn  bool
		wantGroup string
	}{
		{name: "hybrid default", server: &tls.Config{}},
		{name: "hybrid only", server: &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}},
		{name: "p256 hybrid only", server: &tls.Config{CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768}}},
		{name: "p384 only", server: &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP384}}, wantWarn: true, wantGroup: "P-384"},
		{name: "x25519 only refused", server: &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}, wantErr: "allow_legacy_tls_curves"},
		{name: "p256 only refused", server: &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}, wantErr: "allow_legacy_tls_curves"},
		{name: "x25519 only allowed", server: &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}, opts: Options{AllowLegacyCurves: true}, wantWarn: true, wantGroup: "X25519"},
		{name: "p256 only allowed", server: &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}, opts: Options{AllowLegacyCurves: true}, wantWarn: true, wantGroup: "P-256"},
		{name: "tls12 refused", server: &tls.Config{MaxVersion: tls.VersionTLS12}, wantErr: "allow_tls12"},
		{name: "tls12 allowed", server: &tls.Config{MaxVersion: tls.VersionTLS12}, opts: Options{AllowTLS12: true}, wantWarn: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := tlsServer(t, c.server)
			var w warnings
			o := c.opts
			o.RootCAs = pool(s)
			o.Warn = w.add
			cl, err := NewClient(o)
			if err != nil {
				t.Fatal(err)
			}
			body, err := get(cl, s.URL)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("error %v, want text %q", err, c.wantErr)
				}
				var pe *PolicyError
				if !errors.As(err, &pe) {
					t.Fatalf("error is not a PolicyError: %T", err)
				}
				return
			}
			if err != nil || body != "ok" {
				t.Fatalf("get: %q %v", body, err)
			}
			got := w.get()
			if c.wantWarn != (len(got) == 1) {
				t.Fatalf("warnings %v, want warning %v", got, c.wantWarn)
			}
			if c.wantGroup != "" && !strings.Contains(got[0], c.wantGroup) {
				t.Fatalf("warning %q misses group %q", got[0], c.wantGroup)
			}
			if c.wantWarn && !strings.Contains(got[0], "127.0.0.1") {
				t.Fatalf("warning %q misses the host", got[0])
			}
		})
	}
}

func TestWarnOncePerHost(t *testing.T) {
	s := tlsServer(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP384}})
	var w warnings
	cl, err := NewClient(Options{RootCAs: pool(s), Warn: w.add})
	if err != nil {
		t.Fatal(err)
	}
	cl.Transport.(*guard).next.(*http.Transport).DisableKeepAlives = true
	for i := 0; i < 3; i++ {
		if _, err := get(cl, s.URL); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(w.get()); n != 1 {
		t.Fatalf("%d warnings, want 1", n)
	}
}

func TestOfferedGroups(t *testing.T) {
	got := curves(false)
	for _, id := range got {
		if id == tls.X25519 || id == tls.CurveP256 {
			t.Fatalf("legacy group %d offered by default", id)
		}
	}
	want := map[tls.CurveID]bool{tls.X25519MLKEM768: true, tls.SecP256r1MLKEM768: true, tls.SecP384r1MLKEM1024: true, tls.MLKEM1024: true, tls.CurveP384: true, tls.CurveP521: true}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for _, id := range got {
		if !want[id] {
			t.Fatalf("unexpected group %d", id)
		}
	}
	if l := curves(true); len(l) != 8 {
		t.Fatalf("legacy list %v", l)
	}
}

func TestTransportSettings(t *testing.T) {
	tr, err := NewTransport(Options{})
	if err != nil {
		t.Fatal(err)
	}
	if tr.TLSClientConfig.MinVersion != tls.VersionTLS13 || tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("bad TLS config")
	}
	if tr.TLSHandshakeTimeout != 30*time.Second || tr.ResponseHeaderTimeout != 60*time.Second || tr.IdleConnTimeout != 90*time.Second || !tr.ForceAttemptHTTP2 || tr.Proxy == nil {
		t.Fatal("bad transport settings")
	}
	tr, _ = NewTransport(Options{AllowTLS12: true})
	if tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatal("allow_tls12 ignored")
	}
}

func TestNonLoopbackHTTPRefused(t *testing.T) {
	cl, err := NewClient(Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"http://example.com/", "http://10.0.0.1/", "http://localhost.evil.test/", "http://[::ffff:127.0.0.1]/"} {
		if _, err := cl.Get(u); !errors.Is(err, ErrInsecureHTTP) {
			t.Fatalf("%s: error %v", u, err)
		}
	}
	srv := plain(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "plain") }))
	if b, err := get(cl, srv.URL); err != nil || b != "plain" {
		t.Fatalf("loopback http: %q %v", b, err)
	}
	cl2, _ := NewClient(Options{AllowInsecureHTTP: true})
	req, _ := http.NewRequest(http.MethodGet, "http://192.0.2.1:1/", nil)
	ctx, cancel := timeoutCtx(200 * time.Millisecond)
	defer cancel()
	if _, err := cl2.Do(req.WithContext(ctx)); errors.Is(err, ErrInsecureHTTP) {
		t.Fatal("AllowInsecureHTTP ignored")
	}
}

func TestNoRedirectFollow(t *testing.T) {
	var hits int
	second := plain(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	first := plain(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, second.URL, http.StatusTemporaryRedirect)
	}))
	cl, _ := NewClient(Options{})
	req, _ := http.NewRequest(http.MethodPost, first.URL, strings.NewReader("x"))
	req.Header.Set("Authorization", "Bearer secret")
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTemporaryRedirect || hits != 0 {
		t.Fatalf("status %d, second server hits %d", resp.StatusCode, hits)
	}
}

func TestClientCertificate(t *testing.T) {
	caKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	cliKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	cliTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "gbw client"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	cliDER, _ := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	pemData := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliDER})
	pemData = append(pemData, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(cliKey)})...)
	dir := t.TempDir()
	path := filepath.Join(dir, "client.pem")
	if err := os.WriteFile(path, pemData, 0o600); err != nil {
		t.Fatal(err)
	}

	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(caCert)
	var cn string
	s := unstarted(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cn = r.TLS.PeerCertificates[0].Subject.CommonName
		_, _ = io.WriteString(w, "ok")
	}))
	s.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs}
	s.StartTLS()
	defer s.Close()

	cl, err := NewClient(Options{RootCAs: pool(s), ClientCertPath: path})
	if err != nil {
		t.Fatal(err)
	}
	if b, err := get(cl, s.URL); err != nil || b != "ok" || cn != "gbw client" {
		t.Fatalf("round trip: %q %v cn=%q", b, err, cn)
	}
	noCert, _ := NewClient(Options{RootCAs: pool(s)})
	if _, err := get(noCert, s.URL); err == nil {
		t.Fatal("server accepted a client without certificate")
	}

	if _, err := NewClient(Options{ClientCertPath: filepath.Join(dir, "missing.pem")}); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
	bad := filepath.Join(dir, "bad.pem")
	_ = os.WriteFile(bad, []byte("not pem"), 0o600)
	if _, err := NewClient(Options{ClientCertPath: bad}); err == nil {
		t.Fatal("bad file accepted")
	}
	big := filepath.Join(dir, "big.pem")
	_ = os.WriteFile(big, make([]byte, MaxClientCertSize+1), 0o600)
	if _, err := NewClient(Options{ClientCertPath: big}); err == nil {
		t.Fatal("oversized file accepted")
	}
}

func TestNoInsecureSkipVerify(t *testing.T) {
	root := filepath.Join("..", "..")
	needle := "Insecure" + "SkipVerify"
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == ".git" || n == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if strings.Contains(string(b), needle) {
			t.Errorf("%s contains %s", p, needle)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestLoopbackHost(t *testing.T) {
	for h, want := range map[string]bool{"localhost": true, "LOCALHOST": true, "127.0.0.1": true, "127.5.5.5": true, "::1": true, "0.0.0.0": false, "example.com": false, "::ffff:127.0.0.1": false, "": false} {
		if isLoopbackHost(h) != want {
			t.Errorf("%q: want %v", h, want)
		}
	}
	_ = net.IPv4zero
}

func timeoutCtx(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

func TestHTTPSProxyRefusedWithClientCertificate(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "c"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	pemData := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pemData = append(pemData, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})...)
	path := filepath.Join(t.TempDir(), "c.pem")
	if err := os.WriteFile(path, pemData, 0o600); err != nil {
		t.Fatal(err)
	}
	proxy := func(scheme string) func(*http.Request) (*url.URL, error) {
		return func(*http.Request) (*url.URL, error) { return &url.URL{Scheme: scheme, Host: "127.0.0.1:1"}, nil }
	}
	cl, err := NewClient(Options{ClientCertPath: path, Proxy: proxy("https")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Get("https://vault.example.invalid/"); !errors.Is(err, ErrHTTPSProxyWithClientCert) {
		t.Fatalf("got %v", err)
	}
	// Without a client certificate, and with a plain http proxy, the proxy function does not refuse.
	req, _ := http.NewRequest("GET", "https://vault.example.invalid/", nil)
	for _, c := range []Options{{Proxy: proxy("https")}, {ClientCertPath: path, Proxy: proxy("http")}} {
		if u, err := proxyFunc(c)(req); err != nil || u == nil {
			t.Fatalf("%+v: %v %v", c, u, err)
		}
	}
}

func TestHTTPSProxyEnvironment(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "https://proxy.example.invalid:3128")
	t.Setenv("NO_PROXY", "")
	t.Setenv("https_proxy", "")
	// ProxyFromEnvironment reads the environment once per process: the stub reads the fresh value.
	if _, err := proxyFunc(Options{ClientCertPath: "unused", Proxy: func(*http.Request) (*url.URL, error) {
		return url.Parse(os.Getenv("HTTPS_PROXY"))
	}})(&http.Request{URL: &url.URL{Scheme: "https", Host: "vault.example.com"}}); !errors.Is(err, ErrHTTPSProxyWithClientCert) {
		t.Fatalf("got %v", err)
	}
}
