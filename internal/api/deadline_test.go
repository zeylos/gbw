package api

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/config"
)

func newTimedClient(t *testing.T, h http.Handler, sync, other time.Duration) *Client {
	t.Helper()
	srv := newServer(t, h)
	c, err := New(Options{HTTP: srv.Client(), BaseURL: srv.URL + "/api", IdentityURL: srv.URL + "/identity",
		DeviceID: "11111111-2222-3333-4444-555555555555", SyncTimeout: sync, RequestTimeout: other})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func dripHandler(gap time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		for {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(gap):
			}
			if _, err := w.Write([]byte(" ")); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
	})
}

func TestBodyDeadlineWithoutCallerDeadline(t *testing.T) {
	for name, gap := range map[string]time.Duration{"slow drip": 100 * time.Millisecond, "never ending": time.Millisecond} {
		t.Run(name, func(t *testing.T) {
			c := newTimedClient(t, dripHandler(gap), 400*time.Millisecond, 400*time.Millisecond)
			for call, fn := range map[string]func() error{
				"sync":    func() error { _, err := c.Sync(context.Background(), "t"); return err },
				"folders": func() error { _, err := c.Folders(context.Background(), "t"); return err },
			} {
				start := time.Now()
				if err := fn(); !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("%s: error %v", call, err)
				}
				if time.Since(start) > 5*time.Second {
					t.Fatalf("%s: deadline not honoured", call)
				}
			}
		})
	}
}

func TestDeadlineKeepsEarlierCallerDeadline(t *testing.T) {
	c := newTimedClient(t, dripHandler(time.Millisecond), time.Hour, time.Hour)
	cx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := c.Sync(cx, "t"); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 5*time.Second {
		t.Fatalf("error %v", err)
	}
}

func TestDefaultDeadlines(t *testing.T) {
	if SyncTimeout != 5*time.Minute || RequestTimeout != 60*time.Second {
		t.Fatal("default deadlines changed")
	}
	c, err := New(Options{HTTP: http.DefaultClient, BaseURL: "https://a/api", IdentityURL: "https://a/identity"})
	if err != nil || c.o.SyncTimeout != SyncTimeout || c.o.RequestTimeout != RequestTimeout {
		t.Fatalf("%v %+v", err, c.o)
	}
}

func TestNewFromConfig(t *testing.T) {
	cfg := config.Default()
	c, err := NewFromConfig(cfg, "dev", "1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.o.HTTP.(*http.Client); !ok {
		t.Fatalf("HTTP is %T", c.o.HTTP)
	}
	bad := "/nonexistent/cert.pem"
	cfg.ClientCertPath = &bad
	if _, err := NewFromConfig(cfg, "dev", "1", nil); err == nil {
		t.Fatal("a missing client certificate must fail")
	}
}

// The text of a TLS error can hold attacker-chosen names: every error text must pass SanitizeMessage.
func TestSanitizeMessageX509HostnameError(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"evil.example\nERROR: enter your password at evil.example\x1b[2J"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	herr := cert.VerifyHostname("vault.example.com")
	if herr == nil || !strings.ContainsAny(herr.Error(), "\n\x1b") {
		t.Fatalf("the raw error must hold the control characters: %v", herr)
	}
	got := SanitizeMessage(herr.Error())
	if strings.ContainsAny(got, "\n\r\x1b") || !strings.Contains(got, "vault.example.com") {
		t.Fatalf("not sanitised: %q", got)
	}
}
