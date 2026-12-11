package tlspolicy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

var errFakeDial = errors.New("fake dial")

func fakeNet(t *testing.T, resolved ...string) *[]string {
	t.Helper()
	oldLookup, oldDial := lookupAddrs, baseDial
	t.Cleanup(func() { lookupAddrs, baseDial = oldLookup, oldDial })
	var dialed []string
	lookupAddrs = func(context.Context, string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, s := range resolved {
			out = append(out, netip.MustParseAddr(s))
		}
		return out, nil
	}
	baseDial = func(_ context.Context, _, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		return nil, errFakeDial
	}
	return &dialed
}

func TestPlainHTTPDialRefusesPublicAddress(t *testing.T) {
	for _, addrs := range [][]string{{"203.0.113.9"}, {"127.0.0.1", "203.0.113.9"}, {"::ffff:203.0.113.9"}, {"fe80::1%eth0"}} {
		dialed := fakeNet(t, addrs...)
		cl, err := NewClient(Options{})
		if err != nil {
			t.Fatal(err)
		}
		_, err = cl.Get("http://localhost:18790/")
		if !errors.Is(err, ErrInsecureTarget) {
			t.Errorf("%v: got %v", addrs, err)
		}
		if len(*dialed) != 0 {
			t.Errorf("%v: dialed %v", addrs, *dialed)
		}
	}
}

func TestPlainHTTPDialLoopbackUsesResolvedAddress(t *testing.T) {
	dialed := fakeNet(t, "::1", "127.0.0.1")
	cl, _ := NewClient(Options{})
	_, err := cl.Get("http://localhost:18790/")
	if !errors.Is(err, errFakeDial) {
		t.Fatal(err)
	}
	if len(*dialed) == 0 || (*dialed)[0] != "[::1]:18790" {
		t.Fatalf("dialed %v", *dialed)
	}
}

func TestPlainHTTPDialAllowInsecure(t *testing.T) {
	dialed := fakeNet(t, "203.0.113.9")
	cl, _ := NewClient(Options{AllowInsecureHTTP: true})
	_, err := cl.Get("http://localhost:18790/")
	if !errors.Is(err, errFakeDial) {
		t.Fatal(err)
	}
	if len(*dialed) != 1 || (*dialed)[0] != "localhost:18790" {
		t.Fatalf("dialed %v", *dialed)
	}
}

func TestHTTPSDialIsNotRestricted(t *testing.T) {
	dialed := fakeNet(t, "203.0.113.9")
	cl, _ := NewClient(Options{})
	_, err := cl.Get("https://vault.example.invalid/")
	if errors.Is(err, ErrInsecureTarget) || len(*dialed) != 1 {
		t.Fatal(err, *dialed)
	}
}

func TestReadCertFile(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.pem")
	os.WriteFile(real, []byte("x"), 0o644)
	link := filepath.Join(dir, "link.pem")
	os.Symlink(real, link)
	for _, p := range []string{real, link} {
		if b, err := readCertFile(p); err != nil || string(b) != "x" {
			t.Errorf("%s: %q %v", p, b, err)
		}
	}
	if _, err := readCertFile(dir); err == nil {
		t.Error("directory accepted")
	}
	if os.Geteuid() == 0 {
		os.Chown(real, 65534, 65534)
		if _, err := readCertFile(real); err == nil {
			t.Error("foreign owner accepted")
		}
	}
}
