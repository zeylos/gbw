package mockserver

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"
)

type certSet struct {
	ca     *x509.Certificate
	caPEM  []byte
	leaf   tls.Certificate
	failed error
}

var (
	certOnce sync.Once
	certs    certSet
)

// loadCerts creates one CA and one server certificate per test process. Both use RSA keys.
func loadCerts() *certSet {
	certOnce.Do(func() { certs = makeCerts() })
	return &certs
}

func makeCerts() certSet {
	var cs certSet
	fail := func(err error) certSet { cs.failed = err; return cs }
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fail(err)
	}
	now := time.Now()
	caTpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "gbw mockserver test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour * 30),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		return fail(err)
	}
	if cs.ca, err = x509.ParseCertificate(caDER); err != nil {
		return fail(err)
	}
	cs.caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fail(err)
	}
	ips := []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				ips = append(ips, ipn.IP)
			}
		}
	}
	leafTpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour * 30),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"localhost"}, IPAddresses: ips,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, cs.ca, &leafKey.PublicKey, caKey)
	if err != nil {
		return fail(err)
	}
	cs.leaf = tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
	return cs
}

func serverCert(t testing.TB) tls.Certificate {
	t.Helper()
	c := loadCerts()
	if c.failed != nil {
		t.Fatal("mockserver: ", c.failed)
	}
	return c.leaf
}

func caCert(t testing.TB) *x509.Certificate {
	t.Helper()
	c := loadCerts()
	if c.failed != nil {
		t.Fatal("mockserver: ", c.failed)
	}
	return c.ca
}

func caPEM(t testing.TB) []byte {
	t.Helper()
	c := loadCerts()
	if c.failed != nil {
		t.Fatal("mockserver: ", c.failed)
	}
	return c.caPEM
}
