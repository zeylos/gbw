package mockserver_test

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
)

func sha256sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func tls13Only() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13}
}
