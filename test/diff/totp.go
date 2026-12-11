package diff

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // TOTP uses HMAC-SHA1 by default.
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// TOTPSpec is a parsed secret of the fixture. It is an independent implementation, for the checks of the harness only.
type TOTPSpec struct {
	Secret []byte
	Algo   string // SHA1, SHA256, SHA512 or STEAM
	Digits int
	Period int
}

// ParseTOTP reads a bare base32 secret, an otpauth URL or a steam URL.
func ParseTOTP(s string) (*TOTPSpec, error) {
	spec := &TOTPSpec{Algo: "SHA1", Digits: 6, Period: 30}
	secret := s
	if u, err := url.Parse(s); err == nil && u.Scheme != "" && strings.Contains(s, "://") {
		switch u.Scheme {
		case "steam":
			spec.Algo, spec.Digits = "STEAM", 5
			secret = u.Host
		case "otpauth":
			q := u.Query()
			secret = q.Get("secret")
			if a := q.Get("algorithm"); a != "" {
				spec.Algo = strings.ToUpper(a)
			}
			var err error
			if d := q.Get("digits"); d != "" {
				if spec.Digits, err = strconv.Atoi(d); err != nil {
					return nil, err
				}
			}
			if p := q.Get("period"); p != "" {
				if spec.Period, err = strconv.Atoi(p); err != nil {
					return nil, err
				}
			}
		default:
			return nil, fmt.Errorf("scheme %q", u.Scheme)
		}
	}
	secret = strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(secret, "="))
	if err != nil {
		return nil, err
	}
	spec.Secret = key
	return spec, nil
}

const steamAlphabet = "23456789BCDFGHJKMNPQRTVWXY"

// Code returns the code for the time.
func (s *TOTPSpec) Code(t time.Time) string {
	var h func() hash.Hash
	switch s.Algo {
	case "SHA256":
		h = sha256.New
	case "SHA512":
		h = sha512.New
	default:
		h = sha1.New
	}
	counter := uint64(t.Unix()) / uint64(s.Period)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	m := hmac.New(h, s.Secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	if s.Algo == "STEAM" {
		out := make([]byte, s.Digits)
		for i := range out {
			out[i] = steamAlphabet[bin%uint32(len(steamAlphabet))]
			bin /= uint32(len(steamAlphabet))
		}
		return string(out)
	}
	mod := uint32(1)
	for i := 0; i < s.Digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", s.Digits, bin%mod)
}
