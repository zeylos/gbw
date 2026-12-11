// Package totp parses TOTP secrets and generates codes like rbw 1.15.0
// (parse_totp_secret and generate_totp of src/bin/rbw/commands.rs, and
// totp-rs 5.7.0).
package totp

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"strconv"
	"time"
)

const defaultPeriod = 30

const steamChars = "23456789BCDFGHJKMNPQRTVWXY"

// Params holds the settings of one TOTP secret.
type Params struct {
	Secret    []byte
	Algorithm string // SHA1, SHA256, SHA512 or STEAM; checked by Generate
	Digits    uint64
	Period    uint64
}

// Wipe overwrites the secret.
func (p *Params) Wipe() { clear(p.Secret) }

// Parse parses a TOTP secret: an otpauth:// URL, a steam:// URL or a bare
// base32 secret.
func Parse(secret string) (Params, error) {
	u, ok := parseURL(secret)
	if !ok {
		key, err := DecodeSecret(secret)
		if err != nil {
			return Params{}, err
		}
		return Params{Secret: key, Algorithm: "SHA1", Digits: 6, Period: defaultPeriod}, nil
	}
	switch u.scheme {
	case "otpauth":
		return parseOtpauth(u)
	case "steam":
		if !u.hasHost {
			// rbw panics here (Option::unwrap on None).
			return Params{}, errors.New("called `Option::unwrap()` on a `None` value")
		}
		key, err := DecodeSecret(u.host)
		if err != nil {
			return Params{}, err
		}
		return Params{Secret: key, Algorithm: "STEAM", Digits: 5, Period: defaultPeriod}, nil
	}
	return Params{}, errors.New("totp secret url must have 'otpauth' or 'steam' scheme")
}

func parseOtpauth(u urlInfo) (Params, error) {
	if !u.hasHost || u.host != "totp" {
		return Params{}, errors.New("totp secret url must have totp host")
	}
	query := queryPairs(u.query)
	rawSecret, ok := query["secret"]
	if !ok {
		return Params{}, errors.New("totp secret url must have secret")
	}
	key, err := DecodeSecret(rawSecret)
	if err != nil {
		return Params{}, err
	}
	p := Params{Secret: key, Algorithm: "SHA1", Digits: 6, Period: defaultPeriod}
	if a, ok := query["algorithm"]; ok {
		p.Algorithm = a
	}
	if d, ok := query["digits"]; ok {
		n, ok := parseRustUint(d)
		if !ok {
			clear(key)
			return Params{}, errors.New("digits parameter in totp url must be a valid integer.")
		}
		p.Digits = n
	}
	if d, ok := query["period"]; ok {
		n, ok := parseRustUint(d)
		if !ok {
			clear(key)
			return Params{}, errors.New("period parameter in totp url must be a valid integer.")
		}
		p.Period = n
	}
	return p, nil
}

// parseRustUint accepts what str::parse::<u64> accepts: digits with one
// optional leading plus sign.
func parseRustUint(s string) (uint64, bool) {
	if len(s) > 1 && s[0] == '+' {
		s = s[1:]
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	return n, err == nil
}

// Generate returns the code of p at time t. It does not wipe p.Secret.
func Generate(p Params, t time.Time) (string, error) {
	var newHash func() hash.Hash
	digits, period := p.Digits, p.Period
	switch p.Algorithm {
	case "SHA1":
		newHash = sha1.New
	case "SHA256":
		newHash = sha256.New
	case "SHA512":
		newHash = sha512.New
	case "STEAM":
		newHash = sha1.New
		digits, period = 5, defaultPeriod
	default:
		return "", fmt.Errorf("%s is not a valid totp algorithm", p.Algorithm)
	}
	if period == 0 {
		return "", errors.New("totp period must not be zero")
	}
	secs := t.Unix()
	if secs < 0 {
		return "", errors.New("totp time must not be before the Unix epoch")
	}

	// totp-rs computes 10^digits in u32 and wraps in a release build.
	var modulus uint32 = 1
	if p.Algorithm != "STEAM" {
		if digits >= 32 {
			// For 32 digits and more rbw divides by zero and panics.
			return "", errors.New("totp digits must be less than 32")
		}
		for range digits {
			modulus *= 10
		}
	}

	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(secs)/period)
	mac := hmac.New(newHash, p.Secret)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 15
	n := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff

	if p.Algorithm == "STEAM" {
		out := make([]byte, digits)
		for i := range out {
			out[i] = steamChars[n%uint32(len(steamChars))]
			n /= uint32(len(steamChars))
		}
		return string(out), nil
	}
	return fmt.Sprintf("%0*d", int(digits), n%modulus), nil
}

// Code parses secret and returns the code at time t. It wipes the decoded
// key.
func Code(secret string, t time.Time) (string, error) {
	p, err := Parse(secret)
	if err != nil {
		return "", err
	}
	defer p.Wipe()
	return Generate(p, t)
}
