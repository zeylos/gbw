package twofactor

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/zeylos/gbw/internal/api"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Limits of a challenge from the server.
const (
	MinChallenge      = 16
	MaxChallenge      = 1024
	MaxAllowedCreds   = 64
	MaxCredentialID   = 1023
	MaxRPID           = 253
	MaxRequestJSON    = 1 << 20
	DefaultTimeout    = 60 * time.Second
	MinTimeout        = 10 * time.Second
	MaxTimeout        = 120 * time.Second
	maxTokenFieldSize = 64 << 10
)

// Errors of the WebAuthn relay.
var (
	ErrUserVerificationRequired = errors.New("the server requires user verification, which gbw does not support")
	ErrInvalidRequest           = errors.New("invalid WebAuthn request from the server")
	// ErrAppIDMismatch is joined to ErrRPIDMismatch when the appid is the field that failed.
	ErrAppIDMismatch = errors.New("the WebAuthn appid does not match the web vault origin")
	ErrRPIDMismatch  = errors.New("the WebAuthn relying party does not match the web vault origin")
	ErrInvalidOrigin = errors.New("invalid WebAuthn origin")
	ErrNoSecurityKey = errors.New("no security key found")
)

// WebAuthnRequest is the checked content of TwoFactorProviders2["7"].
type WebAuthnRequest struct {
	Challenge        []byte
	RPID             string
	AllowCredentials [][]byte
	UserVerification string
	AppID            string
	Timeout          time.Duration
}

// Assertion is the answer of a security key.
type Assertion struct {
	CredentialID, AuthenticatorData, Signature, ClientDataJSON []byte
	UsedAppID                                                  bool
}

// KeyDemandsUVError means that exactly one connected key holds the credential and always demands user
// verification (the option alwaysUv). It matches ErrUserVerificationRequired under errors.Is, so the old
// callers still see the old error. A caller that has a UVAsserter can then ask for the PIN.
type KeyDemandsUVError struct{ Device string }

func (e *KeyDemandsUVError) Error() string {
	return fmt.Sprintf("the security key %s demands a PIN, and the server did not ask for user verification", e.Device)
}

func (e *KeyDemandsUVError) Is(target error) bool { return target == ErrUserVerificationRequired }

// Asserter talks to a security key. The login code never calls Assert before Validate succeeded.
type Asserter interface {
	Present() bool
	Assert(ctx context.Context, req WebAuthnRequest, clientDataJSON []byte) (Assertion, error)
}

// UVAsserter is an optional interface of an Asserter. AssertUV asks the PIN of the key and gives the same
// assertion as Assert, with the user verified. The caller must use it only after Assert returned a
// *KeyDemandsUVError.
type UVAsserter interface {
	AssertUV(ctx context.Context, req WebAuthnRequest, clientDataJSON []byte) (Assertion, error)
}

func decodeB64URL(s string) ([]byte, error) {
	return base64.RawURLEncoding.Strict().DecodeString(strings.TrimRight(s, "="))
}

// ParseWebAuthnChallenge reads the WebAuthn object of the server. It does not check the origin: call Validate.
func ParseWebAuthnChallenge(raw json.RawMessage) (WebAuthnRequest, error) {
	var req WebAuthnRequest
	if len(raw) == 0 || len(raw) > MaxRequestJSON {
		return req, fmt.Errorf("%w: size", ErrInvalidRequest)
	}
	var w struct {
		Challenge        *string `json:"challenge"`
		RPID             *string `json:"rpId"`
		AllowCredentials []struct {
			Type string `json:"type"`
			ID   string `json:"id"`
		} `json:"allowCredentials"`
		UserVerification string          `json:"userVerification"`
		Timeout          json.RawMessage `json:"timeout"`
		Extensions       *struct {
			AppID json.RawMessage `json:"appid"`
		} `json:"extensions"`
	}
	if err := json.Unmarshal(raw, &w); err != nil {
		return req, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	if w.Challenge == nil {
		return req, fmt.Errorf("%w: challenge is missing", ErrInvalidRequest)
	}
	ch, err := decodeB64URL(*w.Challenge)
	if err != nil || len(ch) < MinChallenge || len(ch) > MaxChallenge {
		return req, fmt.Errorf("%w: challenge must be base64url of %d to %d bytes", ErrInvalidRequest, MinChallenge, MaxChallenge)
	}
	if w.RPID == nil || *w.RPID == "" || len(*w.RPID) > MaxRPID {
		return req, fmt.Errorf("%w: rpId is missing or too long", ErrInvalidRequest)
	}
	if len(w.AllowCredentials) > MaxAllowedCreds {
		return req, fmt.Errorf("%w: more than %d allowed credentials", ErrInvalidRequest, MaxAllowedCreds)
	}
	req.Challenge, req.RPID, req.UserVerification = ch, *w.RPID, w.UserVerification
	for _, c := range w.AllowCredentials {
		if c.Type != "public-key" {
			continue
		}
		id, err := decodeB64URL(c.ID)
		if err != nil || len(id) == 0 || len(id) > MaxCredentialID {
			return WebAuthnRequest{}, fmt.Errorf("%w: invalid credential id", ErrInvalidRequest)
		}
		req.AllowCredentials = append(req.AllowCredentials, id)
	}
	req.Timeout = DefaultTimeout
	if ms, err := strconv.ParseFloat(strings.Trim(string(w.Timeout), `" `), 64); err == nil && ms > 0 {
		// The cap comes first: a huge float must not overflow the conversion to a duration.
		ms = min(ms, float64(MaxTimeout/time.Millisecond))
		req.Timeout = min(max(time.Duration(ms*float64(time.Millisecond)), MinTimeout), MaxTimeout)
	}
	if w.Extensions != nil {
		var s string
		if json.Unmarshal(w.Extensions.AppID, &s) == nil {
			if len(s) > 2048 {
				return WebAuthnRequest{}, fmt.Errorf("%w: appid is too long", ErrInvalidRequest)
			}
			req.AppID = s
		}
	}
	return req, nil
}

func isLoopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback() && !strings.Contains(h, "%")
}

// NormalizeOrigin returns the serialised origin: lower-case scheme and host, no default port, no path.
// It accepts https, and http for a loopback host only.
func NormalizeOrigin(origin string) (string, error) { return originOf(origin, false) }

// originOf serialises the origin of a URL. A URL (appid) may have a path; an origin may not.
func originOf(origin string, allowPath bool) (string, error) {
	bad := func(why string) (string, error) {
		return "", fmt.Errorf("%w: %s (need https://host[:port])", ErrInvalidOrigin, why)
	}
	if !utf8.ValidString(origin) || strings.ContainsAny(origin, "\x00\r\n\t ") {
		return bad("invalid characters")
	}
	u, err := url.Parse(origin)
	if err != nil || u.Opaque != "" || u.User != nil || (!allowPath && (u.RawQuery != "" || u.Fragment != "" || u.ForceQuery || (u.Path != "" && u.Path != "/"))) {
		return bad("not an origin")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || !isASCII(host) || strings.HasSuffix(host, ".") {
		return bad("host")
	}
	scheme := strings.ToLower(u.Scheme)
	defPort := "443"
	switch scheme {
	case "https":
	case "http":
		defPort = "80"
		if !isLoopbackHost(host) {
			return bad("http is allowed for loopback hosts only")
		}
	default:
		return bad("scheme")
	}
	out := scheme + "://"
	if strings.Contains(host, ":") {
		out += "[" + host + "]"
	} else {
		out += host
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return bad("port")
		}
		if strconv.Itoa(n) != defPort {
			out += ":" + strconv.Itoa(n)
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return bad("port")
	}
	return out, nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 || s[i] < 0x20 {
			return false
		}
	}
	return true
}

func validRPID(s string) bool {
	if s == "" || len(s) > MaxRPID {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// RPIDMatches reports whether rpID is the host of the origin or a parent domain of it.
// There is no public suffix list: a parent domain must have a dot, and an IP host needs equality.
func RPIDMatches(rpID, host string) bool {
	if !validRPID(rpID) {
		return false
	}
	if rpID == host {
		return true
	}
	if net.ParseIP(host) != nil || net.ParseIP(rpID) != nil || strings.Contains(host, ":") {
		return false
	}
	return strings.Contains(rpID, ".") && strings.HasSuffix(host, "."+rpID)
}

// Validate is the mandatory client check. It binds the request to the origin of the web vault, so that a
// hostile server cannot get an assertion for another site.
func (r WebAuthnRequest) Validate(origin string) error {
	o, err := NormalizeOrigin(origin)
	if err != nil {
		return err
	}
	ou, _ := url.Parse(o)
	host := strings.ToLower(ou.Hostname())
	if !RPIDMatches(r.RPID, host) {
		return fmt.Errorf("%w: rpId %q, origin %q", ErrRPIDMismatch, api.SanitizeMessage(r.RPID), o)
	}
	if r.AppID != "" {
		ao, err := originOf(r.AppID, true)
		if err != nil || ao != o {
			return fmt.Errorf("%w (%w): appid %q", ErrRPIDMismatch, ErrAppIDMismatch, api.SanitizeMessage(r.AppID))
		}
	}
	if r.UserVerification == "required" {
		return ErrUserVerificationRequired
	}
	return nil
}

// BuildClientDataJSON returns the browser serialisation of the client data of a WebAuthn get call.
func BuildClientDataJSON(challenge []byte, origin string) []byte {
	b := []byte(`{"type":"webauthn.get","challenge":"`)
	b = base64.RawURLEncoding.AppendEncode(b, challenge)
	b = append(b, `","origin":`...)
	b = appendJSONString(b, origin)
	return append(b, `,"crossOrigin":false}`...)
}

// appendJSONString follows the serialisation of the WebAuthn specification (5.8.1.1).
func appendJSONString(b []byte, s string) []byte {
	const hexd = "0123456789abcdef"
	b = append(b, '"')
	for _, r := range strings.ToValidUTF8(s, "�") {
		switch {
		case r == '"':
			b = append(b, `\"`...)
		case r == '\\':
			b = append(b, `\\`...)
		case r < 0x20:
			b = append(b, '\\', 'u', '0', '0', hexd[r>>4], hexd[r&15])
		default:
			b = utf8.AppendRune(b, r)
		}
	}
	return append(b, '"')
}

// EncodeToken builds the twoFactorToken string from an assertion.
func EncodeToken(a Assertion) (string, error) {
	switch {
	case len(a.CredentialID) == 0 || len(a.CredentialID) > MaxCredentialID:
		return "", errors.New("twofactor: assertion has no valid credential id")
	case len(a.AuthenticatorData) < 37 || len(a.AuthenticatorData) > maxTokenFieldSize:
		return "", errors.New("twofactor: assertion has invalid authenticator data")
	case len(a.Signature) == 0 || len(a.Signature) > maxTokenFieldSize:
		return "", errors.New("twofactor: assertion has no valid signature")
	case len(a.ClientDataJSON) == 0 || len(a.ClientDataJSON) > maxTokenFieldSize:
		return "", errors.New("twofactor: assertion has no client data")
	}
	e := base64.RawURLEncoding.EncodeToString
	id := e(a.CredentialID)
	type ext struct {
		AppID bool `json:"appid"`
	}
	type resp struct {
		AuthenticatorData string `json:"authenticatorData"`
		ClientDataJSON    string `json:"clientDataJson"`
		Signature         string `json:"signature"`
	}
	out, err := json.Marshal(struct {
		ID         string `json:"id"`
		RawID      string `json:"rawId"`
		Type       string `json:"type"`
		Extensions ext    `json:"extensions"`
		Response   resp   `json:"response"`
	}{id, id, "public-key", ext{a.UsedAppID}, resp{e(a.AuthenticatorData), e(a.ClientDataJSON), e(a.Signature)}})
	return string(out), err
}
