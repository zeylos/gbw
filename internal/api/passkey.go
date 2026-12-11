package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/zeylos/gbw/internal/db"
)

// Limits of the passkey parsers.
const (
	// MaxPasskeyResponse is the size limit of the assertion options response.
	MaxPasskeyResponse = 64 << 10
	// MaxPasskeyToken is the length limit of the assertion token of the server.
	MaxPasskeyToken = 16 << 10
	// MaxPRFString is the length limit of each string of a PRF option. Vaultwarden refuses longer ones.
	MaxPRFString = 2000
	// MaxPasskeyChallenge is the size limit of the decoded challenge.
	MaxPasskeyChallenge = 1024
	maxAllowCredentials = 64
	maxCredentialIDLen  = 1023
	maxRPIDLen          = 253
	maxOptionsTimeout   = time.Hour
)

// PasskeyOptions is the parsed answer of the assertion options call. Nothing in it is checked against the
// profile: the caller must validate it before it asks a device.
type PasskeyOptions struct {
	Token     string
	Challenge []byte
	RPID      string
	// AllowCredentials holds the decoded id of each entry of allowCredentials.
	AllowCredentials [][]byte
	// AppID is true when the options carry the extension appid.
	AppID            bool
	UserVerification string
	// Timeout is zero when the server gave none.
	Timeout time.Duration
}

// PasskeyGrant is the assertion of a security key for the webauthn grant. All fields are raw bytes.
type PasskeyGrant struct {
	Token             string
	CredentialID      []byte
	AuthenticatorData []byte
	Signature         []byte
	ClientDataJSON    []byte
	UserHandle        []byte
}

// PasskeyTokens is the result of the webauthn grant. It has no field for the protected user key, which the
// server returns for an account with a master password: the passkey mode never reads it.
type PasskeyTokens struct {
	AccessToken  string
	RefreshToken string
	// PRFOption is nil when the server sent no PRF option for the credential.
	PRFOption *db.PRFOption
}

// ErrPasskeyRejected means that the server refused the passkey assertion.
type ErrPasskeyRejected struct{ Message string }

func (e *ErrPasskeyRejected) Error() string {
	if e.Message == "" {
		return "the server refused the passkey login"
	}
	return "the server refused the passkey login: " + e.Message
}

// ErrSSORequired means that the server allows only the SSO login.
type ErrSSORequired struct{}

func (*ErrSSORequired) Error() string {
	return "the server requires the SSO login: the passkey login is not possible"
}

// ErrClientVersion means that the server refused the client version header.
type ErrClientVersion struct{ Message string }

func (e *ErrClientVersion) Error() string {
	if e.Message == "" {
		return "the server refused the client version"
	}
	return "the server refused the client version: " + e.Message
}

// lowerKeysStrict is lowerKeys that refuses two keys that differ in case only.
func lowerKeysStrict(raw []byte) (map[string]json.RawMessage, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil || top == nil {
		return nil, errors.New("not a JSON object")
	}
	m := make(map[string]json.RawMessage, len(top))
	for k, v := range top {
		l := strings.ToLower(k)
		if _, dup := m[l]; dup {
			return nil, fmt.Errorf("key %q appears twice", l)
		}
		m[l] = v
	}
	return m, nil
}

func decodeB64URL(s string) ([]byte, error) {
	return base64.RawURLEncoding.Strict().DecodeString(strings.TrimRight(s, "="))
}

// ParsePasskeyOptions reads the body of the assertion options call. Keys are read without regard to case.
func ParsePasskeyOptions(body []byte) (*PasskeyOptions, error) {
	bad := func(format string, a ...any) (*PasskeyOptions, error) {
		return nil, fmt.Errorf("%w: passkey options: %s", ErrBadResponse, fmt.Sprintf(format, a...))
	}
	top, err := lowerKeysStrict(body)
	if err != nil {
		return bad("%v", err)
	}
	var out PasskeyOptions
	var ok bool
	if out.Token, ok = rawString(top["token"]); !ok || out.Token == "" || len(out.Token) > MaxPasskeyToken {
		return bad("the token is missing or too long")
	}
	o, err := lowerKeysStrict(top["options"])
	if err != nil {
		return bad("options: %v", err)
	}
	ch, ok := rawString(o["challenge"])
	if !ok {
		return bad("no challenge")
	}
	if out.Challenge, err = decodeB64URL(ch); err != nil || len(out.Challenge) == 0 || len(out.Challenge) > MaxPasskeyChallenge {
		return bad("the challenge is not base64url of 1 to %d bytes", MaxPasskeyChallenge)
	}
	if out.RPID, ok = rawString(o["rpid"]); !ok || out.RPID == "" || len(out.RPID) > maxRPIDLen {
		return bad("the rpId is missing or too long")
	}
	if uv, present := o["userverification"]; present && string(bytes.TrimSpace(uv)) != "null" {
		if out.UserVerification, ok = rawString(uv); !ok {
			return bad("userVerification is not a string")
		}
	}
	if raw := o["timeout"]; len(raw) > 0 && string(bytes.TrimSpace(raw)) != "null" {
		var ms float64
		if json.Unmarshal(raw, &ms) != nil || ms < 0 {
			return bad("timeout is not a positive number")
		}
		ms = min(ms, float64(maxOptionsTimeout/time.Millisecond))
		out.Timeout = time.Duration(ms * float64(time.Millisecond))
	}
	if raw := o["allowcredentials"]; len(raw) > 0 && string(bytes.TrimSpace(raw)) != "null" {
		var list []json.RawMessage
		if json.Unmarshal(raw, &list) != nil {
			return bad("allowCredentials is not a list")
		}
		if len(list) > maxAllowCredentials {
			return bad("more than %d allowed credentials", maxAllowCredentials)
		}
		for _, item := range list {
			c, err := lowerKeysStrict(item)
			if err != nil {
				return bad("allowCredentials entry: %v", err)
			}
			idText, ok := rawString(c["id"])
			id, derr := decodeB64URL(idText)
			if !ok || derr != nil || len(id) == 0 || len(id) > maxCredentialIDLen {
				return bad("an allowed credential id is invalid")
			}
			out.AllowCredentials = append(out.AllowCredentials, id)
		}
	}
	if raw := o["extensions"]; len(raw) > 0 && string(bytes.TrimSpace(raw)) != "null" {
		ext, err := lowerKeysStrict(raw)
		if err != nil {
			return bad("extensions: %v", err)
		}
		if a, present := ext["appid"]; present && string(bytes.TrimSpace(a)) != "null" {
			out.AppID = true
		}
	}
	return &out, nil
}

// PasskeyAssertionOptions asks the server for a challenge for the passkey login. The call has no authentication.
// A server without the endpoint answers with *ErrRequestFailed (status 400, 404 or 405).
func (c *Client) PasskeyAssertionOptions(ctx context.Context) (*PasskeyOptions, error) {
	r, err := c.send(ctx, request{method: http.MethodGet, url: c.identityURL("/accounts/webauthn/assertion-options"), limit: MaxPasskeyResponse})
	if err != nil {
		return nil, err
	}
	if r.status != http.StatusOK {
		return nil, &ErrRequestFailed{Status: r.status}
	}
	return ParsePasskeyOptions(r.body)
}

func (g PasskeyGrant) deviceResponse() ([]byte, error) {
	switch {
	case g.Token == "":
		return nil, errors.New("api: passkey grant has no token")
	case len(g.CredentialID) == 0, len(g.AuthenticatorData) == 0, len(g.Signature) == 0, len(g.ClientDataJSON) == 0:
		return nil, errors.New("api: passkey grant has an empty assertion field")
	case len(g.UserHandle) == 0:
		return nil, errors.New("api: passkey grant has no user handle")
	}
	e := base64.RawURLEncoding.EncodeToString
	id := e(g.CredentialID)
	type resp struct {
		AuthenticatorData string `json:"authenticatorData"`
		Signature         string `json:"signature"`
		ClientDataJSON    string `json:"clientDataJSON"`
		UserHandle        string `json:"userHandle"`
	}
	return json.Marshal(struct {
		ID         string   `json:"id"`
		RawID      string   `json:"rawId"`
		Type       string   `json:"type"`
		Extensions struct{} `json:"extensions"`
		Response   resp     `json:"response"`
	}{ID: id, RawID: id, Type: "public-key",
		Response: resp{e(g.AuthenticatorData), e(g.Signature), e(g.ClientDataJSON), e(g.UserHandle)}})
}

// LoginPasskey runs the webauthn grant. The call does not send the auth-email header.
func (c *Client) LoginPasskey(ctx context.Context, g PasskeyGrant) (*PasskeyTokens, error) {
	dr, err := g.deviceResponse()
	if err != nil {
		return nil, err
	}
	var f form
	f.addString("grant_type", "webauthn")
	f.addString("scope", "api offline_access")
	f.addString("client_id", "cli")
	c.deviceFields(&f)
	f.addString("token", g.Token)
	f.addString("deviceResponse", string(dr))
	r, err := c.send(ctx, f.request(c.identityURL("/connect/token")))
	if err != nil {
		return nil, err
	}
	if r.status != http.StatusOK {
		return nil, classifyPasskeyLogin(r.body, r.status)
	}
	return parsePasskeyTokens(r.body)
}

func parsePasskeyTokens(body []byte) (*PasskeyTokens, error) {
	var res struct {
		AccessToken           string `json:"access_token"`
		RefreshToken          string `json:"refresh_token"`
		UserDecryptionOptions struct {
			WebAuthnPrfOption *struct {
				EncryptedPrivateKey *string
				EncryptedUserKey    *string
				CredentialID        *string `json:"CredentialId"`
			}
		}
	}
	if err := json.Unmarshal(body, &res); err != nil {
		return nil, fmt.Errorf("%w: passkey login: %v", ErrBadResponse, err)
	}
	if res.AccessToken == "" || res.RefreshToken == "" {
		return nil, fmt.Errorf("%w: passkey login: a token is missing", ErrBadResponse)
	}
	out := &PasskeyTokens{AccessToken: res.AccessToken, RefreshToken: res.RefreshToken}
	if o := res.UserDecryptionOptions.WebAuthnPrfOption; o != nil {
		opt, ok := newPRFOption(o.CredentialID, o.EncryptedPrivateKey, o.EncryptedUserKey)
		if !ok {
			return nil, fmt.Errorf("%w: passkey login: the PRF option is invalid", ErrBadResponse)
		}
		out.PRFOption = &opt
	}
	return out, nil
}

func newPRFOption(id, priv, user *string) (db.PRFOption, bool) {
	if id == nil || priv == nil || user == nil {
		return db.PRFOption{}, false
	}
	for _, s := range []string{*id, *priv, *user} {
		if s == "" || len(s) > MaxPRFString {
			return db.PRFOption{}, false
		}
	}
	raw, err := decodeB64URL(*id)
	if err != nil || len(raw) == 0 || len(raw) > maxCredentialIDLen {
		return db.PRFOption{}, false
	}
	return db.PRFOption{CredentialID: base64.RawURLEncoding.EncodeToString(raw), EncryptedPrivateKey: *priv, EncryptedUserKey: *user}, true
}

// classifyPasskeyLogin names the failures that are specific to the webauthn grant. Other failures go through
// classifyLogin.
func classifyPasskeyLogin(body []byte, status int) error {
	eb, ok := parseErrorBody(body)
	if !ok {
		if m := lowerKeys(body); m != nil {
			if em := lowerKeys(m["errormodel"]); em != nil {
				if msg, ok := rawString(em["message"]); ok {
					return passkeyMessageError(msg, status)
				}
			}
		}
		return classifyLogin(body, status)
	}
	switch eb.errorCode {
	case "version_header_missing":
		return &ErrClientVersion{Message: SanitizeMessage(firstText(eb))}
	case "invalid_client_version":
		// Only an account with the newest encryption format gets this answer, and gbw cannot open such a vault.
		return &ErrClientVersion{Message: SanitizeMessage(firstText(eb)) + "; the account may use an encryption format that gbw does not support"}
	}
	msg := firstText(eb)
	low := strings.ToLower(msg + " " + eb.errorCode)
	switch {
	case strings.Contains(low, "sso") && strings.Contains(low, "required"):
		return &ErrSSORequired{}
	case eb.errorCode == "invalid_grant" && msg != "Two factor required." && msg != "Captcha required.":
		return &ErrPasskeyRejected{Message: SanitizeMessage(msg)}
	case eb.errorCode == "":
		if msg != "" {
			return passkeyMessageError(msg, status)
		}
	}
	return classifyLogin(body, status)
}

func firstText(eb errorBody) string {
	if eb.message != nil && *eb.message != "" {
		return *eb.message
	}
	if eb.errorDescription != nil {
		return *eb.errorDescription
	}
	return ""
}

func passkeyMessageError(msg string, status int) error {
	if strings.Contains(strings.ToLower(msg), "sso") && strings.Contains(strings.ToLower(msg), "required") {
		return &ErrSSORequired{}
	}
	if status >= 400 && status < 500 && status != http.StatusTooManyRequests {
		return &ErrPasskeyRejected{Message: SanitizeMessage(msg)}
	}
	return &ErrRequestFailed{Status: status}
}
