package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"

	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/locked"
)

// TwoFactor is the second factor in a login call.
type TwoFactor struct {
	Token    string
	Provider TwoFactorProvider
}

// Tokens is the result of a successful login. Key is the protected user key.
type Tokens struct {
	AccessToken  string
	RefreshToken string
	Key          string
}

// APIKey is the personal API key of the user.
type APIKey struct {
	ClientID     string
	ClientSecret *locked.Buffer
}

// flexUint reads a JSON integer or a string of digits.
type flexUint struct {
	v  uint32
	ok bool
}

func (f *flexUint) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if string(b) == "null" {
		return nil
	}
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		b = []byte(s)
	}
	n, err := strconv.ParseUint(string(b), 10, 32)
	if err != nil {
		return fmt.Errorf("not an unsigned 32-bit integer")
	}
	f.v, f.ok = uint32(n), true
	return nil
}

// Prelogin returns the KDF parameters of the account.
func (c *Client) Prelogin(ctx context.Context, email string) (*db.KDF, error) {
	body, _ := json.Marshal(struct {
		Email string `json:"email"`
	}{email})
	r, err := c.send(ctx, jsonRequest(http.MethodPost, c.identityURL("/accounts/prelogin"), body, ""))
	if err != nil {
		return nil, err
	}
	if r.status != http.StatusOK {
		return nil, &ErrRequestFailed{Status: r.status}
	}
	var res struct {
		Kdf         flexUint
		KdfIter     flexUint `json:"KdfIterations"`
		KdfMemory   flexUint
		KdfParallel flexUint `json:"KdfParallelism"`
	}
	if err := json.Unmarshal(r.body, &res); err != nil {
		return nil, fmt.Errorf("%w: prelogin: %v", ErrBadResponse, err)
	}
	if !res.Kdf.ok || res.Kdf.v > 1 || !res.KdfIter.ok {
		return nil, fmt.Errorf("%w: prelogin: missing or unknown KDF", ErrBadResponse)
	}
	k := &db.KDF{Type: int(res.Kdf.v), Iterations: res.KdfIter.v}
	if res.KdfMemory.ok {
		k.Memory = &res.KdfMemory.v
	}
	if res.KdfParallel.ok {
		k.Parallelism = &res.KdfParallel.v
	}
	return k, nil
}

func (c *Client) deviceFields(f *form) {
	f.addString("deviceType", DeviceType)
	f.addString("deviceIdentifier", c.o.DeviceID)
	f.addString("deviceName", c.o.DeviceName)
	f.addString("devicePushToken", "")
}

func twoFactorFields(f *form, tf *TwoFactor) {
	if tf != nil {
		f.addString("twoFactorToken", tf.Token)
		f.addString("twoFactorProvider", strconv.Itoa(int(tf.Provider)))
	}
}

// LoginPassword runs the password grant. The hash is the master password hash (32 bytes).
func (c *Client) LoginPassword(ctx context.Context, email string, hash *locked.Buffer, tf *TwoFactor) (*Tokens, error) {
	var f form
	f.addString("grant_type", "password")
	f.addString("scope", "api offline_access")
	f.addString("client_id", "cli")
	c.deviceFields(&f)
	twoFactorFields(&f, tf)
	f.addString("username", email)
	err := hash.With(func(p []byte) error {
		enc := base64.StdEncoding.AppendEncode(nil, p)
		defer locked.Wipe(enc)
		f.add("password", enc)
		return nil
	})
	if err != nil {
		locked.Wipe(f.b)
		return nil, fmt.Errorf("api: password hash: %w", err)
	}
	return c.tokenCall(ctx, &f, email)
}

// LoginSSO runs the authorization code grant of the SSO flow.
func (c *Client) LoginSSO(ctx context.Context, email, code, verifier, redirectURI string, tf *TwoFactor) (*Tokens, error) {
	var f form
	f.addString("grant_type", "authorization_code")
	f.addString("scope", "api offline_access")
	f.addString("client_id", "cli")
	c.deviceFields(&f)
	twoFactorFields(&f, tf)
	f.addString("code", code)
	f.addString("code_verifier", verifier)
	f.addString("redirect_uri", redirectURI)
	return c.tokenCall(ctx, &f, email)
}

func (c *Client) tokenCall(ctx context.Context, f *form, email string) (*Tokens, error) {
	req := f.request(c.identityURL("/connect/token"))
	req.authEmail = email
	r, err := c.send(ctx, req)
	if err != nil {
		return nil, err
	}
	if r.status != http.StatusOK {
		return nil, classifyLogin(r.body, r.status)
	}
	var res struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		Key          string
	}
	if err := json.Unmarshal(r.body, &res); err != nil {
		return nil, fmt.Errorf("%w: login: %v", ErrBadResponse, err)
	}
	if res.AccessToken == "" || res.RefreshToken == "" || res.Key == "" {
		return nil, fmt.Errorf("%w: login: a token or the key is missing", ErrBadResponse)
	}
	return &Tokens{AccessToken: res.AccessToken, RefreshToken: res.RefreshToken, Key: res.Key}, nil
}

// Register runs the client_credentials grant. It registers the device. The server tokens are discarded, as in rbw.
func (c *Client) Register(ctx context.Context, email string, key APIKey) error {
	var f form
	f.addString("grant_type", "client_credentials")
	f.addString("scope", "api")
	f.addString("client_id", key.ClientID)
	c.deviceFields(&f)
	f.addString("username", email)
	err := key.ClientSecret.With(func(p []byte) error {
		f.add("client_secret", p)
		return nil
	})
	if err != nil {
		locked.Wipe(f.b)
		return fmt.Errorf("api: client secret: %w", err)
	}
	r, err := c.send(ctx, f.request(c.identityURL("/connect/token")))
	if err != nil {
		return err
	}
	if r.status != http.StatusOK {
		return classifyLogin(r.body, r.status)
	}
	return nil
}

// RefreshToken exchanges the refresh token for a new access token. A status other than 200 gives *ErrRequestFailed,
// also for 401, so that a caller does not mistake it for an expired access token. rbw does not check the status.
func (c *Client) RefreshToken(ctx context.Context, refresh string) (string, error) {
	var f form
	f.addString("grant_type", "refresh_token")
	f.addString("client_id", "cli")
	f.addString("refresh_token", refresh)
	r, err := c.send(ctx, f.request(c.identityURL("/connect/token")))
	if err != nil {
		return "", err
	}
	if r.status != http.StatusOK {
		return "", &ErrRequestFailed{Status: r.status}
	}
	var res struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(r.body, &res); err != nil || res.AccessToken == "" {
		return "", fmt.Errorf("%w: refresh: no access token", ErrBadResponse)
	}
	return res.AccessToken, nil
}

// SendEmailLogin asks the server to send the email code for the SSO and email two-factor case.
func (c *Client) SendEmailLogin(ctx context.Context, email, ssoSessionToken string) error {
	body, _ := json.Marshal(struct {
		Email                   string `json:"email"`
		DeviceIdentifier        string
		SsoEmail2faSessionToken string
	}{email, c.o.DeviceID, ssoSessionToken})
	req := jsonRequest(http.MethodPost, c.apiURL("/two-factor/send-email-login"), body, "")
	req.authEmail = email
	r, err := c.send(ctx, req)
	if err != nil {
		return err
	}
	if r.status != http.StatusOK {
		return &ErrRequestFailed{Status: r.status}
	}
	return nil
}
