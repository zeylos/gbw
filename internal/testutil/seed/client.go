package seed

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type apiClient struct {
	base string
	hc   *http.Client
}

// HTTPError is a non-2xx answer of the server.
type HTTPError struct {
	Method, Path string
	Status       int
	Body         string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("%s %s: HTTP %d: %s", e.Method, e.Path, e.Status, e.Body)
}

// doRaw sends a request and returns the body. The caller owns the retry policy for HTTP errors.
func (c *apiClient) doRaw(ctx context.Context, method, path, token, contentType string, body io.Reader, hdr map[string]string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Bitwarden-Client-Name", "cli")
	req.Header.Set("Bitwarden-Client-Version", "1.15.0")
	req.Header.Set("Device-Type", "8")
	req.Header.Set("User-Agent", "gbw-seed")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		return nil, &HTTPError{method, path, resp.StatusCode, strings.TrimSpace(string(b))}
	}
	return b, nil
}

// json sends a JSON request and decodes a JSON answer into out when out is not nil.
// It waits and retries when the server answers 429.
func (c *apiClient) json(ctx context.Context, method, path, token string, in, out any) error {
	var payload []byte
	if in != nil {
		var err error
		if payload, err = json.Marshal(in); err != nil {
			return err
		}
	}
	for attempt := 0; ; attempt++ {
		b, err := c.doRaw(ctx, method, path, token, "application/json", bytes.NewReader(payload),
			map[string]string{"Accept": "application/json"})
		if he, ok := err.(*HTTPError); ok && he.Status == http.StatusTooManyRequests && attempt < 5 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt+1) * 15 * time.Second):
			}
			continue
		}
		if err != nil {
			return err
		}
		if out != nil && len(bytes.TrimSpace(b)) > 0 {
			if err := json.Unmarshal(b, out); err != nil {
				return fmt.Errorf("%s %s: decode answer: %w (%s)", method, path, err, b)
			}
		}
		return nil
	}
}

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	Key         string `json:"Key"`
}

// login sends the password grant like rbw does.
func (c *apiClient) login(ctx context.Context, email, hash string, device string) (*tokenResponse, error) {
	form := url.Values{
		"grant_type":       {"password"},
		"username":         {email},
		"password":         {hash},
		"scope":            {"api offline_access"},
		"client_id":        {"cli"},
		"deviceType":       {"8"},
		"deviceIdentifier": {device},
		"deviceName":       {"gbw-seed"},
		"devicePushToken":  {""},
	}
	hdr := map[string]string{"auth-email": b64url(email)}
	b, err := c.doRaw(ctx, http.MethodPost, "/identity/connect/token", "", "application/x-www-form-urlencoded",
		strings.NewReader(form.Encode()), hdr)
	if err != nil {
		return nil, err
	}
	return decodeToken(b)
}

func decodeToken(b []byte) (*tokenResponse, error) {
	var tr tokenResponse
	if err := json.Unmarshal(b, &tr); err != nil {
		return nil, fmt.Errorf("decode token answer: %w", err)
	}
	if tr.AccessToken == "" {
		return nil, fmt.Errorf("token answer has no access_token: %s", b)
	}
	return &tr, nil
}

func b64url(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func (c *apiClient) postJSONRaw(ctx context.Context, path string, in any) ([]byte, error) {
	payload, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	return c.doRaw(ctx, http.MethodPost, path, "", "application/json", bytes.NewReader(payload),
		map[string]string{"Accept": "application/json"})
}

func newUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}
