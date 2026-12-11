// Package api is the Bitwarden HTTP client of gbw. It follows rbw 1.15.0
// (src/api.rs) and adds the client headers to every call.
package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/locked"
	"github.com/zeylos/gbw/internal/tlspolicy"
)

// Server features depend on Bitwarden-Client-Version. Both values are the ones that rbw
// sends and that Vaultwarden and the official server accept: the sync call needs 2024.12.0
// so that the server includes SSH keys.
const (
	ClientVersion     = "1.15.0"
	SyncClientVersion = "2024.12.0"
	ClientName        = "cli"
	DeviceType        = "8"
	DefaultDeviceName = "gbw"
)

// Response size limits.
const (
	MaxSyncResponse  = 64 << 20
	MaxOtherResponse = 1 << 20
)

// Default deadlines of one call, including the read of the whole response body.
const (
	SyncTimeout    = 5 * time.Minute
	RequestTimeout = 60 * time.Second
)

// Doer sends an HTTP request. *http.Client implements it. Use tlspolicy.NewClient, which does not follow redirects.
type Doer interface {
	Do(*http.Request) (*http.Response, error)
}

// Options configures a Client.
type Options struct {
	HTTP             Doer
	BaseURL          string // API base, for example https://vault.example.com/api
	IdentityURL      string
	NotificationsURL string
	UIURL            string
	DeviceID         string
	DeviceName       string // default DefaultDeviceName
	Version          string // gbw version, for the User-Agent
	// SyncTimeout and RequestTimeout replace the default deadlines. They are for tests.
	SyncTimeout, RequestTimeout time.Duration
}

// Client calls the Bitwarden API. It is safe for concurrent use.
type Client struct {
	o Options
}

// New checks the options and returns a Client.
func New(o Options) (*Client, error) {
	if o.HTTP == nil {
		return nil, errors.New("api: no HTTP client")
	}
	for name, v := range map[string]string{"BaseURL": o.BaseURL, "IdentityURL": o.IdentityURL} {
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return nil, fmt.Errorf("api: %s is not an http or https URL", name)
		}
	}
	if o.DeviceName == "" {
		o.DeviceName = DefaultDeviceName
	}
	if o.SyncTimeout <= 0 {
		o.SyncTimeout = SyncTimeout
	}
	if o.RequestTimeout <= 0 {
		o.RequestTimeout = RequestTimeout
	}
	if o.Version == "" {
		o.Version = "dev"
	}
	return &Client{o: o}, nil
}

// NewFromConfig is the entry point for production code. It builds the HTTP client with tlspolicy.NewClient from
// the config, so that the TLS policy always applies. warn receives the TLS policy warnings and can be nil.
func NewFromConfig(cfg config.Config, deviceID, version string, warn func(string)) (*Client, error) {
	opt := tlspolicy.Options{
		AllowLegacyCurves: cfg.AllowLegacyTLSCurves,
		AllowTLS12:        cfg.AllowTLS12,
		AllowInsecureHTTP: cfg.AllowInsecureHTTP,
		Warn:              warn,
	}
	if cfg.ClientCertPath != nil {
		opt.ClientCertPath = *cfg.ClientCertPath
	}
	hc, err := tlspolicy.NewClient(opt)
	if err != nil {
		return nil, err
	}
	return New(Options{
		HTTP: hc, BaseURL: cfg.BaseURL(), IdentityURL: cfg.IdentityURL(), NotificationsURL: cfg.NotificationsURL(),
		UIURL: cfg.UIURL(), DeviceID: deviceID, Version: version,
	})
}

type request struct {
	method      string
	url         string
	body        []byte
	contentType string
	access      string
	version     string
	authEmail   string
	wipeBody    bool
	limit       int64
}

type response struct {
	status int
	body   []byte
}

func (c *Client) apiURL(path string) string      { return c.o.BaseURL + path }
func (c *Client) identityURL(path string) string { return c.o.IdentityURL + path }

func (c *Client) send(ctx context.Context, r request) (*response, error) {
	if r.wipeBody {
		defer locked.Wipe(r.body)
	}
	d := c.o.RequestTimeout
	if r.limit == MaxSyncResponse {
		d = c.o.SyncTimeout
	}
	// WithTimeout keeps an earlier deadline of the caller.
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	var body io.Reader
	if r.body != nil {
		body = bytes.NewReader(r.body)
	}
	req, err := http.NewRequestWithContext(ctx, r.method, r.url, body)
	if err != nil {
		return nil, fmt.Errorf("api: %w", err)
	}
	h := req.Header
	h.Set("Bitwarden-Client-Name", ClientName)
	h.Set("Device-Type", DeviceType)
	h.Set("User-Agent", "gbw/"+c.o.Version)
	if r.version != "" {
		h.Set("Bitwarden-Client-Version", r.version)
	} else {
		h.Set("Bitwarden-Client-Version", ClientVersion)
	}
	if r.contentType != "" {
		h.Set("Content-Type", r.contentType)
	}
	if r.access != "" {
		h.Set("Authorization", "Bearer "+r.access)
	}
	if r.authEmail != "" {
		h.Set("auth-email", base64.RawURLEncoding.EncodeToString([]byte(r.authEmail)))
	}
	resp, err := c.o.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.Request != nil && resp.Request.URL != nil && req.URL.Host != resp.Request.URL.Host {
		return nil, ErrRedirected
	}
	limit := r.limit
	if limit == 0 {
		limit = MaxOtherResponse
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return &response{status: resp.StatusCode}, ErrResponseTooLarge
	}
	return &response{status: resp.StatusCode, body: data}, nil
}

// statusError maps a status to the error that rbw returns for non-login calls.
func statusError(status int) error {
	if status == http.StatusUnauthorized {
		return ErrRequestUnauthorized
	}
	return &ErrRequestFailed{Status: status}
}

func jsonRequest(method, u string, body []byte, access string) request {
	r := request{method: method, url: u, body: body, access: access}
	if body != nil {
		r.contentType = "application/json"
	}
	return r
}

type form struct{ b []byte }

func (f *form) add(k string, v []byte) {
	if len(f.b) > 0 {
		f.b = append(f.b, '&')
	}
	f.b = appendEscaped(f.b, []byte(k))
	f.b = append(f.b, '=')
	f.b = appendEscaped(f.b, v)
}

func (f *form) addString(k, v string) { f.add(k, []byte(v)) }

// appendEscaped follows url.QueryEscape. It works on bytes so that the caller can wipe the result.
func appendEscaped(dst, src []byte) []byte {
	const hex = "0123456789ABCDEF"
	for _, c := range src {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_', c == '.', c == '~':
			dst = append(dst, c)
		case c == ' ':
			dst = append(dst, '+')
		default:
			dst = append(dst, '%', hex[c>>4], hex[c&15])
		}
	}
	return dst
}

func (f *form) request(u string) request {
	return request{method: http.MethodPost, url: u, body: f.b, contentType: "application/x-www-form-urlencoded", wipeBody: true}
}
