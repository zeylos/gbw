package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
)

// Errors of Validate.
var (
	ErrNoEmail     = errors.New("email address not set\n\n" + MissingConfigHelp)
	ErrInsecureURL = errors.New("insecure URL")
	ErrInvalidURL  = errors.New("invalid URL")
	ErrInvalid     = errors.New("invalid config value")
)

// MissingConfigHelp is the help text for a profile without an email address.
const MissingConfigHelp = "Before using gbw, you must configure the email address you would like to " +
	"use to log in to the server by running:\n\n    " +
	"gbw config set email <email>\n\n" +
	"Additionally, if you are using a self-hosted installation, you should " +
	"run:\n\n    " +
	"gbw config set base_url <url>\n\n" +
	"and, if your server has a non-default identity url:\n\n    " +
	"gbw config set identity_url <url>\n"

const euAPI = "https://api.bitwarden.eu"

func trimmedBase(c Config) (string, bool) {
	if c.BaseURLRaw == nil {
		return "", false
	}
	return strings.TrimRight(*c.BaseURLRaw, "/"), true
}

func derive(c Config, def, eu, suffix string) string {
	base, ok := trimmedBase(c)
	switch {
	case !ok:
		return def
	case base == euAPI:
		return eu
	}
	return base + suffix
}

// BaseURL returns the API URL.
func (c Config) BaseURL() string {
	return derive(c, "https://api.bitwarden.com", euAPI, "/api")
}

// IdentityURL returns the identity URL.
func (c Config) IdentityURL() string {
	if c.IdentityURLRaw != nil {
		return *c.IdentityURLRaw
	}
	return derive(c, "https://identity.bitwarden.com", "https://identity.bitwarden.eu", "/identity")
}

// UIURL returns the web vault URL.
func (c Config) UIURL() string {
	if c.UIURLRaw != nil {
		return *c.UIURLRaw
	}
	return derive(c, "https://vault.bitwarden.com", "https://vault.bitwarden.eu", "")
}

// NotificationsURL returns the notifications URL.
func (c Config) NotificationsURL() string {
	if c.NotificationsRaw != nil {
		return *c.NotificationsRaw
	}
	return derive(c, "https://notifications.bitwarden.com", "https://notifications.bitwarden.eu", "/notifications")
}

// ServerName returns the name that identifies the server in the db file name.
func (c Config) ServerName() string {
	if c.BaseURLRaw == nil {
		return "default"
	}
	return *c.BaseURLRaw
}

// WebAuthnOrigin returns webauthn_origin, or the origin of the UI URL.
func (c Config) WebAuthnOrigin() string {
	if c.WebAuthnOriginRaw != nil && *c.WebAuthnOriginRaw != "" {
		return *c.WebAuthnOriginRaw
	}
	u, err := url.Parse(c.UIURL())
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// ErrPasskeySSO means that unlock_method passkey and sso_id are both set.
var ErrPasskeySSO = fmt.Errorf("%w: unlock_method passkey does not work with sso_id; unset one of the two keys", ErrInvalid)

// Issue is one problem that Validate found.
type Issue struct {
	Key string
	Err error
	// Warning marks an issue that Validate does not report: the config is accepted, a later step refuses it.
	Warning bool
}

func (i Issue) Error() string { return i.Err.Error() }

// Unwrap returns the underlying error.
func (i Issue) Unwrap() error { return i.Err }

// Issues returns every problem of the config, in key order.
func (c Config) Issues() []Issue {
	var out []Issue
	add := func(key string, err error) {
		if err != nil {
			out = append(out, Issue{Key: key, Err: err})
		}
	}
	if c.Email == nil || *c.Email == "" {
		add("email", ErrNoEmail)
	}
	for _, u := range []struct {
		key string
		val *string
	}{
		{"base_url", c.BaseURLRaw}, {"identity_url", c.IdentityURLRaw},
		{"ui_url", c.UIURLRaw}, {"notifications_url", c.NotificationsRaw},
		{"webauthn_origin", c.WebAuthnOriginRaw},
	} {
		if u.val != nil {
			add(u.key, checkURL(u.key, *u.val, c.AllowInsecureHTTP))
		}
	}
	if c.ClientCertPath != nil && !filepath.IsAbs(*c.ClientCertPath) {
		add("client_cert_path", fmt.Errorf("%w: client_cert_path must be an absolute path", ErrInvalid))
	}
	if err := CheckPinentryPath(c.Pinentry); err != nil {
		out = append(out, Issue{Key: "pinentry", Err: err, Warning: true})
	}
	seen := map[string]bool{}
	for _, name := range c.TwoFactorOrder {
		if !isProvider(name) || seen[name] {
			add("two_factor_order", fmt.Errorf("%w: two_factor_order entry %q is unknown or repeated", ErrInvalid, name))
			break
		}
		seen[name] = true
	}
	if !validUnlockMethod(c.UnlockMethodRaw) {
		add("unlock_method", ErrUnlockMethod)
	}
	if c.UnlockMethod() == UnlockPasskey && c.SSOID != nil && *c.SSOID != "" {
		add("unlock_method", ErrPasskeySSO)
	}
	return out
}

// ErrPinentryPath means that the pinentry value has a slash and is not an absolute path.
var ErrPinentryPath = errors.New("pinentry must be a program name or an absolute path")

// CheckPinentryPath applies the rule for the pinentry value: empty (the default program), a name without a
// slash (looked up in PATH), or an absolute path.
func CheckPinentryPath(v string) error {
	if strings.Contains(v, "/") && !filepath.IsAbs(v) {
		return fmt.Errorf("%w: config key \"pinentry\" is %q", ErrPinentryPath, v)
	}
	return nil
}

// Validate checks the config. Warning issues are not part of the error. The error wraps every problem.
func (c Config) Validate() error {
	var errs []error
	for _, is := range c.Issues() {
		if !is.Warning {
			errs = append(errs, is)
		}
	}
	return errors.Join(errs...)
}

func checkURL(key, raw string, allowHTTP bool) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: %s is not a valid URL", ErrInvalidURL, key)
	}
	if u.User != nil {
		return fmt.Errorf("%w: %s must not contain a user name or password", ErrInvalidURL, key)
	}
	if u.Hostname() == "" {
		return fmt.Errorf("%w: %s has no host name: %q", ErrInvalidURL, key, raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if allowHTTP || isLoopbackHost(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("%w: %s is %q; use https, or run `gbw config set allow_insecure_http true`",
			ErrInsecureURL, key, raw)
	}
	return fmt.Errorf("%w: %s has the scheme %q; use https", ErrInvalidURL, key, u.Scheme)
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback() && !a.Is4In6() && a.Zone() == ""
}
