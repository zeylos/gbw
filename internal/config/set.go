package config

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// TwoFactorProviders lists the names that two_factor_order accepts.
var TwoFactorProviders = []string{"webauthn", "authenticator", "yubikey", "email"}

var keyNames = []string{
	"email", "sso_id", "base_url", "identity_url", "ui_url", "notifications_url",
	"lock_timeout", "sync_interval", "pinentry", "client_cert_path",
	"clipboard_timeout", "two_factor_order", "webauthn_origin",
	"allow_insecure_http", "allow_weak_kdf", "allow_legacy_tls_curves", "allow_tls12",
	"ssh_confirm", "allow_weak_ssh_rsa",
	"logout_timeout", "unlock_method",
}

// MaxQuietLockTimeout is the highest lock_timeout in seconds that Set accepts without a warning.
const MaxQuietLockTimeout = 86400

// Keys returns the names that Set and Unset accept.
func Keys() []string { return append([]string(nil), keyNames...) }

func invalidKey(key string) error { return fmt.Errorf("invalid config key: %s", key) }

// parseU64 mimics the Rust u64 parser: an optional leading plus sign, and its error texts.
func parseU64(key, value string) (uint64, error) {
	var reason string
	digits := strings.TrimPrefix(value, "+")
	switch {
	case value == "":
		reason = "cannot parse integer from empty string"
	case digits == "":
		reason = "invalid digit found in string"
	default:
		n, err := strconv.ParseUint(digits, 10, 64)
		if err == nil {
			return n, nil
		}
		reason = "invalid digit found in string"
		if errors.Is(err, strconv.ErrRange) {
			reason = "number too large to fit in target type"
		}
	}
	return 0, fmt.Errorf("failed to parse value for %s: %s", key, reason)
}

func parseBool(key, value string) (bool, error) {
	switch value {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, fmt.Errorf("invalid value for %s: must be true or false", key)
}

func parseOrder(value string) ([]string, error) {
	out := []string{}
	if value == "" {
		return out, nil
	}
	seen := map[string]bool{}
	for _, name := range strings.Split(value, ",") {
		name = strings.TrimSpace(name)
		if !isProvider(name) {
			return nil, fmt.Errorf("invalid two_factor_order entry %q: must be one of %s",
				name, strings.Join(TwoFactorProviders, ", "))
		}
		if seen[name] {
			return nil, fmt.Errorf("invalid two_factor_order: %q is listed twice", name)
		}
		seen[name] = true
		out = append(out, name)
	}
	return out, nil
}

func isProvider(name string) bool {
	for _, p := range TwoFactorProviders {
		if p == name {
			return true
		}
	}
	return false
}

// LockTimeoutLongWarning is the warning of Set for a lock_timeout above 24 hours.
const LockTimeoutLongWarning = "lock_timeout is more than 24 hours: the vault keys stay in memory for a long time"

// LogoutTimeoutNotice is the notice of Set for a logout_timeout above 0.
const LogoutTimeoutNotice = "logout_timeout is set: a session without a saved deadline ends once, and the next command needs a full login"

// ErrUnlockMethod means that unlock_method has a value that gbw does not know.
var ErrUnlockMethod = errors.New("invalid value for unlock_method: must be password or passkey")

// Set changes one key as `config set` does. The warning is a message for
// the log: rbw logs it and keeps the old value.
func Set(c *Config, key, value string) (warning string, err error) {
	s := func() *string { return &value }
	switch key {
	case "email":
		c.Email = s()
	case "sso_id":
		c.SSOID = s()
	case "base_url":
		c.BaseURLRaw = s()
	case "identity_url":
		c.IdentityURLRaw = s()
	case "ui_url":
		c.UIURLRaw = s()
	case "notifications_url":
		c.NotificationsRaw = s()
	case "client_cert_path":
		c.ClientCertPath = s()
	case "pinentry":
		c.Pinentry = value
	case "webauthn_origin":
		c.WebAuthnOriginRaw = s()
	case "lock_timeout":
		n, err := parseU64(key, value)
		if err != nil {
			return "", err
		}
		if n == 0 {
			return "lock_timeout must be greater than 0", nil
		}
		c.LockTimeout = n
		if n > MaxQuietLockTimeout {
			return LockTimeoutLongWarning, nil
		}
	case "sync_interval":
		n, err := parseU64(key, value)
		if err != nil {
			return "", err
		}
		c.SyncInterval = n
	case "clipboard_timeout":
		n, err := parseU64(key, value)
		if err != nil {
			return "", err
		}
		c.ClipboardTimeout = n
	case "logout_timeout":
		n, err := parseU64(key, value)
		if err != nil {
			return "", err
		}
		c.LogoutTimeout = n
		if n > 0 {
			return LogoutTimeoutNotice, nil
		}
	case "unlock_method":
		if !validUnlockMethod(value) {
			return "", ErrUnlockMethod
		}
		c.UnlockMethodRaw = value
	case "two_factor_order":
		o, err := parseOrder(value)
		if err != nil {
			return "", err
		}
		c.TwoFactorOrder = o
	case "allow_insecure_http", "allow_weak_kdf", "allow_legacy_tls_curves", "allow_tls12",
		"ssh_confirm", "allow_weak_ssh_rsa":
		b, err := parseBool(key, value)
		if err != nil {
			return "", err
		}
		switch key {
		case "allow_insecure_http":
			c.AllowInsecureHTTP = b
		case "allow_weak_kdf":
			c.AllowWeakKDF = b
		case "allow_legacy_tls_curves":
			c.AllowLegacyTLSCurves = b
		case "ssh_confirm":
			c.SSHConfirm = b
		case "allow_weak_ssh_rsa":
			c.AllowWeakSSHRSA = b
		default:
			c.AllowTLS12 = b
		}
	default:
		return "", invalidKey(key)
	}
	return "", nil
}

// Unset resets one key to its default, as `config unset` does.
func Unset(c *Config, key string) error {
	switch key {
	case "email":
		c.Email = nil
	case "sso_id":
		c.SSOID = nil
	case "base_url":
		c.BaseURLRaw = nil
	case "identity_url":
		c.IdentityURLRaw = nil
	case "ui_url":
		c.UIURLRaw = nil
	case "notifications_url":
		c.NotificationsRaw = nil
	case "client_cert_path":
		c.ClientCertPath = nil
	case "webauthn_origin":
		c.WebAuthnOriginRaw = nil
	case "lock_timeout":
		c.LockTimeout = DefaultLockTimeout
	case "sync_interval":
		c.SyncInterval = DefaultSyncInterval
	case "pinentry":
		c.Pinentry = DefaultPinentry
	case "clipboard_timeout":
		c.ClipboardTimeout = DefaultClipboardTimeout
	case "logout_timeout":
		c.LogoutTimeout = 0
	case "unlock_method":
		c.UnlockMethodRaw = DefaultUnlockMethod
	case "two_factor_order":
		c.TwoFactorOrder = []string{}
	case "allow_insecure_http":
		c.AllowInsecureHTTP = false
	case "allow_weak_kdf":
		c.AllowWeakKDF = false
	case "allow_legacy_tls_curves":
		c.AllowLegacyTLSCurves = false
	case "allow_tls12":
		c.AllowTLS12 = false
	case "ssh_confirm":
		c.SSHConfirm = false
	case "allow_weak_ssh_rsa":
		c.AllowWeakSSHRSA = false
	default:
		return invalidKey(key)
	}
	return nil
}
