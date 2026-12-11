// Package config reads, changes, and validates the gbw configuration of one profile.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"github.com/zeylos/gbw/internal/dirs"
)

// MaxFileSize is the size limit of a config file.
const MaxFileSize = 1 << 20

// Default values.
const (
	DefaultLockTimeout      = 3600
	DefaultSyncInterval     = 3600
	DefaultPinentry         = "pinentry"
	DefaultClipboardTimeout = 45
	DefaultUnlockMethod     = UnlockPassword
)

// Values of unlock_method.
const (
	UnlockPassword = "password"
	UnlockPasskey  = "passkey"
)

// ErrNotFound means that the config file does not exist.
var ErrNotFound = errors.New("config file not found")

// Config is the configuration of one profile. The first ten keys are the
// rbw keys, in the order of the rbw `config show` output.
type Config struct {
	Email            *string `json:"email"`
	SSOID            *string `json:"sso_id"`
	BaseURLRaw       *string `json:"base_url"`
	IdentityURLRaw   *string `json:"identity_url"`
	UIURLRaw         *string `json:"ui_url"`
	NotificationsRaw *string `json:"notifications_url"`
	LockTimeout      uint64  `json:"lock_timeout"`
	SyncInterval     uint64  `json:"sync_interval"`
	Pinentry         string  `json:"pinentry"`
	ClientCertPath   *string `json:"client_cert_path"`

	ClipboardTimeout     uint64   `json:"clipboard_timeout"`
	TwoFactorOrder       []string `json:"two_factor_order"`
	WebAuthnOriginRaw    *string  `json:"webauthn_origin"`
	AllowInsecureHTTP    bool     `json:"allow_insecure_http"`
	AllowWeakKDF         bool     `json:"allow_weak_kdf"`
	AllowLegacyTLSCurves bool     `json:"allow_legacy_tls_curves"`
	AllowTLS12           bool     `json:"allow_tls12"`
	SSHConfirm           bool     `json:"ssh_confirm"`
	AllowWeakSSHRSA      bool     `json:"allow_weak_ssh_rsa"`
	LogoutTimeout        uint64   `json:"logout_timeout"`
	UnlockMethodRaw      string   `json:"unlock_method"`
}

// UnlockMethod returns the unlock method of the profile: UnlockPassword or UnlockPasskey.
func (c Config) UnlockMethod() string {
	if c.UnlockMethodRaw == UnlockPasskey {
		return UnlockPasskey
	}
	return UnlockPassword
}

func validUnlockMethod(v string) bool { return v == UnlockPassword || v == UnlockPasskey }

// Default returns the configuration of a new profile.
func Default() Config {
	return Config{
		LockTimeout:      DefaultLockTimeout,
		SyncInterval:     DefaultSyncInterval,
		Pinentry:         DefaultPinentry,
		ClipboardTimeout: DefaultClipboardTimeout,
		TwoFactorOrder:   []string{},
		UnlockMethodRaw:  DefaultUnlockMethod,
	}
}

// Parse decodes a config file. Unknown keys are ignored. Warnings hold the
// messages that rbw writes to its log.
func Parse(data []byte) (c Config, warnings []string, err error) {
	c = Default()
	if err := CheckKeys(data, configKeys); err != nil {
		return Default(), nil, err
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return Default(), nil, err
	}
	if c.LockTimeout == 0 {
		warnings = append(warnings, "lock_timeout must be greater than 0")
		c.LockTimeout = DefaultLockTimeout
	}
	if c.TwoFactorOrder == nil {
		c.TwoFactorOrder = []string{}
	}
	return c, warnings, nil
}

// Load reads the config file of a profile. It returns ErrNotFound when the file is missing.
func Load(p dirs.Paths) (Config, []string, error) {
	data, err := dirs.ReadFile(p.ConfigFile(), MaxFileSize)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Default(), nil, fmt.Errorf("%w: %s", ErrNotFound, p.ConfigFile())
		}
		return Default(), nil, err
	}
	c, w, err := Parse(data)
	if err != nil {
		return Default(), nil, fmt.Errorf("failed to parse config %s: %w", p.ConfigFile(), err)
	}
	return c, w, nil
}

// LoadOrDefault works as Load, but a missing file gives the default config.
func LoadOrDefault(p dirs.Paths) (Config, []string, error) {
	c, w, err := Load(p)
	if errors.Is(err, ErrNotFound) {
		return Default(), nil, nil
	}
	return c, w, err
}

// Save writes the config file of a profile.
func Save(p dirs.Paths, c Config) error {
	data, err := Show(c)
	if err != nil {
		return err
	}
	if err := dirs.EnsurePrivateDir(filepath.Dir(p.ConfigFile())); err != nil {
		return err
	}
	return dirs.WriteFileAtomic(p.ConfigFile(), data)
}

// Show returns the text of `config show`: indented JSON with the rbw keys
// first, then the gbw keys, and a final newline.
func Show(c Config) ([]byte, error) {
	if c.TwoFactorOrder == nil {
		c.TwoFactorOrder = []string{}
	}
	if c.UnlockMethodRaw == "" {
		c.UnlockMethodRaw = DefaultUnlockMethod
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(c); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
