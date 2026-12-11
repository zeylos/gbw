// Package db reads and writes the local vault cache of gbw. Every secret
// leaf is a cipherstring that this package keeps as an opaque string.
package db

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/zeylos/gbw/internal/dirs"
)

// Version is the db format version that this package writes and reads.
const Version = 1

// MaxFileSize is the size limit of a db file. It equals the sync response limit.
const MaxFileSize = 64 << 20

// Errors of the db package.
var (
	ErrNotFound = errors.New("db file not found")
	ErrVersion  = errors.New("unsupported db version")
	ErrFormat   = errors.New("invalid db content")
	ErrNoMAC    = errors.New("db has no MAC")
	ErrBadMAC   = errors.New("db MAC is wrong")
	// ErrPasskeyDBSecrets means that a passkey db holds a master password key or its KDF values.
	ErrPasskeyDBSecrets = errors.New("a passkey db must not hold a protected key or KDF values")
)

// Entry types.
const (
	TypeLogin      = "login"
	TypeCard       = "card"
	TypeIdentity   = "identity"
	TypeSecureNote = "secure_note"
	TypeSSHKey     = "ssh_key"
)

// DB is the content of one db file.
type DB struct {
	Version             int               `json:"version"`
	AccessToken         *string           `json:"access_token"`
	RefreshToken        *string           `json:"refresh_token"`
	KDF                 *KDF              `json:"kdf"`
	ProtectedKey        *string           `json:"protected_key"`
	ProtectedPrivateKey *string           `json:"protected_private_key"`
	ProtectedOrgKeys    map[string]string `json:"protected_org_keys"`
	Entries             []Entry           `json:"entries"`
	Folders             []Folder          `json:"folders,omitempty"`
	UnlockMethod        string            `json:"unlock_method,omitempty"`
	RPID                string            `json:"rp_id,omitempty"`
	PRFOptions          []PRFOption       `json:"prf_options,omitempty"`
	MAC                 string            `json:"mac,omitempty"`
}

// KDF holds the key derivation parameters. Type is 0 (PBKDF2) or 1 (Argon2id).
type KDF struct {
	Type        int     `json:"type"`
	Iterations  uint32  `json:"iterations"`
	Memory      *uint32 `json:"memory,omitempty"`
	Parallelism *uint32 `json:"parallelism,omitempty"`
}

// UnlockMethodPasskey is the value of DB.UnlockMethod in passkey mode. The password mode has no value.
const UnlockMethodPasskey = "passkey"

// MaxPRFOptions is the largest number of PRF options in a db.
const MaxPRFOptions = 16

// PRFOption is the key set of one passkey with encryption. The fields are the strings of the server.
// CredentialID is base64url without padding; the two keys are cipherstrings.
type PRFOption struct {
	CredentialID        string `json:"credential_id"`
	EncryptedPrivateKey string `json:"encrypted_private_key"`
	EncryptedUserKey    string `json:"encrypted_user_key"`
}

// SameCredentialID compares two credential id texts by their decoded bytes, so that padding does not matter.
// A text that does not decode, or that is empty, never matches.
func SameCredentialID(a, b string) bool {
	x, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimRight(a, "="))
	if err != nil {
		return false
	}
	y, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimRight(b, "="))
	return err == nil && len(x) > 0 && bytes.Equal(x, y)
}

// Folder is a vault folder. Name is a cipherstring. The list holds every folder of the server, also an empty one.
type Folder struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Entry is one vault item. Name, Folder, and every secret leaf are cipherstrings.
type Entry struct {
	ID                     string         `json:"id"`
	OrgID                  *string        `json:"org_id,omitempty"`
	FolderID               *string        `json:"folder_id,omitempty"`
	Folder                 *string        `json:"folder,omitempty"`
	Name                   string         `json:"name"`
	Type                   string         `json:"type"`
	Login                  *Login         `json:"login,omitempty"`
	Card                   *Card          `json:"card,omitempty"`
	Identity               *Identity      `json:"identity,omitempty"`
	SSHKey                 *SSHKey        `json:"ssh_key,omitempty"`
	Fields                 []Field        `json:"fields,omitempty"`
	Notes                  *string        `json:"notes,omitempty"`
	History                []HistoryEntry `json:"history,omitempty"`
	Key                    *string        `json:"key,omitempty"`
	MasterPasswordReprompt Reprompt       `json:"master_password_reprompt"`
}

// Reprompt is the master password reprompt flag. It reads true, false, 0 or 1.
type Reprompt bool

// UnmarshalJSON accepts a bool or the numbers 0 and 1.
func (r *Reprompt) UnmarshalJSON(b []byte) error {
	switch string(b) {
	case "true", "1":
		*r = true
	case "false", "0", "null":
		*r = false
	default:
		return fmt.Errorf("%w: master_password_reprompt must be a bool, 0 or 1", ErrFormat)
	}
	return nil
}

// Login is the payload of a login entry.
type Login struct {
	Username *string `json:"username,omitempty"`
	Password *string `json:"password,omitempty"`
	TOTP     *string `json:"totp,omitempty"`
	URIs     []URI   `json:"uris,omitempty"`
}

// URI is one login URI. MatchType is plain text.
type URI struct {
	URI       *string `json:"uri,omitempty"`
	MatchType *int    `json:"match_type,omitempty"`
}

// Card is the payload of a card entry.
type Card struct {
	CardholderName *string `json:"cardholder_name,omitempty"`
	Number         *string `json:"number,omitempty"`
	Brand          *string `json:"brand,omitempty"`
	ExpMonth       *string `json:"exp_month,omitempty"`
	ExpYear        *string `json:"exp_year,omitempty"`
	Code           *string `json:"code,omitempty"`
}

// Identity is the payload of an identity entry.
type Identity struct {
	Title          *string `json:"title,omitempty"`
	FirstName      *string `json:"first_name,omitempty"`
	MiddleName     *string `json:"middle_name,omitempty"`
	LastName       *string `json:"last_name,omitempty"`
	Address1       *string `json:"address1,omitempty"`
	Address2       *string `json:"address2,omitempty"`
	Address3       *string `json:"address3,omitempty"`
	City           *string `json:"city,omitempty"`
	State          *string `json:"state,omitempty"`
	PostalCode     *string `json:"postal_code,omitempty"`
	Country        *string `json:"country,omitempty"`
	Phone          *string `json:"phone,omitempty"`
	Email          *string `json:"email,omitempty"`
	SSN            *string `json:"ssn,omitempty"`
	LicenseNumber  *string `json:"license_number,omitempty"`
	PassportNumber *string `json:"passport_number,omitempty"`
	Username       *string `json:"username,omitempty"`
}

// SSHKey is the payload of an ssh_key entry.
type SSHKey struct {
	PrivateKey  *string `json:"private_key,omitempty"`
	PublicKey   *string `json:"public_key,omitempty"`
	Fingerprint *string `json:"fingerprint,omitempty"`
}

// Field is a custom field. Type is 0 text, 1 hidden, 2 boolean, 3 linked.
type Field struct {
	Type     *int    `json:"type"`
	Name     *string `json:"name,omitempty"`
	Value    *string `json:"value,omitempty"`
	LinkedID *uint16 `json:"linked_id,omitempty"`
}

// HistoryEntry is one old password. LastUsedDate is plain text.
type HistoryEntry struct {
	LastUsedDate string `json:"last_used_date"`
	Password     string `json:"password"`
}

// New returns an empty db that needs a login.
func New() *DB { return &DB{Version: Version} }

// Passkey reports whether the db is in passkey mode.
func (d *DB) Passkey() bool { return d.UnlockMethod == UnlockMethodPasskey }

// NeedsLogin reports whether the db lacks a token, the KDF, or the protected key (the rbw rule). A passkey db
// needs the tokens, one PRF option and the rp id instead of the KDF and the protected key.
func (d *DB) NeedsLogin() bool {
	if d.Passkey() {
		return d.AccessToken == nil || d.RefreshToken == nil || len(d.PRFOptions) == 0 || d.RPID == ""
	}
	return d.AccessToken == nil || d.RefreshToken == nil || d.KDF == nil || d.KDF.Iterations == 0 || d.ProtectedKey == nil
}

// EntryByID returns the entry with the id.
func (d *DB) EntryByID(id string) (*Entry, bool) {
	for i := range d.Entries {
		if d.Entries[i].ID == id {
			return &d.Entries[i], true
		}
	}
	return nil, false
}

// Parse decodes db content. It never panics.
func Parse(data []byte) (*DB, error) {
	var d DB
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFormat, err)
	}
	if d.Version != Version {
		return nil, fmt.Errorf("%w: %d", ErrVersion, d.Version)
	}
	switch {
	case d.UnlockMethod != "" && d.UnlockMethod != UnlockMethodPasskey:
		return nil, fmt.Errorf("%w: unknown unlock_method %q", ErrFormat, d.UnlockMethod)
	case len(d.PRFOptions) > MaxPRFOptions:
		return nil, fmt.Errorf("%w: more than %d prf_options", ErrFormat, MaxPRFOptions)
	case !d.Passkey() && (d.RPID != "" || len(d.PRFOptions) > 0):
		return nil, fmt.Errorf("%w: rp_id or prf_options in a db without passkey mode", ErrFormat)
	}
	for i := range d.Entries {
		if !validType(&d.Entries[i]) {
			return nil, fmt.Errorf("%w: entry %d has the unknown type %q", ErrFormat, i, d.Entries[i].Type)
		}
	}
	return &d, nil
}

func validType(e *Entry) bool {
	switch e.Type {
	case TypeLogin, TypeCard, TypeIdentity, TypeSecureNote, TypeSSHKey:
		return true
	}
	return false
}

// Load reads a db file. A missing file gives ErrNotFound.
func Load(path string) (*DB, error) {
	data, err := dirs.ReadFile(path, MaxFileSize)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, path)
		}
		return nil, err
	}
	d, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return d, nil
}

// Save writes the db to path, atomically with mode 0600. It sets Version.
func (d *DB) Save(path string) error {
	if d.Passkey() && (d.ProtectedKey != nil || d.KDF != nil) {
		return ErrPasskeyDBSecrets
	}
	d.Version = Version
	data, err := json.Marshal(d)
	if err != nil {
		return err
	}
	if err := dirs.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return err
	}
	return dirs.WriteFileAtomic(path, data)
}

// Remove deletes a db file. A missing file is not an error.
func Remove(path string) error { return dirs.RemoveFile(path) }

// Authenticator computes a MAC. keys.Vault implements it.
type Authenticator interface {
	MAC(data []byte) ([]byte, error)
}

// canonical returns the bytes that the MAC covers: the whole db with an empty MAC and without the two
// tokens. The tokens change while the agent is locked and are bearer secrets, not trust inputs.
func (d *DB) canonical() ([]byte, error) {
	c := *d
	c.MAC = ""
	c.AccessToken, c.RefreshToken = nil, nil
	c.Version = Version
	return json.Marshal(&c)
}

// Digest returns the SHA-256 of the bytes that the MAC covers. A caller that remembers the digest of a db that it
// sealed and saved can later tell that a file with a valid MAC is exactly that content and not an older sealed copy.
func (d *DB) Digest() ([sha256.Size]byte, error) {
	data, err := d.canonical()
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(data), nil
}

// Seal sets the MAC. Call Seal again after every change except a token change.
func (d *DB) Seal(a Authenticator) error {
	data, err := d.canonical()
	if err != nil {
		return err
	}
	m, err := a.MAC(data)
	if err != nil {
		return err
	}
	d.MAC = base64.StdEncoding.EncodeToString(m)
	return nil
}

// Verify checks the MAC. It returns ErrNoMAC when the db has none and ErrBadMAC when it differs.
//
// A caller must trust master_password_reprompt flags from disk only when Verify succeeds.
func (d *DB) Verify(a Authenticator) error {
	if d.MAC == "" {
		return ErrNoMAC
	}
	have, err := base64.StdEncoding.DecodeString(d.MAC)
	if err != nil {
		return ErrBadMAC
	}
	data, err := d.canonical()
	if err != nil {
		return err
	}
	want, err := a.MAC(data)
	if err != nil {
		return err
	}
	if !hmac.Equal(have, want) {
		return ErrBadMAC
	}
	return nil
}
