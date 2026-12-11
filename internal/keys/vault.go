package keys

import (
	"crypto/rsa"
	"crypto/subtle"
	"errors"
	"fmt"
	"sort"
	"sync"

	"github.com/zeylos/gbw/internal/cipherstring"
	"github.com/zeylos/gbw/internal/locked"
)

// ErrIncorrectPassword means that the MAC of the protected user key is wrong.
var ErrIncorrectPassword = errors.New("incorrect password")

// ErrCorruptVault means that the password was correct but other key data does not decrypt or parse.
// It never wraps ErrIncorrectPassword.
var ErrCorruptVault = errors.New("the stored key data is corrupt")

// ErrOrgKeyUnavailable means that the key of the organization did not decrypt, so its data cannot be used.
var ErrOrgKeyUnavailable = errors.New("the organization key is unavailable")

// ErrUnknownOrg means that the vault has no key for the organization.
var ErrUnknownOrg = errors.New("unknown organization")

// ErrLocked means that the vault is destroyed.
var ErrLocked = errors.New("vault is locked")

// Vault holds all keys of an unlocked account. The vault owns every key
// and never gives one out. It is safe for concurrent use: Destroy waits
// for running operations, and every later call returns ErrLocked.
type Vault struct {
	mu        sync.RWMutex
	destroyed bool
	user      Keys
	priv      *rsa.PrivateKey
	orgs      map[string]Keys
	skipped   map[string]bool
}

// Unlock decrypts the key chain. The stretched keys come from the master
// password. Unlock takes no ownership of stretched. A MAC failure on the protected key is
// ErrIncorrectPassword. Later failures wrap ErrCorruptVault. An organization key that does not
// decrypt is skipped: see SkippedOrgs.
func Unlock(stretched Keys, protectedKey, protectedPrivateKey string, protectedOrgKeys map[string]string) (*Vault, error) {
	pk, err := cipherstring.Parse(protectedKey)
	if err != nil {
		return nil, fmt.Errorf("%w: protected key: %w", ErrCorruptVault, err)
	}
	if !pk.IsSymmetric() {
		return nil, fmt.Errorf("%w: protected key: %w", ErrCorruptVault, cipherstring.ErrWrongType)
	}
	userBuf, err := pk.DecryptSymmetricLocked(stretched)
	if err != nil {
		if errors.Is(err, cipherstring.ErrInvalidMAC) {
			return nil, ErrIncorrectPassword
		}
		return nil, fmt.Errorf("%w: protected key: %w", ErrCorruptVault, err)
	}
	user, err := NewKeys(userBuf)
	if err != nil {
		userBuf.Destroy()
		return nil, fmt.Errorf("%w: protected key: %w", ErrCorruptVault, err)
	}
	return NewVault(user, protectedPrivateKey, protectedOrgKeys)
}

// NewVault builds a vault from an unlocked user key. It takes ownership of user and destroys it on an error.
// A private key that does not decrypt or parse wraps ErrCorruptVault. An organization key that does not
// decrypt is skipped: see SkippedOrgs.
func NewVault(user Keys, protectedPrivateKey string, protectedOrgKeys map[string]string) (*Vault, error) {
	v := &Vault{user: user, orgs: map[string]Keys{}, skipped: map[string]bool{}}
	if err := v.loadPrivate(protectedPrivateKey); err != nil {
		v.Destroy()
		return nil, err
	}
	for id, s := range protectedOrgKeys {
		k, err := v.orgKey(s)
		if err != nil {
			v.skipped[id] = true
			continue
		}
		v.orgs[id] = k
	}
	return v, nil
}

func (v *Vault) loadPrivate(s string) error {
	cs, err := cipherstring.Parse(s)
	if err != nil {
		return fmt.Errorf("%w: protected private key: %w", ErrCorruptVault, err)
	}
	priv, err := v.parsePrivate(cs)
	if err != nil {
		return err
	}
	v.priv = priv
	return nil
}

// parsePrivate needs v.user. Every error wraps ErrCorruptVault.
func (v *Vault) parsePrivate(cs cipherstring.CipherString) (*rsa.PrivateKey, error) {
	if !cs.IsSymmetric() {
		return nil, fmt.Errorf("%w: protected private key: %w", ErrCorruptVault, cipherstring.ErrWrongType)
	}
	der, err := cs.DecryptSymmetricLocked(v.user)
	if err != nil {
		return nil, fmt.Errorf("%w: protected private key: %w", ErrCorruptVault, err)
	}
	defer der.Destroy()
	var priv *rsa.PrivateKey
	err = der.With(func(p []byte) error {
		var err error
		priv, err = cipherstring.ParsePrivateKey(p)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("%w: protected private key: %w", ErrCorruptVault, err)
	}
	return priv, nil
}

// SameUserKey reports whether k equals the user key of this vault. The comparison takes constant time.
// It returns false for a destroyed vault or a destroyed key.
func (v *Vault) SameUserKey(k Keys) bool {
	if v == nil || k.buf == nil {
		return false
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.destroyed {
		return false
	}
	same := false
	err := v.user.With(func(ve, vm []byte) error {
		return k.With(func(ke, km []byte) error {
			a := subtle.ConstantTimeCompare(ve, ke)
			b := subtle.ConstantTimeCompare(vm, km)
			same = a&b == 1
			return nil
		})
	})
	return err == nil && same
}

// SkippedOrgs returns the ids of the organizations whose key did not decrypt at Unlock, in no set order.
func (v *Vault) SkippedOrgs() []string {
	if v == nil {
		return nil
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	ids := make([]string, 0, len(v.skipped))
	for id := range v.skipped {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// MarkOrgUnavailable makes later calls for the organization return ErrOrgKeyUnavailable.
func (v *Vault) MarkOrgUnavailable(id string) {
	if v == nil {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.destroyed || id == "" {
		return
	}
	if k, ok := v.orgs[id]; ok {
		k.Destroy()
		delete(v.orgs, id)
	}
	v.skipped[id] = true
}

// CheckPrivateKey checks a protected private key from the server: it must decrypt with the user key,
// parse as an RSA PKCS8 key, and be the key that this vault already holds.
func (v *Vault) CheckPrivateKey(protectedPrivateKey string) error {
	if v == nil {
		return ErrLocked
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.destroyed {
		return ErrLocked
	}
	cs, err := cipherstring.Parse(protectedPrivateKey)
	if err != nil {
		return fmt.Errorf("%w: protected private key: %w", ErrCorruptVault, err)
	}
	priv, err := v.parsePrivate(cs)
	if err != nil {
		return err
	}
	if !priv.Equal(v.priv) {
		return fmt.Errorf("%w: the private key differs from the unlocked one", ErrCorruptVault)
	}
	return nil
}

// ReplaceKeys makes the private key and the organization keys of the server the keys of this vault. The private
// key must decrypt with the user key and parse as a PKCS8 RSA key; then each organization key is decrypted with it.
// An organization key that does not decrypt is skipped; the returned ids list them. The change is atomic: on an
// error the vault keeps its keys. The user key is not touched.
func (v *Vault) ReplaceKeys(protectedPrivateKey string, protectedOrgKeys map[string]string) (skipped []string, err error) {
	if v == nil {
		return nil, ErrLocked
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.destroyed {
		return nil, ErrLocked
	}
	cs, err := cipherstring.Parse(protectedPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("%w: protected private key: %w", ErrCorruptVault, err)
	}
	priv, err := v.parsePrivate(cs)
	if err != nil {
		return nil, err
	}
	v.priv = priv
	orgs := make(map[string]Keys, len(protectedOrgKeys))
	skip := map[string]bool{}
	for id, s := range protectedOrgKeys {
		k, err := v.orgKey(s)
		if err != nil {
			skip[id] = true
			continue
		}
		orgs[id] = k
	}
	for _, k := range v.orgs {
		k.Destroy()
	}
	v.orgs, v.skipped = orgs, skip
	for id := range skip {
		skipped = append(skipped, id)
	}
	sort.Strings(skipped)
	return skipped, nil
}

// CheckOrgKey checks that a protected organization key decrypts with the private key of this vault to 64 bytes.
func (v *Vault) CheckOrgKey(protectedOrgKey string) error {
	if v == nil {
		return ErrLocked
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.destroyed {
		return ErrLocked
	}
	k, err := v.orgKey(protectedOrgKey)
	if err != nil {
		return err
	}
	k.Destroy()
	return nil
}

func (v *Vault) orgKey(s string) (Keys, error) {
	cs, err := cipherstring.Parse(s)
	if err != nil {
		return Keys{}, err
	}
	buf, err := cs.DecryptAsymmetric(v.priv)
	if err != nil {
		return Keys{}, err
	}
	k, err := NewKeys(buf)
	if err != nil {
		buf.Destroy()
		return Keys{}, err
	}
	return k, nil
}

// Destroy wipes all keys. It waits for running operations. It is safe to
// call twice and on nil.
func (v *Vault) Destroy() {
	if v == nil {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.destroyed {
		return
	}
	v.destroyed = true
	v.user.Destroy()
	for _, k := range v.orgs {
		k.Destroy()
	}
	v.priv = nil
	v.orgs = nil
}

// keysFor needs the read lock. It returns the user keys for an empty
// organization id, else the organization keys.
func (v *Vault) keysFor(orgID string) (Keys, error) {
	if v == nil || v.destroyed {
		return Keys{}, ErrLocked
	}
	if orgID == "" {
		return v.user, nil
	}
	k, ok := v.orgs[orgID]
	if !ok {
		if v.skipped[orgID] {
			return Keys{}, ErrOrgKeyUnavailable
		}
		return Keys{}, ErrUnknownOrg
	}
	return k, nil
}

func (v *Vault) decryptEntryKey(entryKey, orgID string) (Keys, error) {
	parent, err := v.keysFor(orgID)
	if err != nil {
		return Keys{}, err
	}
	cs, err := cipherstring.Parse(entryKey)
	if err != nil {
		return Keys{}, fmt.Errorf("entry key: %w", err)
	}
	buf, err := cs.DecryptSymmetricLocked(parent)
	if err != nil {
		return Keys{}, fmt.Errorf("entry key: %w", err)
	}
	k, err := NewKeys(buf)
	if err != nil {
		buf.Destroy()
		return Keys{}, fmt.Errorf("entry key: %w", err)
	}
	return k, nil
}

// DecryptEntryKey decrypts a per-item key with the user or organization
// keys. The result is a new key that the caller owns and must destroy.
func (v *Vault) DecryptEntryKey(entryKey, orgID string) (Keys, error) {
	if v == nil {
		return Keys{}, ErrLocked
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.decryptEntryKey(entryKey, orgID)
}

// resolve returns the key for a field. If entryKey is not nil, the entry
// key replaces the user or organization key, as in rbw. The caller must
// call release when done.
func (v *Vault) resolve(entryKey *string, orgID string) (k Keys, release func(), err error) {
	if v == nil {
		return Keys{}, nil, ErrLocked
	}
	v.mu.RLock()
	k, err = v.keysFor(orgID)
	if err != nil {
		v.mu.RUnlock()
		return Keys{}, nil, err
	}
	if entryKey == nil {
		return k, v.mu.RUnlock, nil
	}
	ek, err := v.decryptEntryKey(*entryKey, orgID)
	if err != nil {
		v.mu.RUnlock()
		return Keys{}, nil, err
	}
	return ek, func() { ek.Destroy(); v.mu.RUnlock() }, nil
}

// Decrypt decrypts a type 2 cipherstring. If entryKey is not nil, it
// replaces the user or organization key, as in rbw. The caller must wipe
// the result with locked.Wipe.
func (v *Vault) Decrypt(cipherstr string, entryKey *string, orgID string) ([]byte, error) {
	k, release, err := v.resolve(entryKey, orgID)
	if err != nil {
		return nil, err
	}
	defer release()
	cs, err := cipherstring.Parse(cipherstr)
	if err != nil {
		return nil, err
	}
	return cs.DecryptSymmetric(k)
}

// DecryptLocked works as Decrypt. The plaintext goes into a locked buffer
// that the caller must destroy. An empty plaintext gives
// cipherstring.ErrEmptyPlaintext.
func (v *Vault) DecryptLocked(cipherstr string, entryKey *string, orgID string) (*locked.Buffer, error) {
	k, release, err := v.resolve(entryKey, orgID)
	if err != nil {
		return nil, err
	}
	defer release()
	cs, err := cipherstring.Parse(cipherstr)
	if err != nil {
		return nil, err
	}
	return cs.DecryptSymmetricLocked(k)
}

// Encrypt encrypts with the user or organization keys, never with an entry key.
func (v *Vault) Encrypt(plaintext []byte, orgID string) (string, error) {
	if v == nil {
		return "", ErrLocked
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	k, err := v.keysFor(orgID)
	if err != nil {
		return "", err
	}
	cs, err := cipherstring.EncryptSymmetric(k, plaintext)
	if err != nil {
		return "", err
	}
	return cs.String(), nil
}

// EncryptWithEntryKey encrypts with the per-item key entryKey, which the user or organization keys decrypt.
func (v *Vault) EncryptWithEntryKey(plaintext []byte, entryKey, orgID string) (string, error) {
	if v == nil {
		return "", ErrLocked
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	ek, err := v.decryptEntryKey(entryKey, orgID)
	if err != nil {
		return "", err
	}
	defer ek.Destroy()
	cs, err := cipherstring.EncryptSymmetric(ek, plaintext)
	if err != nil {
		return "", err
	}
	return cs.String(), nil
}
