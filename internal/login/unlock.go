package login

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/zeylos/gbw/internal/api"
	"github.com/zeylos/gbw/internal/cipherstring"
	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/kdf"
	"github.com/zeylos/gbw/internal/keys"
	"github.com/zeylos/gbw/internal/locked"
)

// Errors of the passkey mode.
var (
	// ErrNoPRFOptions means that a verified sync leaves no passkey with encryption. The caller must log out.
	ErrNoPRFOptions = errors.New("the server has no passkey with encryption for this account any more; run `gbw login` again")
	// ErrAccountMismatch means that the profile email of the server is not the configured email. Nothing is saved.
	ErrAccountMismatch = errors.New("the account of the server is not the account of this profile")
	// ErrUnlockModeMismatch means that the db has another unlock mode than the configuration. The caller must log out.
	ErrUnlockModeMismatch = errors.New("the unlock method of the profile differs from the one of the local database")
)

// CheckAccountEmail compares the profile email of /sync with the configured email, without regard to case.
func CheckAccountEmail(syncEmail, configured string) error {
	if syncEmail == "" || configured == "" || !strings.EqualFold(syncEmail, configured) {
		return ErrAccountMismatch
	}
	return nil
}

// mergePRFOptions returns the options of a verified sync. First come the stored options that the server still lists:
// they stay as they are, so that a server cannot change the key set of a known credential. Then come the new options
// of the sync, which need valid cipherstrings of the types that the passkey unlock supports. A credential id matches
// by its decoded bytes. The result has at most db.MaxPRFOptions items.
func mergePRFOptions(stored, synced []db.PRFOption, warnings *[]string) []db.PRFOption {
	var out []db.PRFOption
	known := func(id string) bool {
		return slices.ContainsFunc(out, func(x db.PRFOption) bool { return db.SameCredentialID(x.CredentialID, id) })
	}
	for _, s := range stored {
		i := slices.IndexFunc(synced, func(x db.PRFOption) bool { return db.SameCredentialID(x.CredentialID, s.CredentialID) })
		if i < 0 || known(s.CredentialID) || len(out) >= db.MaxPRFOptions {
			continue
		}
		if synced[i].EncryptedPrivateKey != s.EncryptedPrivateKey || synced[i].EncryptedUserKey != s.EncryptedUserKey {
			*warnings = append(*warnings, "the key set of a passkey changed on the server; the stored key set stays")
		}
		out = append(out, s)
	}
	for _, o := range synced {
		if len(out) >= db.MaxPRFOptions {
			break
		}
		if known(o.CredentialID) {
			continue
		}
		priv, perr := cipherstring.Parse(o.EncryptedPrivateKey)
		user, uerr := cipherstring.Parse(o.EncryptedUserKey)
		if perr != nil || uerr != nil || !priv.IsSymmetric() || user.IsSymmetric() {
			*warnings = append(*warnings, "a passkey of the server skipped: its key set has an unsupported form")
			continue
		}
		out = append(out, o)
	}
	return out
}

// Unlock derives the keys from the password and opens the key chain of the db. A wrong password gives an
// error that wraps keys.ErrIncorrectPassword: the agent maps it to "Password is incorrect. Try again."
// The KDF parameters in the db get the same check as at login.
func Unlock(d *db.DB, cfg config.Config, email string, password *locked.Buffer) (*keys.Vault, error) {
	if d.KDF == nil || d.ProtectedKey == nil || d.ProtectedPrivateKey == nil {
		return nil, fmt.Errorf("%w: kdf, protected key, or protected private key is missing", ErrNotLoggedIn)
	}
	params, err := validateKDF(d.KDF, cfg.AllowWeakKDF)
	if err != nil {
		return nil, fmt.Errorf("unlock: %w", err)
	}
	var mk *locked.Buffer
	err = password.With(func(p []byte) error {
		var err error
		mk, err = kdf.MasterKey(p, email, params, cfg.AllowWeakKDF)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("unlock: %w", err)
	}
	defer mk.Destroy()
	stretch, err := kdf.Stretch(mk)
	if err != nil {
		return nil, fmt.Errorf("unlock: %w", err)
	}
	defer stretch.Destroy()
	v, err := keys.Unlock(stretch, *d.ProtectedKey, *d.ProtectedPrivateKey, d.ProtectedOrgKeys)
	if err != nil {
		return nil, fmt.Errorf("unlock: %w", err)
	}
	return v, nil
}

// Establish finishes a login: it syncs a db that NewDBFromSession made, unlocks it with the password,
// and seals it. On an error the db content is not trustworthy and the caller must not save it.
func Establish(ctx context.Context, d Deps, store *db.DB, email string, password *locked.Buffer) (*keys.Vault, []string, error) {
	warnings, err := Sync(ctx, d, store, nil)
	if err != nil {
		return nil, nil, err
	}
	v, err := Unlock(store, d.Config, email, password)
	if err != nil {
		return nil, nil, err
	}
	if err := store.Seal(v); err != nil {
		v.Destroy()
		return nil, nil, err
	}
	return v, warnings, nil
}

// EstablishPasskey finishes a passkey login: it syncs a db that passkey.Session.ApplyTo made, builds the vault from
// the user key, and seals the db. It takes ownership of user and destroys it on an error. On an error the db
// content is not trustworthy and the caller must not save it.
func EstablishPasskey(ctx context.Context, d Deps, store *db.DB, user keys.Keys) (*keys.Vault, []string, error) {
	if !store.Passkey() {
		user.Destroy()
		return nil, nil, ErrUnlockModeMismatch
	}
	warnings, err := Sync(ctx, d, store, nil)
	if err != nil {
		user.Destroy()
		return nil, nil, err
	}
	if store.ProtectedPrivateKey == nil {
		user.Destroy()
		return nil, nil, fmt.Errorf("%w: protected private key is missing", ErrNotLoggedIn)
	}
	v, err := keys.NewVault(user, *store.ProtectedPrivateKey, store.ProtectedOrgKeys)
	if err != nil {
		return nil, nil, fmt.Errorf("unlock: %w", err)
	}
	if err := store.Seal(v); err != nil {
		v.Destroy()
		return nil, nil, err
	}
	return v, warnings, nil
}

// UnlockPasskey builds the vault of a passkey db from the user key that passkey.Unlock returned. It takes ownership
// of user. The db must hold the protected private key.
func UnlockPasskey(d *db.DB, user keys.Keys) (*keys.Vault, error) {
	if !d.Passkey() || d.ProtectedPrivateKey == nil {
		user.Destroy()
		return nil, fmt.Errorf("%w: no passkey db or no protected private key", ErrNotLoggedIn)
	}
	v, err := keys.NewVault(user, *d.ProtectedPrivateKey, d.ProtectedOrgKeys)
	if err != nil {
		return nil, fmt.Errorf("unlock: %w", err)
	}
	return v, nil
}

func validEntryType(t string) bool {
	switch t {
	case db.TypeLogin, db.TypeCard, db.TypeIdentity, db.TypeSecureNote, db.TypeSSHKey:
		return true
	}
	return false
}

// Sync downloads the vault and replaces the entries of store. It stores a refreshed access token.
// The caller saves the db. An error leaves the content of store unchanged; only a refreshed access token is stored.
//
// With a vault, Sync checks the key data of the server before it accepts the response: a changed protected key
// gives ErrAccountKeyChanged, a private key that does not match gives ErrBadServerKeys, and an organization key
// that does not decrypt is skipped with a warning. Then it seals the db. Without a vault (locked agent), the key
// material of the db never changes after the first sync: only the entries change, and the MAC is cleared.
func Sync(ctx context.Context, d Deps, store *db.DB, vault *keys.Vault) ([]string, error) {
	return syncStore(ctx, d, store, vault, false)
}

// SyncAuthoritative works as Sync with a vault, for an agent that does not trust the key material of the db file.
// The private key and the organization keys of the server replace those of the vault and of the db: the private
// key must decrypt with the user key and parse as a PKCS8 RSA key, and no value from the old db is kept. A
// changed protected key gives ErrAccountKeyChanged as in Sync. The vault must be live: a locked vault is an error.
func SyncAuthoritative(ctx context.Context, d Deps, store *db.DB, vault *keys.Vault) ([]string, error) {
	if vault == nil {
		return nil, keys.ErrLocked
	}
	return syncStore(ctx, d, store, vault, true)
}

func syncStore(ctx context.Context, d Deps, store *db.DB, vault *keys.Vault, authoritative bool) ([]string, error) {
	if store.AccessToken == nil || store.RefreshToken == nil {
		return nil, fmt.Errorf("%w: access or refresh token is missing", ErrNotLoggedIn)
	}
	pk := store.Passkey()
	if pk != (d.Config.UnlockMethod() == config.UnlockPasskey) {
		return nil, ErrUnlockModeMismatch
	}
	var res *api.SyncResult
	newAccess, err := d.API.WithRefresh(ctx, *store.AccessToken, *store.RefreshToken, func(access string) error {
		r, err := d.API.Sync(ctx, access)
		if err == nil {
			res = r
		}
		return err
	})
	if newAccess != "" {
		store.AccessToken = &newAccess
	}
	if err != nil {
		return nil, fmt.Errorf("failed to sync database from server: %w", err)
	}
	if res == nil {
		return nil, fmt.Errorf("failed to sync database from server: %w", api.ErrBadResponse)
	}
	warnings := append([]string(nil), res.Warnings...)
	checked := []struct{ name, val string }{{"private key", res.PrivateKey}}
	if pk {
		email := ""
		if d.Config.Email != nil {
			email = *d.Config.Email
		}
		if err := CheckAccountEmail(res.Email, email); err != nil {
			return nil, err
		}
	} else {
		if res.Key == "" {
			return nil, fmt.Errorf("failed to sync database from server: %w: sync profile: no Key", api.ErrBadResponse)
		}
		checked = append([]struct{ name, val string }{{"key", res.Key}}, checked...)
	}
	for _, s := range checked {
		cs, err := cipherstring.Parse(s.val)
		if err != nil || !cs.IsSymmetric() {
			return nil, fmt.Errorf("sync: protected %s from the server is invalid: %w", s.name, errors.Join(ErrProtectedKey, err))
		}
	}
	next := *store
	if pk {
		next.ProtectedKey, next.KDF = nil, nil
	}
	firstSync := store.ProtectedPrivateKey == nil
	prior := store.ProtectedOrgKeys
	keyErr := func(err error) error {
		if pk {
			return fmt.Errorf("%w: %w: %w", ErrAccountKeyChanged, ErrBadServerKeys, err)
		}
		return fmt.Errorf("%w: %w", ErrBadServerKeys, err)
	}
	if vault != nil {
		if !pk && store.ProtectedKey != nil && *store.ProtectedKey != res.Key {
			return nil, ErrAccountKeyChanged
		}
		if !authoritative {
			err := vault.CheckPrivateKey(res.PrivateKey)
			switch {
			case errors.Is(err, keys.ErrLocked):
				vault = nil
			case err != nil:
				return nil, keyErr(err)
			}
		}
	}
	if vault != nil && pk {
		stored := store.PRFOptions
		if authoritative {
			stored = nil
		}
		next.PRFOptions = mergePRFOptions(stored, res.PRFOptions, &warnings)
		if len(next.PRFOptions) == 0 {
			return nil, ErrNoPRFOptions
		}
	}
	if !firstSync {
		for _, id := range sortedKeys(res.OrgKeys) {
			if _, known := prior[id]; !known {
				warnings = append(warnings, fmt.Sprintf("new organization %s in the sync data", api.SanitizeMessage(id)))
			}
		}
	}
	switch {
	case vault != nil && authoritative:
		skipped, err := vault.ReplaceKeys(res.PrivateKey, res.OrgKeys)
		switch {
		case errors.Is(err, keys.ErrLocked):
			return nil, err
		case err != nil:
			return nil, keyErr(err)
		}
		key, priv := res.Key, res.PrivateKey
		if !pk {
			next.ProtectedKey = &key
		}
		next.ProtectedPrivateKey = &priv
		next.ProtectedOrgKeys = make(map[string]string, len(res.OrgKeys))
		for _, id := range sortedKeys(res.OrgKeys) {
			if slices.Contains(skipped, id) {
				warnings = append(warnings, fmt.Sprintf("organization key %s skipped: it does not decrypt; entries of this organization cannot be read", api.SanitizeMessage(id)))
				continue
			}
			next.ProtectedOrgKeys[id] = res.OrgKeys[id]
		}
	case vault != nil:
		key, priv := res.Key, res.PrivateKey
		if !pk {
			next.ProtectedKey = &key
		}
		next.ProtectedPrivateKey = &priv
		next.ProtectedOrgKeys = make(map[string]string, len(res.OrgKeys))
		for _, id := range sortedKeys(res.OrgKeys) {
			k := res.OrgKeys[id]
			err := vault.CheckOrgKey(k)
			if err == nil {
				next.ProtectedOrgKeys[id] = k
				continue
			}
			warnings = append(warnings, fmt.Sprintf("organization key %s skipped: it does not decrypt; entries of this organization cannot be read", api.SanitizeMessage(id)))
			if old, ok := prior[id]; ok {
				next.ProtectedOrgKeys[id] = old
			} else {
				vault.MarkOrgUnavailable(id)
			}
		}
	case firstSync:
		if !pk && store.ProtectedKey != nil && *store.ProtectedKey != res.Key {
			warnings = append(warnings, "the protected key from the server differs from the stored key")
		}
		key, priv := res.Key, res.PrivateKey
		if store.ProtectedKey == nil && !pk {
			next.ProtectedKey = &key
		}
		next.ProtectedPrivateKey = &priv
		next.ProtectedOrgKeys = make(map[string]string, len(res.OrgKeys))
		for _, id := range sortedKeys(res.OrgKeys) {
			if _, err := cipherstring.Parse(res.OrgKeys[id]); err != nil {
				warnings = append(warnings, fmt.Sprintf("organization key %s skipped: invalid", api.SanitizeMessage(id)))
				continue
			}
			next.ProtectedOrgKeys[id] = res.OrgKeys[id]
		}
	default:
		// The keys cannot be checked while locked: the key material of the db stays as it is.
		if !pk && store.ProtectedKey != nil && *store.ProtectedKey != res.Key {
			warnings = append(warnings, "the protected key from the server differs from the stored key; it is ignored while locked")
		}
	}
	next.Entries = make([]db.Entry, 0, len(res.Entries))
	for _, e := range res.Entries {
		if !validEntryType(e.Type) {
			warnings = append(warnings, fmt.Sprintf("cipher %s skipped: unknown type", e.ID))
			continue
		}
		next.Entries = append(next.Entries, e)
	}
	next.Folders = make([]db.Folder, 0, len(res.Folders))
	for _, f := range res.Folders {
		next.Folders = append(next.Folders, db.Folder{ID: f.ID, Name: f.Name})
	}
	next.MAC = ""
	if vault != nil {
		if err := next.Seal(vault); err != nil {
			if !errors.Is(err, keys.ErrLocked) {
				return nil, err
			}
			next.MAC = ""
		}
	}
	*store = next
	return warnings, nil
}

func sortedKeys(m map[string]string) []string {
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
