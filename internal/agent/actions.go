package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/zeylos/gbw/internal/api"
	"github.com/zeylos/gbw/internal/clipboard"
	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/dirs"
	"github.com/zeylos/gbw/internal/keys"
	"github.com/zeylos/gbw/internal/locked"
	"github.com/zeylos/gbw/internal/login"
	"github.com/zeylos/gbw/internal/pinentry"
)

func (a *Agent) loadOrNewStore(cfg config.Config) *db.DB {
	d, err := db.Load(a.dbPath(cfg))
	if err != nil {
		return db.New()
	}
	return d
}

// saveStore writes a db that the agent got from the server while it held the unlocked vault, and remembers its
// digest so that the next unlock in this process can trust the file (see installFromDisk).
func (a *Agent) saveStore(cfg config.Config, store *db.DB) error {
	path := a.dbPath(cfg)
	if err := dirs.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return wrap("failed to create the cache directory", err)
	}
	unlockFile, err := db.Lock(path)
	if err != nil {
		return wrap("failed to lock the db", err)
	}
	defer unlockFile()
	if err := store.Save(path); err != nil {
		return wrap("failed to save db to "+path, err)
	}
	d, derr := store.Digest()
	a.mu.Lock()
	a.digest, a.haveDigest, a.lastSync = d, derr == nil, a.clock.Now()
	a.mu.Unlock()
	return nil
}

func (a *Agent) doLogin(ctx context.Context, cl client) error {
	cfg, err := a.opConfig()
	if err != nil {
		return err
	}
	store := a.loadOrNewStore(cfg)
	if storeModeMismatch(cfg, store) {
		a.logf("the unlock method changed, logging out")
		a.logout()
		if err := a.sessionGate(); err != nil {
			return err
		}
	} else if !store.NeedsLogin() {
		return nil
	}
	host, err := hostOf(cfg)
	if err != nil {
		return err
	}
	return a.flowRun(ctx, func(ctx context.Context, epoch uint64) error {
		if !a.loadOrNewStore(cfg).NeedsLogin() {
			return nil
		}
		if cfg.UnlockMethod() == config.UnlockPasskey {
			return a.loginPasskey(ctx, cl, cfg, host, epoch)
		}
		client, err := a.newAPI(cfg)
		if err != nil {
			return wrap(textLoginContext, err)
		}
		deps, err := a.deps(client, cfg, cl)
		if err != nil {
			return err
		}
		var store *db.DB
		var vault *keys.Vault
		email := *cfg.Email
		err = a.passwordLoop(ctx, cl, cfg, a.loginDesc(host), textLoginContext, textWrongLogin, func(pw *locked.Buffer) (string, error) {
			sess, err := login.Login(ctx, deps, email, pw)
			var ip *api.ErrIncorrectPassword
			if errors.As(err, &ip) {
				return ip.Message, nil
			}
			if err != nil {
				return "", loginError(err)
			}
			s := login.NewDBFromSession(sess)
			v, warns, err := login.Establish(ctx, deps, s, email, pw)
			if err != nil {
				return "", wrapEstablish(err)
			}
			for _, w := range warns {
				a.logf("sync warning: %s", w)
			}
			store, vault = s, v
			return "", nil
		})
		if err != nil {
			return err
		}
		return a.finishLogin(cfg, store, vault, epoch)
	})
}

// finishLogin saves the db of a login and installs the vault. The session state comes before the db, so that no db
// exists without a deadline.
func (a *Agent) finishLogin(cfg config.Config, store *db.DB, vault *keys.Vault, epoch uint64) error {
	if err := a.beginSession(cfg); err != nil {
		vault.Destroy()
		return err
	}
	if err := a.saveStore(cfg, store); err != nil {
		vault.Destroy()
		a.sessionRemoveFile()
		return err
	}
	if !a.sessionLive(cfg) {
		vault.Destroy()
		a.logout()
		return errors.New(textLockedDuring)
	}
	a.reportSkipped(vault)
	if err := a.install(vault, store, cacheSynced, epoch); err != nil {
		return err
	}
	a.touchSession()
	a.subscribeNotifications(cfg, store.AccessToken)
	return nil
}

func wrapEstablish(err error) error {
	if errors.Is(err, keys.ErrIncorrectPassword) {
		return wrap(textUnlockContext, errors.New(textWrongPassword))
	}
	if errors.Is(err, login.ErrAccountKeyChanged) || errors.Is(err, login.ErrBadServerKeys) {
		return err
	}
	return wrap(textUnlockContext, err)
}

func (a *Agent) reportSkipped(v *keys.Vault) {
	for _, id := range v.SkippedOrgs() {
		a.logf("organization key %s does not decrypt; its entries are unavailable", id)
	}
}

func (a *Agent) doRegister(ctx context.Context, cl client) error {
	cfg, err := a.opConfig()
	if err != nil {
		return err
	}
	if !a.loadOrNewStore(cfg).NeedsLogin() {
		return nil
	}
	host, err := hostOf(cfg)
	if err != nil {
		return err
	}
	return a.flowRun(ctx, func(ctx context.Context, _ uint64) error {
		desc := a.loginDesc(host)
		var msg string
		for i := 1; i <= maxAttempts; i++ {
			errLine := ""
			if i > 1 {
				errLine = login.SanitizePrompt(fmt.Sprintf("%s (attempt %d/%d)", msg, i, maxAttempts))
			}
			idBuf, err := a.getPin(ctx, cl, cfg, "API key client__id", desc, errLine, false)
			empty := errors.Is(err, pinentry.ErrEmpty)
			if err != nil && !empty {
				return pinError("failed to read client_id from pinentry", err)
			}
			clientID := ""
			if idBuf != nil {
				_ = idBuf.With(func(b []byte) error { clientID = string(b); return nil })
				idBuf.Destroy()
			}
			secret, err := a.getPin(ctx, cl, cfg, "API key client__secret", desc, errLine, false)
			if errors.Is(err, pinentry.ErrEmpty) {
				empty = true
			} else if err != nil {
				return pinError("failed to read client_secret from pinentry", err)
			}
			if empty {
				secret.Destroy()
				msg = textWrongLogin
				continue
			}
			client, err := a.newAPI(cfg)
			if err != nil {
				secret.Destroy()
				return wrap(textLoginContext, err)
			}
			deps, err := a.deps(client, cfg, cl)
			if err != nil {
				secret.Destroy()
				return err
			}
			err = login.Register(ctx, deps, *cfg.Email, clientID, secret)
			secret.Destroy()
			var ip *api.ErrIncorrectPassword
			switch {
			case err == nil:
				return nil
			case errors.As(err, &ip):
				msg = ip.Message
			default:
				return wrap(textLoginContext, err)
			}
		}
		return wrap(textLoginContext, errors.New(msg))
	})
}

func (a *Agent) doUnlock(ctx context.Context, cl client) error {
	if a.unlocked() {
		return nil
	}
	return a.withLogout(a.flowRun(ctx, func(ctx context.Context, epoch uint64) error {
		if a.unlocked() {
			return nil
		}
		cfg, err := a.opConfig()
		if err != nil {
			return err
		}
		store, err := a.loadStore(cfg)
		if err != nil {
			return err
		}
		if store.Passkey() != (cfg.UnlockMethod() == config.UnlockPasskey) {
			return &logoutError{login.ErrUnlockModeMismatch}
		}
		if store.Passkey() {
			vault, err := a.unlockPasskey(ctx, cl, cfg, store)
			if err != nil {
				return err
			}
			return a.finishUnlock(ctx, cfg, store, vault, epoch)
		}
		switch {
		case store.KDF == nil || store.KDF.Iterations == 0:
			return errors.New("failed to find kdf type in db")
		case store.ProtectedKey == nil:
			return errors.New("failed to find protected key in db")
		case store.ProtectedPrivateKey == nil:
			return errors.New("failed to find protected private key in db")
		}
		var vault *keys.Vault
		err = a.passwordLoop(ctx, cl, cfg, a.unlockDesc(cfg), textUnlockContext, textWrongPassword, func(pw *locked.Buffer) (string, error) {
			v, err := login.Unlock(store, cfg, *cfg.Email, pw)
			switch {
			case err == nil:
				vault = v
				return "", nil
			case errors.Is(err, keys.ErrIncorrectPassword):
				return textWrongPassword, nil
			}
			return "", wrap(textUnlockContext, err)
		})
		if err != nil {
			return err
		}
		return a.finishUnlock(ctx, cfg, store, vault, epoch)
	}))
}

// finishUnlock installs the vault. The db counts as synced only when this process sealed and saved exactly this
// content (installFromDisk). Else the agent syncs at once. A failed sync leaves offline mode (valid MAC) or the
// unverified state (absent or wrong MAC).
func (a *Agent) finishUnlock(ctx context.Context, cfg config.Config, used *db.DB, v *keys.Vault, epoch uint64) error {
	state, err := a.installFromDisk(cfg, used, v, epoch)
	if err != nil {
		return err
	}
	a.reportSkipped(v)
	a.touchSession()
	if state != cacheSynced {
		a.logf("the local db is not the db that this agent saved; syncing now")
		if err := a.syncOnce(ctx); err != nil {
			if lerr := syncLogoutError(cfg, err); lerr != err {
				return lerr
			}
			a.logf("sync at unlock failed: %v", err)
			if state == cacheOffline {
				a.logf("offline mode: reads work, writes are refused until a sync succeeds")
			} else {
				a.logf("the local cache is not verified: no decrypt works until a sync succeeds")
			}
		}
	}
	return nil
}

// installFromDisk reads the db again under the file lock. The state is synced when its MAC is valid under the
// unlocked vault AND its digest equals the digest of the db that this process saved while unlocked. A valid MAC
// alone proves only that the agent wrote the content some time, not that the content is current: it gives offline
// mode. An absent or wrong MAC gives the unverified state.
func (a *Agent) installFromDisk(cfg config.Config, used *db.DB, v *keys.Vault, epoch uint64) (state cacheState, err error) {
	a.syncMu.Lock()
	defer a.syncMu.Unlock()
	unlockFile, err := db.Lock(a.dbPath(cfg))
	if err != nil {
		v.Destroy()
		return cacheUnverified, wrap("failed to lock the db", err)
	}
	defer unlockFile()
	store, err := a.loadStore(cfg)
	if err != nil {
		v.Destroy()
		return cacheUnverified, err
	}
	if !sameKeyMaterial(store, used) {
		v.Destroy()
		return cacheUnverified, wrap(textUnlockContext, errors.New("the stored key changed during the unlock"))
	}
	state = cacheUnverified
	if store.Verify(v) == nil {
		state = cacheOffline
		if d, derr := store.Digest(); derr == nil {
			a.mu.Lock()
			if a.haveDigest && a.digest == d {
				state = cacheSynced
			}
			a.mu.Unlock()
		}
	}
	if err := a.install(v, store, state, epoch); err != nil {
		return cacheUnverified, err
	}
	return state, nil
}

// sameKeyMaterial compares the key data that the unlock used with the data on the disk.
func sameKeyMaterial(store, used *db.DB) bool {
	if store.Passkey() != used.Passkey() {
		return false
	}
	if store.Passkey() {
		return store.RPID == used.RPID && samePRFOptions(store.PRFOptions, used.PRFOptions) &&
			store.ProtectedPrivateKey != nil && used.ProtectedPrivateKey != nil && *store.ProtectedPrivateKey == *used.ProtectedPrivateKey
	}
	return store.ProtectedKey != nil && used.ProtectedKey != nil && *store.ProtectedKey == *used.ProtectedKey
}

// runSync is syncOnce plus the logout that some passkey errors need.
func (a *Agent) runSync(ctx context.Context) error {
	err := a.syncOnce(ctx)
	if err == nil {
		return nil
	}
	cfg, cerr := a.loadConfig()
	if cerr != nil {
		return err
	}
	return a.withLogout(syncLogoutError(cfg, err))
}

// syncOnce is the sync of rbw: it reads the db, asks the server, and writes the db. A sync with an unlocked
// vault checks the key data and seals the db, and rebuilds the reprompt index from data that the agent received.
// It never logs out: the caller decides (see syncLogoutError).
func (a *Agent) syncOnce(ctx context.Context) error {
	a.enforceSession()
	a.syncMu.Lock()
	defer a.syncMu.Unlock()
	cfg, err := a.opConfig()
	if err != nil {
		return err
	}
	path := a.dbPath(cfg)
	unlockFile, err := db.Lock(path)
	if err != nil {
		return wrap("failed to lock the db", err)
	}
	defer unlockFile()
	store, err := a.loadStore(cfg)
	if err != nil {
		return err
	}
	if store.AccessToken == nil {
		return errors.New("failed to find access token in db")
	}
	if store.RefreshToken == nil {
		return errors.New("failed to find refresh token in db")
	}
	oldAccess := *store.AccessToken
	a.mu.Lock()
	v, ix := a.vault, a.idx
	a.mu.Unlock()
	notSynced := v != nil && (ix == nil || ix.state != cacheSynced)
	c, err := a.newAPI(cfg)
	if err != nil {
		return err
	}
	deps, err := a.deps(c, cfg, client{})
	if err != nil {
		return err
	}
	var warns []string
	if notSynced {
		warns, err = login.SyncAuthoritative(ctx, deps, store, v)
	} else {
		warns, err = login.Sync(ctx, deps, store, v)
	}
	if err != nil {
		if store.AccessToken != nil && *store.AccessToken != oldAccess {
			if serr := store.Save(path); serr != nil {
				a.logf("could not save the new access token: %v", serr)
			}
		}
		return err
	}
	for _, w := range warns {
		a.logf("sync warning: %s", w)
	}
	if err := store.Save(path); err != nil {
		return wrap("failed to save db to "+path, err)
	}
	// A sealed db means that the sync ran with the live vault: its content came from the server and passed the key checks.
	// A locked sync clears the MAC, and it never gives verified state or a digest.
	sealed := v != nil && store.MAC != ""
	var newIx *index
	var snap *db.DB
	var d [32]byte
	var derr error
	if sealed {
		newIx, snap = buildIndex(store, cacheSynced), keyMaterial(store)
		d, derr = store.Digest()
	}
	a.mu.Lock()
	a.lastSync = a.clock.Now()
	var before cacheState
	promoted := false
	if sealed {
		a.digest, a.haveDigest = d, derr == nil
		if a.vault == v {
			if a.idx != nil {
				before, promoted = a.idx.state, a.idx.state != cacheSynced
			}
			a.idx, a.snap = newIx, snap
		}
	}
	a.mu.Unlock()
	if promoted {
		if before == cacheOffline {
			a.logf("offline mode ended: the sync succeeded and the server data replaced the local keys and index")
		} else {
			a.logf("the local cache is verified now: the sync succeeded and the server data replaced the local keys and index")
		}
	}
	a.subscribeNotifications(cfg, store.AccessToken)
	return nil
}

func (a *Agent) doEncrypt(plaintext, orgID, entryID string) (string, error) {
	a.mu.Lock()
	v, ix := a.vault, a.idx
	a.mu.Unlock()
	if v == nil {
		return "", errors.New(textNoEncryptKeys)
	}
	pt := []byte(plaintext)
	defer locked.Wipe(pt)
	if entryID != "" {
		return a.encryptForEntry(v, ix, pt, orgID, entryID)
	}
	if orgID != "" && (ix == nil || ix.state != cacheSynced) {
		return "", writeRefusal(ix)
	}
	cs, err := v.Encrypt(pt, orgID)
	switch {
	case errors.Is(err, keys.ErrLocked), errors.Is(err, keys.ErrUnknownOrg):
		return "", errors.New(textNoEncryptKeys)
	case err != nil:
		return "", wrap("failed to encrypt plaintext secret", err)
	}
	a.own.add(cs)
	return cs, nil
}

func writeRefusal(ix *index) error {
	if ix != nil && ix.state == cacheOffline {
		return errors.New(textEncryptOffline)
	}
	return errors.New(textEncryptUnverified)
}

// encryptForEntry encrypts under the item key of a known entry, or under the user or organization key of the
// entry when it has no item key. The agent takes key and organization from its own index; the item key never
// leaves the agent. Offline mode and the unverified state refuse: the cache could hold an item key that an attacker chose.
func (a *Agent) encryptForEntry(v *keys.Vault, ix *index, pt []byte, orgID, entryID string) (string, error) {
	if ix == nil {
		return "", errors.New(textNoEncryptKeys)
	}
	e := ix.entries[entryID]
	if e == nil {
		return "", errors.New(textUnknownEntry)
	}
	if orgID != "" && orgID != e.orgID {
		return "", errors.New(textEntryMismatch)
	}
	if ix.state != cacheSynced {
		return "", writeRefusal(ix)
	}
	var cs string
	var err error
	if e.key != "" {
		cs, err = v.EncryptWithEntryKey(pt, e.key, e.orgID)
	} else {
		cs, err = v.Encrypt(pt, e.orgID)
	}
	switch {
	case errors.Is(err, keys.ErrLocked), errors.Is(err, keys.ErrUnknownOrg):
		return "", errors.New(textNoEncryptKeys)
	case err != nil:
		return "", wrap("failed to encrypt plaintext secret", err)
	}
	return cs, nil
}

func (a *Agent) doClipboardStore(ctx context.Context, env map[string]string, text string) error {
	cfg, err := a.loadConfig()
	if err != nil {
		cfg = config.Default()
	}
	m := a.clipboardManager(cfg)
	b := []byte(text)
	defer locked.Wipe(b)
	if err := m.Store(ctx, env, b); err != nil {
		if errors.Is(err, clipboard.ErrNoTool) {
			a.logf("clipboard text not stored: %v", err)
			return nil
		}
		return wrap("couldn't store value to clipboard", err)
	}
	return nil
}

func (a *Agent) status() (info statusInfo) {
	cfg, err := a.loadConfig()
	a.mu.Lock()
	info.locked = a.vault == nil
	if a.vault != nil {
		st := cacheUnverified
		if a.idx != nil {
			st = a.idx.state
		}
		info.offline, info.unverified = st == cacheOffline, st == cacheUnverified
		info.untrusted = st != cacheSynced
	}
	if !a.lastSync.IsZero() {
		info.lastSync = a.lastSync.Unix()
	}
	a.mu.Unlock()
	if err == nil && cfg.Email != nil {
		info.loggedIn = a.loggedIn(cfg)
	}
	return info
}

type statusInfo struct {
	locked, loggedIn bool
	untrusted        bool
	offline          bool
	unverified       bool
	lastSync         int64
}

// loggedIn reads the db only when its file changed.
func (a *Agent) loggedIn(cfg config.Config) bool {
	path := a.dbPath(cfg)
	fi, err := os.Lstat(path)
	if err != nil {
		return false
	}
	a.infoMu.Lock()
	defer a.infoMu.Unlock()
	if a.infoFile != nil && a.infoPath == path && os.SameFile(a.infoFile, fi) && a.infoFile.ModTime().Equal(fi.ModTime()) && a.infoFile.Size() == fi.Size() {
		return a.infoIn
	}
	d, err := db.Load(path)
	a.infoFile, a.infoPath, a.infoIn = fi, path, err == nil && !d.NeedsLogin()
	return a.infoIn
}

func (a *Agent) clipboardManager(cfg config.Config) *clipboard.Manager {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.clip == nil {
		if a.o.Clipboard != nil {
			a.clip = clipboard.NewManagerWithDetect(a.clock, 0, a.o.Clipboard)
		} else {
			a.clip = clipboard.NewManager(a.clock, 0)
		}
		a.clip.OnError = func(err error) { a.logf("%v", err) }
		a.clip.OnInfo = func(s string) { a.logf("%s", s) }
	}
	a.clip.SetTimeout(timerDuration(cfg.ClipboardTimeout))
	return a.clip
}
