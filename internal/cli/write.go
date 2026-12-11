package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/zeylos/gbw/internal/api"
	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/match"
	"github.com/zeylos/gbw/internal/version"
)

// vaultAPI is the part of api.Client that the write commands use.
type vaultAPI interface {
	Folders(ctx context.Context, access string) ([]api.Folder, error)
	CreateFolder(ctx context.Context, access, name string) (string, error)
	AddCipher(ctx context.Context, access string, w api.CipherWrite) error
	EditCipher(ctx context.Context, access, id string, w api.CipherWrite) error
	RemoveCipher(ctx context.Context, access, id string) error
	TrashCipher(ctx context.Context, access, id string) error
	WithRefresh(ctx context.Context, access, refresh string, fn func(access string) error) (string, error)
}

// writeAgent is the part of Agent that the write commands use.
type writeAgent interface {
	Encrypt(plaintext, orgID string) (string, error)
	EncryptForEntry(plaintext, entryID string) (string, error)
	Decrypt(cipherstring string, o DecryptOptions) (string, error)
	Sync() error
}

// writer holds the tokens and the clients of one write command.
type writer struct {
	ag      writeAgent
	api     vaultAPI
	access  string
	refresh string
	// store saves a new access token. It is called after a refresh.
	store func(token string) error
}

// writeSession is a writer with the context that the command needs for the db.
type writeSession struct {
	*writer
	env *cmdEnv
	db  *db.DB
}

// openWriter is unlock(), load_db() and the token setup of rbw.
func openWriter(cmd *cobra.Command) (*writeSession, error) {
	env, err := openEnv(cmd)
	if err != nil {
		return nil, err
	}
	ws, err := newWriteSession(env)
	if err != nil {
		env.Close()
		return nil, err
	}
	return ws, nil
}

func newWriteSession(env *cmdEnv) (*writeSession, error) {
	if err := requireVerifiedCache(env.A); err != nil {
		return nil, err
	}
	d, err := loadDB(env)
	if err != nil {
		return nil, err
	}
	if d.AccessToken == nil || d.RefreshToken == nil {
		return nil, errors.New("failed to find the access token in the local database")
	}
	deviceID, err := config.DeviceID(env.S.Paths)
	if err != nil {
		return nil, fmt.Errorf("failed to read the device id: %w", err)
	}
	client, err := api.NewFromConfig(env.Config, deviceID, version.String(), func(m string) { env.S.Log.Warn("%s", m) })
	if err != nil {
		return nil, err
	}
	path, err := env.S.DBPath(env.Config)
	if err != nil {
		return nil, err
	}
	return &writeSession{
		writer: &writer{ag: env.A, api: client, access: *d.AccessToken, refresh: *d.RefreshToken,
			store: func(token string) error {
				err := storeAccessToken(env.S.Ctx, path, token)
				if errors.Is(err, errLockTimeout) {
					env.S.Log.Warn("the database is locked; the refreshed access token is not stored (the next command refreshes it again)")
					return nil
				}
				return err
			}},
		env: env, db: d,
	}, nil
}

// cacheStatus is the part of Agent that requireVerifiedCache uses.
type cacheStatus interface {
	Status() (ipc.StatusInfo, error)
	Sync() error
}

// The refusals of a write while no sync verified the local cache.
var (
	errOfflineMode     = errors.New("offline mode: the server was not reachable and no sync succeeded yet, so writes are refused; run `gbw sync` when the server is reachable, then retry")
	errUnverifiedCache = errors.New("the local cache is not verified and the server is not reachable; run `gbw sync` when the server is reachable, then retry")
)

// requireVerifiedCache makes the agent sync when it is in offline mode or has an unverified cache. A write needs the
// keys and the entry data from a verified sync, because the agent never encrypts under keys from an unverified cache.
func requireVerifiedCache(a cacheStatus) error {
	st, err := a.Status()
	if err != nil {
		return err
	}
	if !st.Untrusted {
		return nil
	}
	_ = a.Sync()
	if st, err = a.Status(); err != nil {
		return err
	}
	switch {
	case st.Unverified:
		return errUnverifiedCache
	case st.Untrusted:
		return errOfflineMode
	}
	return nil
}

// storeAccessToken replaces the access token in the db file. Only the token changes, so the MAC stays valid.
func storeAccessToken(ctx context.Context, path, token string) error {
	unlock, err := lockWithTimeout(ctx, path, tokenLockTimeout)
	if err != nil {
		return err
	}
	defer unlock()
	d, err := db.Load(path)
	if err != nil {
		return err
	}
	d.AccessToken = &token
	return d.Save(path)
}

// apiError gives an api error the text of rbw.
func apiError(err error) error {
	var rf *api.ErrRequestFailed
	switch {
	case err == nil:
		return nil
	case errors.As(err, &rf):
		return fmt.Errorf("api request returned error: %d", rf.Status)
	case errors.Is(err, api.ErrRequestUnauthorized):
		return errors.New("api request unauthorized")
	}
	return err
}

// call runs fn with the access token. A refreshed token is kept in memory and in the db, also when fn failed.
func (w *writer) call(ctx context.Context, fn func(access string) error) error {
	newAccess, err := w.api.WithRefresh(ctx, w.access, w.refresh, fn)
	if newAccess != "" {
		w.access = newAccess
		if serr := w.store(newAccess); serr != nil && err == nil {
			err = serr
		}
	}
	return apiError(err)
}

// uriInputs is the list of `--uri` values.
type uriInputs []string

func (w *writer) encryptURIs(uris uriInputs) ([]db.URI, error) {
	var out []db.URI
	for _, u := range uris {
		cs, err := w.ag.Encrypt(u, "")
		if err != nil {
			return nil, err
		}
		out = append(out, db.URI{URI: &cs})
	}
	return out, nil
}

func encryptOpt(ag writeAgent, s *string) (*string, error) {
	if s == nil {
		return nil, nil
	}
	cs, err := ag.Encrypt(*s, "")
	if err != nil {
		return nil, err
	}
	return &cs, nil
}

// folderID returns the id of the folder with the plaintext name and creates the folder when none has it.
// When several folders have the name, the last one wins, as in rbw.
func (w *writer) folderID(ctx context.Context, name string) (string, error) {
	var folders []api.Folder
	if err := w.call(ctx, func(access string) (err error) {
		folders, err = w.api.Folders(ctx, access)
		return err
	}); err != nil {
		return "", err
	}
	names, err := w.decryptFolders(folders)
	if err != nil {
		return "", err
	}
	id := ""
	for i, f := range folders {
		if names[i] == name {
			id = f.ID
		}
	}
	if id != "" {
		return id, nil
	}
	enc, err := w.ag.Encrypt(name, "")
	if err != nil {
		return "", err
	}
	err = w.call(ctx, func(access string) (err error) {
		id, err = w.api.CreateFolder(ctx, access, enc)
		return err
	})
	return id, err
}

// decryptFolders decrypts the folder names through the agent. The agent refuses a name that it does not know:
// another client can have created the folder after the last sync. One sync, then one more try.
func (w *writer) decryptFolders(folders []api.Folder) ([]string, error) {
	names, err := w.decryptAll(folders)
	if err != nil && strings.Contains(err.Error(), "does not know this value") {
		if serr := w.ag.Sync(); serr != nil {
			return nil, serr
		}
		names, err = w.decryptAll(folders)
	}
	return names, err
}

func (w *writer) decryptAll(folders []api.Folder) ([]string, error) {
	names := make([]string, len(folders))
	for i, f := range folders {
		n, err := w.ag.Decrypt(f.Name, DecryptOptions{})
		if err != nil {
			return nil, err
		}
		names[i] = n
	}
	return names, nil
}

// newLogin is the input of add and generate. All values are plaintext.
type newLogin struct {
	Name     string
	User     *string
	Password *string
	Notes    *string
	URIs     uriInputs
	Folder   *string
}

// create encrypts the entry, resolves the folder, adds the cipher and syncs, in the order of rbw.
func (w *writer) create(ctx context.Context, n newLogin) error {
	name, err := w.ag.Encrypt(n.Name, "")
	if err != nil {
		return err
	}
	user, err := encryptOpt(w.ag, n.User)
	if err != nil {
		return err
	}
	password, err := encryptOpt(w.ag, n.Password)
	if err != nil {
		return err
	}
	notes, err := encryptOpt(w.ag, n.Notes)
	if err != nil {
		return err
	}
	uris, err := w.encryptURIs(n.URIs)
	if err != nil {
		return err
	}
	var folderID *string
	if n.Folder != nil {
		id, err := w.folderID(ctx, *n.Folder)
		if err != nil {
			return err
		}
		folderID = &id
	}
	cw := api.CipherWrite{Type: db.TypeLogin, Name: name, Notes: notes, FolderID: folderID,
		Login: &db.Login{Username: user, Password: password, URIs: uris}}
	if err := w.call(ctx, func(access string) error { return w.api.AddCipher(ctx, access, cw) }); err != nil {
		return err
	}
	return w.ag.Sync()
}

// pushHistory puts the old password at the front of the history, as rbw does.
func pushHistory(history []db.HistoryEntry, old *string, now time.Time) []db.HistoryEntry {
	if old == nil {
		return history
	}
	out := make([]db.HistoryEntry, 0, len(history)+1)
	out = append(out, db.HistoryEntry{LastUsedDate: formatRFC3339(now), Password: *old})
	return append(out, history...)
}

// formatRFC3339 is humantime::format_rfc3339: UTC, no fraction when the nanoseconds are zero, else nine digits.
func formatRFC3339(t time.Time) string {
	t = t.UTC()
	if t.Nanosecond() == 0 {
		return t.Format("2006-01-02T15:04:05Z")
	}
	return t.Format("2006-01-02T15:04:05.000000000Z")
}

// EncryptForEntry encrypts with the key of an entry that the agent knows: its item key, or else the user or
// organization key. The item key never leaves the agent.
func (a *Agent) EncryptForEntry(plaintext, entryID string) (string, error) {
	resp, err := a.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: plaintext, EntryID: entryID})
	if err != nil {
		return "", err
	}
	if resp.Err() != nil {
		return "", fmt.Errorf("failed to encrypt: %s", resp.Error)
	}
	if resp.Type != ipc.RespEncrypt {
		return "", fmt.Errorf("unexpected message: %s", resp.Type)
	}
	return resp.Cipherstring, nil
}

// findTarget is find_entry of rbw with the context text of edit and remove.
func (w *writeSession) findTarget(ctx context.Context, o FindOptions) (*db.Entry, error) {
	needle := match.ParseNeedle(o.Needle)
	var user, folder *string
	if o.HasUser {
		user = &o.User
	}
	if o.HasFolder {
		folder = &o.Folder
	}
	entry, err := findEntry(ctx, w.env, w.db, needle, user, folder, o.IgnoreCase)
	if err != nil {
		return nil, notFoundError(user, needle, err)
	}
	return entry, nil
}
