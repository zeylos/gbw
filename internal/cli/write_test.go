package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/api"
	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/ipc"
)

type fakeAgent struct {
	known     map[string]string // cipherstring to plaintext that Decrypt accepts
	synced    int
	syncLearn map[string]string // added to known by Sync
	encrypted []string
	forEntry  map[string]string // plaintext to entry id
}

func (f *fakeAgent) Encrypt(p, org string) (string, error) {
	f.encrypted = append(f.encrypted, p)
	return "enc(" + p + ")", nil
}

func (f *fakeAgent) EncryptForEntry(p, id string) (string, error) {
	if f.forEntry == nil {
		f.forEntry = map[string]string{}
	}
	f.forEntry[p] = id
	return "enc[" + id + "](" + p + ")", nil
}

func (f *fakeAgent) Decrypt(cs string, _ DecryptOptions) (string, error) {
	if p, ok := f.known[cs]; ok {
		return p, nil
	}
	return "", errors.New("failed to decrypt: failed to decrypt encrypted secret: the agent does not know this value")
}

func (f *fakeAgent) Sync() error {
	f.synced++
	for k, v := range f.syncLearn {
		f.known[k] = v
	}
	return nil
}

type fakeAPI struct {
	folders   []api.Folder
	created   []string
	added     []api.CipherWrite
	edited    map[string]api.CipherWrite
	removed   []string
	trashed   []string
	unauth    int // number of calls that fail with ErrRequestUnauthorized before success
	refreshed string
	failWith  error
	tokens    []string
}

func (f *fakeAPI) gate(access string) error {
	f.tokens = append(f.tokens, access)
	if f.unauth > 0 && access != f.refreshed {
		f.unauth--
		return api.ErrRequestUnauthorized
	}
	return f.failWith
}

func (f *fakeAPI) Folders(_ context.Context, access string) ([]api.Folder, error) {
	return f.folders, f.gate(access)
}

func (f *fakeAPI) CreateFolder(_ context.Context, access, name string) (string, error) {
	f.created = append(f.created, name)
	return "new-folder", f.gate(access)
}

func (f *fakeAPI) AddCipher(_ context.Context, access string, w api.CipherWrite) error {
	f.added = append(f.added, w)
	return f.gate(access)
}

func (f *fakeAPI) EditCipher(_ context.Context, access, id string, w api.CipherWrite) error {
	if f.edited == nil {
		f.edited = map[string]api.CipherWrite{}
	}
	f.edited[id] = w
	return f.gate(access)
}

func (f *fakeAPI) RemoveCipher(_ context.Context, access, id string) error {
	f.removed = append(f.removed, id)
	return f.gate(access)
}

func (f *fakeAPI) TrashCipher(_ context.Context, access, id string) error {
	f.trashed = append(f.trashed, id)
	return f.gate(access)
}

func (f *fakeAPI) WithRefresh(_ context.Context, access, refresh string, fn func(string) error) (string, error) {
	err := fn(access)
	if !errors.Is(err, api.ErrRequestUnauthorized) {
		return "", err
	}
	f.refreshed = "fresh-token"
	return f.refreshed, fn(f.refreshed)
}

func newTestWriter(ag *fakeAgent, fa *fakeAPI) (*writer, *[]string) {
	var stored []string
	return &writer{ag: ag, api: fa, access: "old-token", refresh: "r",
		store: func(t string) error { stored = append(stored, t); return nil }}, &stored
}

func str(s string) *string { return &s }

func TestFolderIDLastMatchWins(t *testing.T) {
	ag := &fakeAgent{known: map[string]string{"f1": "work", "f2": "play", "f3": "work"}}
	fa := &fakeAPI{folders: []api.Folder{{ID: "id1", Name: "f1"}, {ID: "id2", Name: "f2"}, {ID: "id3", Name: "f3"}}}
	w, _ := newTestWriter(ag, fa)
	id, err := w.folderID(context.Background(), "work")
	if err != nil || id != "id3" || len(fa.created) != 0 {
		t.Fatalf("%q %v %v", id, err, fa.created)
	}
}

func TestFolderIDCreatesMissingFolder(t *testing.T) {
	ag := &fakeAgent{known: map[string]string{"f1": "work"}}
	fa := &fakeAPI{folders: []api.Folder{{ID: "id1", Name: "f1"}}}
	w, _ := newTestWriter(ag, fa)
	id, err := w.folderID(context.Background(), "Work")
	if err != nil || id != "new-folder" {
		t.Fatalf("%q %v", id, err)
	}
	if len(fa.created) != 1 || fa.created[0] != "enc(Work)" {
		t.Fatalf("the folder name must go encrypted: %v", fa.created)
	}
}

func TestFolderIDSyncsOnceForUnknownFolder(t *testing.T) {
	ag := &fakeAgent{known: map[string]string{}, syncLearn: map[string]string{"f1": "other-client"}}
	fa := &fakeAPI{folders: []api.Folder{{ID: "id1", Name: "f1"}}}
	w, _ := newTestWriter(ag, fa)
	id, err := w.folderID(context.Background(), "other-client")
	if err != nil || id != "id1" || ag.synced != 1 {
		t.Fatalf("%q %v synced=%d", id, err, ag.synced)
	}
}

func TestFolderIDStillUnknownAfterSyncFails(t *testing.T) {
	ag := &fakeAgent{known: map[string]string{}}
	fa := &fakeAPI{folders: []api.Folder{{ID: "id1", Name: "f1"}}}
	w, _ := newTestWriter(ag, fa)
	_, err := w.folderID(context.Background(), "x")
	if err == nil || ag.synced != 1 || len(fa.created) != 0 {
		t.Fatalf("%v synced=%d created=%v", err, ag.synced, fa.created)
	}
}

func TestCallStoresRefreshedToken(t *testing.T) {
	ag := &fakeAgent{}
	fa := &fakeAPI{unauth: 1}
	w, stored := newTestWriter(ag, fa)
	if err := w.call(context.Background(), func(a string) error { return fa.RemoveCipher(nil, a, "x") }); err != nil {
		t.Fatal(err)
	}
	if len(*stored) != 1 || (*stored)[0] != "fresh-token" || w.access != "fresh-token" {
		t.Fatalf("stored %v access %q", *stored, w.access)
	}
	if got := strings.Join(fa.tokens, ","); got != "old-token,fresh-token" {
		t.Fatalf("tokens used: %s", got)
	}
}

func TestCallStoresTokenAlsoWhenSecondCallFails(t *testing.T) {
	fa := &fakeAPI{unauth: 1}
	w, stored := newTestWriter(&fakeAgent{}, fa)
	fa.failWith = &api.ErrRequestFailed{Status: 500}
	err := w.call(context.Background(), func(a string) error { return fa.gate(a) })
	if err == nil || err.Error() != "api request returned error: 500" {
		t.Fatalf("%v", err)
	}
	if len(*stored) != 1 {
		t.Fatalf("a refreshed token must be kept: %v", *stored)
	}
}

func TestCallDoesNotStoreWithoutRefresh(t *testing.T) {
	w, stored := newTestWriter(&fakeAgent{}, &fakeAPI{})
	if err := w.call(context.Background(), func(string) error { return nil }); err != nil || len(*stored) != 0 {
		t.Fatalf("%v %v", err, *stored)
	}
}

func TestAPIErrorTexts(t *testing.T) {
	for _, c := range []struct {
		in   error
		want string
	}{
		{&api.ErrRequestFailed{Status: 422}, "api request returned error: 422"},
		{api.ErrRequestUnauthorized, "api request unauthorized"},
		{errors.New("other"), "other"},
	} {
		if got := apiError(c.in).Error(); got != c.want {
			t.Errorf("%v: %q, want %q", c.in, got, c.want)
		}
	}
	if apiError(nil) != nil {
		t.Fatal("nil must stay nil")
	}
}

func TestStoreAccessTokenKeepsTheRestOfTheDB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.json")
	old := "old"
	refresh := "refresh"
	d := db.New()
	d.AccessToken, d.RefreshToken, d.MAC = &old, &refresh, "bWFj"
	d.Entries = []db.Entry{{ID: "e1", Name: "2.n", Type: db.TypeSecureNote}}
	if err := d.Save(path); err != nil {
		t.Fatal(err)
	}
	if err := storeAccessToken(context.Background(), path, "new"); err != nil {
		t.Fatal(err)
	}
	got, err := db.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if *got.AccessToken != "new" || *got.RefreshToken != "refresh" || got.MAC != "bWFj" || len(got.Entries) != 1 {
		t.Fatalf("%+v", got)
	}
}

func TestFormatRFC3339(t *testing.T) {
	whole := time.Date(2026, 12, 10, 8, 9, 10, 0, time.UTC)
	if got := formatRFC3339(whole); got != "2026-12-10T08:09:10Z" {
		t.Fatal(got)
	}
	frac := whole.Add(123456789)
	if got := formatRFC3339(frac.In(time.FixedZone("x", 3600))); got != "2026-12-10T08:09:10.123456789Z" {
		t.Fatal(got)
	}
}

func TestPushHistory(t *testing.T) {
	old := []db.HistoryEntry{{LastUsedDate: "d1", Password: "p1"}}
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	got := pushHistory(old, str("p0"), now)
	if len(got) != 2 || got[0].Password != "p0" || got[0].LastUsedDate != "2026-01-02T03:04:05Z" || got[1] != old[0] {
		t.Fatalf("%+v", got)
	}
	if len(old) != 1 {
		t.Fatal("the entry history was changed")
	}
	if got := pushHistory(old, nil, now); len(got) != 1 {
		t.Fatal("no old password, no history entry")
	}
}

func withStdin(t *testing.T, text string) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stdin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	old := os.Stdin
	os.Stdin = f
	t.Cleanup(func() { os.Stdin = old; f.Close() })
}

func loginEntry() *db.Entry {
	return &db.Entry{ID: "e1", Type: db.TypeLogin, Name: "2.name", FolderID: str("fo"), OrgID: str("org"), Key: str("2.key"),
		Notes: str("2.notes"), Fields: []db.Field{{Name: str("2.fn")}},
		History: []db.HistoryEntry{{LastUsedDate: "d", Password: "2.oldest"}},
		Login:   &db.Login{Username: str("2.user"), Password: str("2.pw"), TOTP: str("2.totp"), URIs: []db.URI{{URI: str("2.uri")}}}}
}

func TestEditedLoginKeepsTheOtherFields(t *testing.T) {
	ag := &fakeAgent{known: map[string]string{"2.pw": "old-pw", "2.notes": "old notes"}}
	w, _ := newTestWriter(ag, &fakeAPI{})
	withStdin(t, "new-pw\nnew notes\n")
	entry := loginEntry()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	cw, err := w.editedEntry(context.Background(), entry, now)
	if err != nil {
		t.Fatal(err)
	}
	if *cw.Login.Password != "enc[e1](new-pw)" || *cw.Notes != "enc[e1](new notes)" {
		t.Fatalf("new values must use the key of the entry: %q %q", *cw.Login.Password, *cw.Notes)
	}
	l := cw.Login
	if *l.Username != "2.user" || *l.TOTP != "2.totp" || len(l.URIs) != 1 || *l.URIs[0].URI != "2.uri" {
		t.Fatalf("login fields changed: %+v", l)
	}
	if cw.Name != "2.name" || *cw.FolderID != "fo" || *cw.OrgID != "org" || *cw.Key != "2.key" || len(cw.Fields) != 1 {
		t.Fatalf("%+v", cw)
	}
	if len(cw.History) != 2 || cw.History[0].Password != "2.pw" || cw.History[1].Password != "2.oldest" {
		t.Fatalf("the old password must lead the history, as stored: %+v", cw.History)
	}
	if *entry.Login.Password != "2.pw" {
		t.Fatal("the db entry was changed")
	}
}

func TestEditedLoginEmptyInputRemovesPasswordAndNotes(t *testing.T) {
	ag := &fakeAgent{known: map[string]string{"2.pw": "old-pw", "2.notes": "old notes"}}
	w, _ := newTestWriter(ag, &fakeAPI{})
	withStdin(t, "")
	cw, err := w.editedEntry(context.Background(), loginEntry(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if cw.Login.Password != nil || cw.Notes != nil || len(cw.History) != 2 {
		t.Fatalf("%+v", cw)
	}
}

func TestEditedLoginStopsOnFailedDecrypt(t *testing.T) {
	w, _ := newTestWriter(&fakeAgent{known: map[string]string{}}, &fakeAPI{})
	withStdin(t, "x\n")
	if _, err := w.editedEntry(context.Background(), loginEntry(), time.Now()); err == nil {
		t.Fatal("a failed decrypt must stop the edit")
	}
}

func TestEditedNoteUsesNotesOnly(t *testing.T) {
	ag := &fakeAgent{known: map[string]string{"2.notes": "old"}}
	w, _ := newTestWriter(ag, &fakeAPI{})
	withStdin(t, "line one\n# dropped\nline two\n")
	entry := &db.Entry{ID: "n1", Type: db.TypeSecureNote, Name: "2.name", Notes: str("2.notes"), History: []db.HistoryEntry{{Password: "h"}}}
	cw, err := w.editedEntry(context.Background(), entry, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if *cw.Notes != "enc[n1](line one\nline two)" || cw.Login != nil || len(cw.History) != 1 {
		t.Fatalf("%+v", cw)
	}
}

func TestEditRefusesOtherTypes(t *testing.T) {
	for _, typ := range []string{db.TypeCard, db.TypeIdentity, db.TypeSSHKey} {
		w, _ := newTestWriter(&fakeAgent{}, &fakeAPI{})
		_, err := w.editedEntry(context.Background(), &db.Entry{ID: "x", Type: typ}, time.Now())
		if err == nil || err.Error() != "modifications are only supported for login and note entries" {
			t.Fatalf("%s: %v", typ, err)
		}
	}
}

func TestCreateOrderAndBody(t *testing.T) {
	ag := &fakeAgent{known: map[string]string{"f": "work"}}
	fa := &fakeAPI{folders: []api.Folder{{ID: "fid", Name: "f"}}}
	w, _ := newTestWriter(ag, fa)
	user, pw, notes := "u", "p", "n"
	err := w.create(context.Background(), newLogin{Name: "name", User: &user, Password: &pw, Notes: &notes,
		URIs: uriInputs{"https://a", "https://b"}, Folder: str("work")})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ag.encrypted, ","); got != "name,u,p,n,https://a,https://b" {
		t.Fatalf("encrypt order: %s", got)
	}
	if len(fa.added) != 1 || ag.synced != 1 {
		t.Fatalf("added %d synced %d", len(fa.added), ag.synced)
	}
	cw := fa.added[0]
	if cw.Type != db.TypeLogin || cw.Name != "enc(name)" || *cw.FolderID != "fid" || *cw.Notes != "enc(n)" ||
		*cw.Login.Username != "enc(u)" || *cw.Login.Password != "enc(p)" || len(cw.Login.URIs) != 2 || cw.Key != nil {
		t.Fatalf("%+v", cw)
	}
}

func TestCreateWithoutOptionalValues(t *testing.T) {
	ag := &fakeAgent{}
	fa := &fakeAPI{}
	w, _ := newTestWriter(ag, fa)
	if err := w.create(context.Background(), newLogin{Name: "only"}); err != nil {
		t.Fatal(err)
	}
	cw := fa.added[0]
	if cw.Login.Username != nil || cw.Login.Password != nil || cw.Notes != nil || cw.FolderID != nil || len(cw.Login.URIs) != 0 {
		t.Fatalf("%+v", cw)
	}
}

func TestCreateDoesNotSyncAfterFailure(t *testing.T) {
	ag := &fakeAgent{}
	fa := &fakeAPI{failWith: &api.ErrRequestFailed{Status: 400}}
	w, _ := newTestWriter(ag, fa)
	err := w.create(context.Background(), newLogin{Name: "x"})
	if err == nil || err.Error() != "api request returned error: 400" || ag.synced != 0 {
		t.Fatalf("%v synced=%d", err, ag.synced)
	}
}

type fakeCache struct {
	untrusted  bool
	unverified bool
	endsOnSync bool
	syncs      int
	statusErr  error
}

func (f *fakeCache) Status() (ipc.StatusInfo, error) {
	return ipc.StatusInfo{Untrusted: f.untrusted, Offline: f.untrusted && !f.unverified, Unverified: f.unverified}, f.statusErr
}

func (f *fakeCache) Sync() error {
	f.syncs++
	if f.endsOnSync {
		f.untrusted, f.unverified = false, false
	}
	return nil
}

func TestRequireVerifiedCacheTrustedDoesNotSync(t *testing.T) {
	f := &fakeCache{}
	if err := requireVerifiedCache(f); err != nil || f.syncs != 0 {
		t.Fatalf("err=%v syncs=%d", err, f.syncs)
	}
}

func TestRequireVerifiedCacheSyncEndsUntrusted(t *testing.T) {
	f := &fakeCache{untrusted: true, endsOnSync: true}
	if err := requireVerifiedCache(f); err != nil || f.syncs != 1 {
		t.Fatalf("err=%v syncs=%d", err, f.syncs)
	}
}

func TestRequireVerifiedCacheRefusesInOfflineMode(t *testing.T) {
	f := &fakeCache{untrusted: true}
	err := requireVerifiedCache(f)
	if !errors.Is(err, errOfflineMode) || f.syncs != 1 {
		t.Fatalf("err=%v syncs=%d", err, f.syncs)
	}
	if !strings.Contains(err.Error(), "offline mode") || !strings.Contains(err.Error(), "gbw sync") {
		t.Fatal(err)
	}
}

func TestRequireVerifiedCacheRefusesUnverifiedCache(t *testing.T) {
	f := &fakeCache{untrusted: true, unverified: true}
	err := requireVerifiedCache(f)
	if !errors.Is(err, errUnverifiedCache) || f.syncs != 1 {
		t.Fatalf("err=%v syncs=%d", err, f.syncs)
	}
	if !strings.Contains(err.Error(), "not verified") || !strings.Contains(err.Error(), "gbw sync") {
		t.Fatal(err)
	}
}

func TestRequireVerifiedCacheStatusError(t *testing.T) {
	if err := requireVerifiedCache(&fakeCache{statusErr: errors.New("boom")}); err == nil {
		t.Fatal("no error")
	}
}
