package login_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/zeylos/gbw/internal/api"
	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/keys"
	"github.com/zeylos/gbw/internal/locked"
	"github.com/zeylos/gbw/internal/login"
	"github.com/zeylos/gbw/internal/passkey"
	"github.com/zeylos/gbw/internal/testutil/seed"
)

const (
	pkOrigin = "https://vault.example.com"
	pkRPID   = "vault.example.com"
	pkEmail  = "Alice@Example.com"
)

// pkVault holds the material of one account for the passkey tests.
type pkVault struct {
	user     seed.Key
	der      []byte
	pub      *rsa.PublicKey
	protPriv string
	protOrg  string
	prfRaw   []byte
	cred     []byte
	option   db.PRFOption
}

func newPKVault(t testing.TB) *pkVault {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "keys", "testdata", "rsa2048.pem"))
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(raw)
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	v := &pkVault{der: blk.Bytes, pub: &k.(*rsa.PrivateKey).PublicKey, prfRaw: make([]byte, 32), cred: make([]byte, 20)}
	rand.Read(v.prfRaw)
	rand.Read(v.cred)
	if v.user, err = seed.NewKey(); err != nil {
		t.Fatal(err)
	}
	if v.protPriv, err = seed.EncryptBytes(v.user, v.der); err != nil {
		t.Fatal(err)
	}
	org, _ := seed.NewKey()
	if v.protOrg, err = seed.EncryptRSA(v.pub, org.Bytes()); err != nil {
		t.Fatal(err)
	}
	prfBuf, _ := locked.FromBytes(bytes.Clone(v.prfRaw))
	defer prfBuf.Destroy()
	// The PRF key set: the private key under the key that the PRF output gives, the user key under RSA.
	pk := prfSeedKey(t, v.prfRaw)
	encPriv, err := seed.EncryptBytes(pk, v.der)
	if err != nil {
		t.Fatal(err)
	}
	encUser, err := seed.EncryptRSA(v.pub, v.user.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	v.option = db.PRFOption{CredentialID: base64.RawURLEncoding.EncodeToString(v.cred), EncryptedPrivateKey: encPriv, EncryptedUserKey: encUser}
	return v
}

func prfSeedKey(t testing.TB, prf []byte) seed.Key {
	t.Helper()
	enc, mac := hkdf32(prf, "enc"), hkdf32(prf, "mac")
	k, err := seed.KeyFromBytes(append(enc, mac...))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (v *pkVault) userKeys(t testing.TB) keys.Keys {
	t.Helper()
	b, err := locked.FromBytes(v.user.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	k, err := keys.NewKeys(b)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (v *pkVault) vault(t testing.TB) *keys.Vault {
	t.Helper()
	vt, err := keys.NewVault(v.userKeys(t), v.protPriv, map[string]string{"org1": v.protOrg})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(vt.Destroy)
	return vt
}

// pkAPI is a login.API with one canned sync result.
type pkAPI struct {
	res   *api.SyncResult
	err   error
	calls int
}

func (*pkAPI) Prelogin(context.Context, string) (*db.KDF, error) { return nil, errors.New("no") }
func (*pkAPI) LoginPassword(context.Context, string, *locked.Buffer, *api.TwoFactor) (*api.Tokens, error) {
	return nil, errors.New("no")
}
func (*pkAPI) LoginSSO(context.Context, string, string, string, string, *api.TwoFactor) (*api.Tokens, error) {
	return nil, errors.New("no")
}
func (*pkAPI) SendEmailLogin(context.Context, string, string) error { return errors.New("no") }
func (*pkAPI) Register(context.Context, string, api.APIKey) error   { return errors.New("no") }
func (a *pkAPI) Sync(context.Context, string) (*api.SyncResult, error) {
	a.calls++
	return a.res, a.err
}
func (a *pkAPI) WithRefresh(_ context.Context, access, _ string, fn func(string) error) (string, error) {
	return "", fn(access)
}

func pkDeps(a login.API, email string) login.Deps {
	c := config.Default()
	c.UnlockMethodRaw = config.UnlockPasskey
	c.Email = &email
	return login.Deps{API: a, Config: c}
}

func pkStore(v *pkVault) *db.DB {
	d := db.New()
	d.AccessToken, d.RefreshToken = sp("at"), sp("rt")
	d.UnlockMethod, d.RPID = db.UnlockMethodPasskey, pkRPID
	d.PRFOptions = []db.PRFOption{v.option}
	return d
}

func pkSync(v *pkVault) *api.SyncResult {
	return &api.SyncResult{
		Key:   "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		Email: strings.ToLower(pkEmail), PrivateKey: v.protPriv, OrgKeys: map[string]string{"org1": v.protOrg},
		PRFOptions: []db.PRFOption{v.option},
		Entries:    []db.Entry{{ID: "e1", Name: "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", Type: db.TypeSecureNote}},
	}
}

func pkOption(n int) db.PRFOption {
	return db.PRFOption{CredentialID: base64.RawURLEncoding.EncodeToString([]byte{byte(n), 9}),
		EncryptedPrivateKey: "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", EncryptedUserKey: "4.AAAA"}
}

func TestPasskeyFirstSyncKeepsMasterPasswordMaterialOut(t *testing.T) {
	v := newPKVault(t)
	a := &pkAPI{res: pkSync(v)}
	a.res.PRFOptions = []db.PRFOption{pkOption(1)}
	store := pkStore(v)
	if _, err := login.Sync(t.Context(), pkDeps(a, pkEmail), store, nil); err != nil {
		t.Fatal(err)
	}
	if store.ProtectedKey != nil || store.KDF != nil {
		t.Fatalf("master password data in the db: %v %v", store.ProtectedKey, store.KDF)
	}
	if store.ProtectedPrivateKey == nil || *store.ProtectedPrivateKey != v.protPriv || len(store.ProtectedOrgKeys) != 1 || len(store.Entries) != 1 {
		t.Fatalf("%+v", store)
	}
	if len(store.PRFOptions) != 1 || store.PRFOptions[0] != v.option {
		t.Fatal("a sync without a live vault must not change the PRF options")
	}
}

func TestPasskeyLockedSyncKeepsKeyMaterial(t *testing.T) {
	v := newPKVault(t)
	a := &pkAPI{res: pkSync(v)}
	store := pkStore(v)
	if _, err := login.Sync(t.Context(), pkDeps(a, pkEmail), store, nil); err != nil {
		t.Fatal(err)
	}
	a.res.PrivateKey = "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	a.res.PRFOptions = nil
	if _, err := login.Sync(t.Context(), pkDeps(a, pkEmail), store, nil); err != nil {
		t.Fatal(err)
	}
	if *store.ProtectedPrivateKey != v.protPriv || len(store.PRFOptions) != 1 || store.MAC != "" {
		t.Fatalf("%+v", store)
	}
}

func TestPasskeyLiveSyncMergesOptions(t *testing.T) {
	v := newPKVault(t)
	vt := v.vault(t)
	a := &pkAPI{res: pkSync(v)}
	store := pkStore(v)
	if _, err := login.Sync(t.Context(), pkDeps(a, pkEmail), store, nil); err != nil {
		t.Fatal(err)
	}
	changed := v.option
	changed.EncryptedUserKey = "4.BBBB"
	bad := pkOption(2)
	bad.EncryptedUserKey = "3.AAAA"
	a.res.PRFOptions = []db.PRFOption{changed, pkOption(1), bad}
	warnings, err := login.Sync(t.Context(), pkDeps(a, pkEmail), store, vt)
	if err != nil {
		t.Fatal(err)
	}
	if len(store.PRFOptions) != 2 || store.PRFOptions[0] != v.option || store.PRFOptions[1] != pkOption(1) {
		t.Fatalf("%+v", store.PRFOptions)
	}
	if len(warnings) < 2 {
		t.Fatalf("warnings %v", warnings)
	}
	if store.ProtectedKey != nil || store.KDF != nil {
		t.Fatal("master password data in the db")
	}
	if err := store.Verify(vt); err != nil {
		t.Fatalf("the MAC must cover the new options: %v", err)
	}
	// An option change after the seal breaks the MAC.
	store.PRFOptions = append(store.PRFOptions, pkOption(3))
	if err := store.Verify(vt); !errors.Is(err, db.ErrBadMAC) {
		t.Fatalf("%v", err)
	}
}

func TestPasskeyLiveSyncKnownIDWithPaddingKeepsStoredKeySet(t *testing.T) {
	v := newPKVault(t)
	vt := v.vault(t)
	a := &pkAPI{res: pkSync(v)}
	store := pkStore(v)
	padded := v.option
	padded.CredentialID += "="
	padded.EncryptedUserKey = "4.BBBB"
	a.res.PRFOptions = []db.PRFOption{padded}
	warnings, err := login.Sync(t.Context(), pkDeps(a, pkEmail), store, vt)
	if err != nil {
		t.Fatal(err)
	}
	if len(store.PRFOptions) != 1 || store.PRFOptions[0] != v.option {
		t.Fatalf("the stored key set did not stay: %+v", store.PRFOptions)
	}
	if len(warnings) == 0 {
		t.Fatal("no warning for a changed key set")
	}
}

func TestPasskeyLiveSyncKeepsStoredOptionBeforeNewOnes(t *testing.T) {
	v := newPKVault(t)
	vt := v.vault(t)
	a := &pkAPI{res: pkSync(v)}
	a.res.PRFOptions = nil
	for i := 1; i <= db.MaxPRFOptions; i++ {
		a.res.PRFOptions = append(a.res.PRFOptions, pkOption(i))
	}
	a.res.PRFOptions = append(a.res.PRFOptions, v.option)
	store := pkStore(v)
	if _, err := login.Sync(t.Context(), pkDeps(a, pkEmail), store, vt); err != nil {
		t.Fatal(err)
	}
	if len(store.PRFOptions) != db.MaxPRFOptions || store.PRFOptions[0] != v.option {
		t.Fatalf("the stored option must come first: %d options", len(store.PRFOptions))
	}
}

func TestPasskeyAuthoritativeSyncDropsStoredKeySets(t *testing.T) {
	v := newPKVault(t)
	vt := v.vault(t)
	a := &pkAPI{res: pkSync(v)}
	store := pkStore(v)
	store.PRFOptions[0].EncryptedUserKey = "4.BBBB"
	if _, err := login.SyncAuthoritative(t.Context(), pkDeps(a, pkEmail), store, vt); err != nil {
		t.Fatal(err)
	}
	if len(store.PRFOptions) != 1 || store.PRFOptions[0] != v.option {
		t.Fatalf("a key set of the unverified db stayed: %+v", store.PRFOptions)
	}
}

func TestPasskeyLiveSyncCapsOptions(t *testing.T) {
	v := newPKVault(t)
	vt := v.vault(t)
	a := &pkAPI{res: pkSync(v)}
	a.res.PRFOptions = nil
	for i := 0; i < 30; i++ {
		a.res.PRFOptions = append(a.res.PRFOptions, pkOption(i))
	}
	store := pkStore(v)
	if _, err := login.Sync(t.Context(), pkDeps(a, pkEmail), store, vt); err != nil {
		t.Fatal(err)
	}
	if len(store.PRFOptions) != db.MaxPRFOptions {
		t.Fatalf("%d options", len(store.PRFOptions))
	}
}

func TestPasskeyVerifiedSyncWithNoOptionIsAnError(t *testing.T) {
	v := newPKVault(t)
	vt := v.vault(t)
	a := &pkAPI{res: pkSync(v)}
	a.res.PRFOptions = nil
	store := pkStore(v)
	before, _ := json.Marshal(store)
	if _, err := login.Sync(t.Context(), pkDeps(a, pkEmail), store, vt); !errors.Is(err, login.ErrNoPRFOptions) {
		t.Fatalf("%v", err)
	}
	if after, _ := json.Marshal(store); !bytes.Equal(before, after) {
		t.Fatal("the store changed")
	}
	a.res.PRFOptions = []db.PRFOption{{CredentialID: "!"}}
	if _, err := login.SyncAuthoritative(t.Context(), pkDeps(a, pkEmail), store, vt); !errors.Is(err, login.ErrNoPRFOptions) {
		t.Fatalf("authoritative: %v", err)
	}
}

func TestPasskeyKeyChangeDetected(t *testing.T) {
	v := newPKVault(t)
	vt := v.vault(t)
	other, _ := seed.NewKey()
	newPriv, _ := seed.EncryptBytes(other, v.der)
	for _, authoritative := range []bool{false, true} {
		a := &pkAPI{res: pkSync(v)}
		store := pkStore(v)
		if _, err := login.Sync(t.Context(), pkDeps(a, pkEmail), store, nil); err != nil {
			t.Fatal(err)
		}
		before, _ := json.Marshal(store)
		a.res.PrivateKey = newPriv
		var err error
		if authoritative {
			_, err = login.SyncAuthoritative(t.Context(), pkDeps(a, pkEmail), store, vt)
		} else {
			_, err = login.Sync(t.Context(), pkDeps(a, pkEmail), store, vt)
		}
		if !errors.Is(err, login.ErrAccountKeyChanged) || !errors.Is(err, login.ErrBadServerKeys) {
			t.Fatalf("authoritative=%v: %v", authoritative, err)
		}
		if after, _ := json.Marshal(store); !bytes.Equal(before, after) {
			t.Fatal("the store changed")
		}
	}
}

func TestPasskeyAuthoritativeSyncWritesNoProtectedKey(t *testing.T) {
	v := newPKVault(t)
	vt := v.vault(t)
	a := &pkAPI{res: pkSync(v)}
	store := pkStore(v)
	if _, err := login.Sync(t.Context(), pkDeps(a, pkEmail), store, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := login.SyncAuthoritative(t.Context(), pkDeps(a, pkEmail), store, vt); err != nil {
		t.Fatal(err)
	}
	if store.ProtectedKey != nil || store.KDF != nil || len(store.PRFOptions) != 1 {
		t.Fatalf("%+v", store)
	}
	if err := store.Verify(vt); err != nil {
		t.Fatal(err)
	}
}

func TestPasskeySyncEmailCheck(t *testing.T) {
	v := newPKVault(t)
	for name, c := range map[string]struct {
		sync, cfg string
		ok        bool
	}{
		"same":        {"alice@example.com", "alice@example.com", true},
		"other case":  {"ALICE@EXAMPLE.COM", "alice@example.com", true},
		"other mail":  {"bob@example.com", "alice@example.com", false},
		"no sync":     {"", "alice@example.com", false},
		"no config":   {"alice@example.com", "", false},
		"prefix only": {"alice@example.co", "alice@example.com", false},
	} {
		a := &pkAPI{res: pkSync(v)}
		a.res.Email = c.sync
		store := pkStore(v)
		before, _ := json.Marshal(store)
		_, err := login.Sync(t.Context(), pkDeps(a, c.cfg), store, nil)
		if c.ok != (err == nil) || (!c.ok && !errors.Is(err, login.ErrAccountMismatch)) {
			t.Errorf("%s: %v", name, err)
		}
		if !c.ok {
			if after, _ := json.Marshal(store); !bytes.Equal(before, after) {
				t.Errorf("%s: the store changed", name)
			}
		}
	}
	if login.CheckAccountEmail("A@b.c", "a@B.C") != nil {
		t.Fatal("CheckAccountEmail")
	}
}

func TestPasskeySyncModeMismatch(t *testing.T) {
	v := newPKVault(t)
	a := &pkAPI{res: pkSync(v)}
	pwDeps := pkDeps(a, pkEmail)
	pwDeps.Config.UnlockMethodRaw = config.UnlockPassword
	if _, err := login.Sync(t.Context(), pwDeps, pkStore(v), nil); !errors.Is(err, login.ErrUnlockModeMismatch) {
		t.Fatalf("passkey db, password config: %v", err)
	}
	d := pkStore(v)
	d.UnlockMethod, d.RPID, d.PRFOptions = "", "", nil
	if _, err := login.Sync(t.Context(), pkDeps(a, pkEmail), d, nil); !errors.Is(err, login.ErrUnlockModeMismatch) {
		t.Fatalf("password db, passkey config: %v", err)
	}
	if a.calls != 0 {
		t.Fatal("a mismatch must stop before the server call")
	}
}

func TestPasswordSyncStillNeedsKey(t *testing.T) {
	v := newPKVault(t)
	a := &pkAPI{res: pkSync(v)}
	a.res.Key = ""
	d := db.New()
	d.AccessToken, d.RefreshToken = sp("at"), sp("rt")
	deps := pkDeps(a, pkEmail)
	deps.Config.UnlockMethodRaw = config.UnlockPassword
	if _, err := login.Sync(t.Context(), deps, d, nil); !errors.Is(err, api.ErrBadResponse) {
		t.Fatalf("%v", err)
	}
	if d.ProtectedPrivateKey != nil || len(d.Entries) != 0 {
		t.Fatal("the db changed")
	}
}

type pkDevice struct {
	v      *pkVault
	calls  int
	prfRaw []byte
}

func (d *pkDevice) AssertPRF(_ context.Context, req passkey.PRFRequest) (passkey.PRFResult, error) {
	d.calls++
	h := sha256.Sum256([]byte(req.RPID))
	buf, err := locked.FromBytes(bytes.Clone(d.v.prfRaw))
	if err != nil {
		return passkey.PRFResult{}, err
	}
	r := passkey.PRFResult{CredentialID: d.v.cred, AuthenticatorData: append(h[:], 0x85, 0, 0, 0, 2), Signature: []byte("sig"), PRF: buf}
	if req.Login {
		r.UserHandle = []byte("handle")
	}
	return r, nil
}

var pkPort atomic.Uint32

func pkListener(t *testing.T) net.Listener {
	t.Helper()
	for i := 0; i < 20; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(19520+int(pkPort.Add(1)%20)))
		if err == nil {
			return ln
		}
	}
	t.Fatal("no free port")
	return nil
}

// TestPasskeyCanaryNoMasterPasswordMaterialOnDisk runs the whole passkey login and a sync against a server that
// returns the master password key, the KDF, and masterPasswordUnlock in every answer.
func TestPasskeyCanaryNoMasterPasswordMaterialOnDisk(t *testing.T) {
	v := newPKVault(t)
	const (
		markerKey  = "2.CANARYKEYCANARYKEY00==|CANARYCANARYCANARYCA==|CANARYMACCANARYMACCANARYMACCANARYMACCANARYMAC0="
		markerIter = "987654"
		markerSalt = "canary-salt-value"
	)
	mpUnlock := `"MasterPasswordUnlock":{"Kdf":{"KdfType":0,"Iterations":` + markerIter + `},"MasterKeyWrappedUserKey":"` + markerKey + `","Salt":"` + markerSalt + `"}`
	optionsJSON := `{"options":{"challenge":"` + base64.RawURLEncoding.EncodeToString(make([]byte, 32)) + `","rpId":"` + pkRPID + `","allowCredentials":[],"userVerification":"required","extensions":null},"token":"assertion-token"}`
	tokenJSON := `{"access_token":"ACCESS","refresh_token":"REFRESH","Key":"` + markerKey + `","Kdf":0,"KdfIterations":` + markerIter + `,"KdfMemory":64,"KdfParallelism":4,` +
		`"UserDecryptionOptions":{"HasMasterPassword":true,` + mpUnlock + `,"WebAuthnPrfOption":{"EncryptedPrivateKey":` + jsonStr(v.option.EncryptedPrivateKey) +
		`,"EncryptedUserKey":` + jsonStr(v.option.EncryptedUserKey) + `,"CredentialId":"` + v.option.CredentialID + `","Transports":[]}}}`
	syncJSON := `{"ciphers":[],"folders":[],"profile":{"Key":"` + markerKey + `","PrivateKey":` + jsonStr(v.protPriv) + `,"Email":"` + strings.ToLower(pkEmail) + `",` +
		`"KdfType":0,"KdfIterations":` + markerIter + `,"Organizations":[{"Id":"org1","Key":` + jsonStr(v.protOrg) + `}]},` +
		`"userDecryption":{"masterPasswordUnlock":{"kdf":{"kdfType":0,"iterations":` + markerIter + `},"masterKeyWrappedUserKey":"` + markerKey + `","salt":"` + markerSalt + `"},` +
		`"webAuthnPrfOptions":[{"encryptedPrivateKey":` + jsonStr(v.option.EncryptedPrivateKey) + `,"encryptedUserKey":` + jsonStr(v.option.EncryptedUserKey) +
		`,"credentialId":"` + v.option.CredentialID + `","transports":[]}]}}`

	mux := http.NewServeMux()
	mux.HandleFunc("/identity/accounts/webauthn/assertion-options", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, optionsJSON) })
	mux.HandleFunc("/identity/connect/token", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, tokenJSON) })
	mux.HandleFunc("/api/sync", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, syncJSON) })
	srv := httptest.NewUnstartedServer(mux)
	_ = srv.Listener.Close()
	srv.Listener = pkListener(t)
	srv.Start()
	t.Cleanup(srv.Close)
	client, err := api.New(api.Options{HTTP: srv.Client(), BaseURL: srv.URL + "/api", IdentityURL: srv.URL + "/identity", DeviceID: "dev", Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	dev := &pkDevice{v: v}
	sess, err := passkey.Login(t.Context(), passkey.Deps{API: client, Asserter: dev, Origin: pkOrigin}, pkEmail)
	if err != nil {
		t.Fatal(err)
	}
	store := passkey.NewDB(sess)
	deps := pkDeps(client, pkEmail)
	vault, _, err := login.EstablishPasskey(t.Context(), deps, store, sess.UserKey)
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Destroy()
	if _, err := login.Sync(t.Context(), deps, store, vault); err != nil {
		t.Fatal(err)
	}
	if _, err := login.SyncAuthoritative(t.Context(), deps, store, vault); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "db.json")
	if err := store.Save(path); err != nil {
		t.Fatal(err)
	}
	disk, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{markerKey, "CANARY", markerIter, markerSalt, "MasterKeyWrapped", "masterKeyWrapped", "iterations", "memory", "parallelism"} {
		if bytes.Contains(disk, []byte(bad)) {
			t.Errorf("the db file holds %q", bad)
		}
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(disk, &top); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"protected_key", "kdf"} {
		if raw, ok := top[k]; ok && string(raw) != "null" {
			t.Errorf("%s = %s", k, raw)
		}
	}
	loaded, err := db.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := loaded.Verify(vault); err != nil {
		t.Fatalf("the saved db does not verify: %v", err)
	}
	if loaded.NeedsLogin() || !loaded.Passkey() {
		t.Fatal("the saved db needs a login")
	}
	k2, err := passkey.Unlock(t.Context(), dev, loaded, pkOrigin)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := login.UnlockPasskey(loaded, k2)
	if err != nil {
		t.Fatal(err)
	}
	defer v2.Destroy()
	if err := loaded.Verify(v2); err != nil {
		t.Fatalf("the unlocked vault does not verify the db: %v", err)
	}
}

func jsonStr(s string) string { b, _ := json.Marshal(s); return string(b) }

func hkdf32(prf []byte, info string) []byte {
	b, _ := hkdfExpand(prf, info)
	return b
}
