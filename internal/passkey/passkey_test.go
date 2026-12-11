package passkey

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/api"
	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/twofactor"
)

func loginDeps(f *fixture) (Deps, *fakeAPI, *fakeDevice) {
	a := &fakeAPI{opts: goodOptions(), tok: &api.PasskeyTokens{AccessToken: "at", RefreshToken: "rt", PRFOption: &db.PRFOption{
		CredentialID: f.credB64, EncryptedPrivateKey: f.encPriv, EncryptedUserKey: f.encUser}}}
	d := &fakeDevice{f: f}
	return Deps{API: a, Asserter: d, Origin: testOrigin}, a, d
}

func TestLoginHappyPath(t *testing.T) {
	f := newFixture(t)
	deps, a, dev := loginDeps(f)
	s, err := Login(t.Context(), deps, "me@example.com")
	if err != nil {
		t.Fatal(err)
	}
	defer s.UserKey.Destroy()
	if s.AccessToken != "at" || s.RefreshToken != "rt" || s.RPID != testRPID || len(s.PRFOptions) != 1 || s.PRFOptions[0].CredentialID != f.credB64 {
		t.Fatalf("%+v", s)
	}
	if string(keyBytes(t, s.UserKey)) != string(f.userRaw) {
		t.Fatal("wrong user key")
	}
	if len(dev.reqs) != 1 || len(a.grants) != 1 {
		t.Fatalf("calls: %d %d", len(dev.reqs), len(a.grants))
	}
	r, g := dev.reqs[0], a.grants[0]
	wantCDJ := `{"type":"webauthn.get","challenge":"` + base64.RawURLEncoding.EncodeToString(make([]byte, 32)) +
		`","origin":"https://vault.example.com","crossOrigin":false}`
	if string(g.ClientDataJSON) != wantCDJ || r.ClientDataHash != sha256.Sum256([]byte(wantCDJ)) {
		t.Fatalf("client data %s", g.ClientDataJSON)
	}
	if r.RPID != testRPID || !r.Login || r.Email != "me@example.com" || len(r.AllowCredentials) != 0 || r.Salt != Salt() || r.Timeout != 60*time.Second {
		t.Fatalf("%+v", r)
	}
	if g.Token != "tok" || string(g.CredentialID) != string(f.credID) || string(g.UserHandle) != "user-handle-16by" || len(g.Signature) == 0 {
		t.Fatalf("%+v", g)
	}
	if dev.last.Len() != 0 {
		t.Fatal("the PRF buffer is not destroyed")
	}
}

func TestSessionDBHasNoMasterPasswordData(t *testing.T) {
	f := newFixture(t)
	deps, _, _ := loginDeps(f)
	s, err := Login(t.Context(), deps, "me@example.com")
	if err != nil {
		t.Fatal(err)
	}
	defer s.UserKey.Destroy()
	d := db.New()
	pk, kdf := "x", &db.KDF{Iterations: 1}
	d.ProtectedKey, d.KDF = &pk, kdf
	s.ApplyTo(d)
	if d.ProtectedKey != nil || d.KDF != nil || !d.Passkey() || d.RPID != testRPID || len(d.PRFOptions) != 1 || d.MAC != "" {
		t.Fatalf("%+v", d)
	}
	if d.NeedsLogin() {
		t.Fatal("the db needs a login")
	}
	if db2 := NewDB(s); !db2.Passkey() || db2.AccessToken == nil || *db2.AccessToken != "at" {
		t.Fatal("NewDB")
	}
}

func TestLoginRefusesBeforeDeviceIO(t *testing.T) {
	cases := []struct {
		name string
		mod  func(o *api.PasskeyOptions)
		want error
	}{
		{"other site", func(o *api.PasskeyOptions) { o.RPID = "evil.example.net" }, twofactor.ErrRPIDMismatch},
		{"suffix trick", func(o *api.PasskeyOptions) { o.RPID = "xvault.example.com" }, twofactor.ErrRPIDMismatch},
		{"child of origin", func(o *api.PasskeyOptions) { o.RPID = "a.vault.example.com" }, twofactor.ErrRPIDMismatch},
		{"public suffix", func(o *api.PasskeyOptions) { o.RPID = "com" }, twofactor.ErrRPIDMismatch},
		{"upper case", func(o *api.PasskeyOptions) { o.RPID = "VAULT.example.com" }, twofactor.ErrRPIDMismatch},
		{"appid", func(o *api.PasskeyOptions) { o.AppID = true }, twofactor.ErrAppIDMismatch},
		{"allow list", func(o *api.PasskeyOptions) { o.AllowCredentials = [][]byte{{1}} }, ErrInvalidOptions},
		{"short challenge", func(o *api.PasskeyOptions) { o.Challenge = make([]byte, 15) }, ErrInvalidOptions},
		{"long challenge", func(o *api.PasskeyOptions) { o.Challenge = make([]byte, 1025) }, ErrInvalidOptions},
	}
	for _, c := range cases {
		f := newFixture(t)
		deps, a, dev := loginDeps(f)
		c.mod(a.opts)
		if _, err := Login(t.Context(), deps, "e"); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
		if len(dev.reqs) != 0 || len(a.grants) != 0 {
			t.Errorf("%s: the device or the grant was called", c.name)
		}
	}
}

func TestLoginAcceptsParentDomainRPID(t *testing.T) {
	f := newFixture(t)
	deps, a, _ := loginDeps(f)
	deps.Origin = "https://vault.example.com"
	a.opts.RPID = "example.com"
	s, err := Login(t.Context(), deps, "e")
	if err != nil {
		t.Fatal(err)
	}
	s.UserKey.Destroy()
}

func TestLoginBadOrigin(t *testing.T) {
	f := newFixture(t)
	deps, _, dev := loginDeps(f)
	deps.Origin = "http://vault.example.com"
	if _, err := Login(t.Context(), deps, "e"); !errors.Is(err, twofactor.ErrInvalidOrigin) || len(dev.reqs) != 0 {
		t.Fatalf("%v", err)
	}
}

func TestLoginTimeoutCap(t *testing.T) {
	for in, want := range map[time.Duration]time.Duration{0: 60 * time.Second, time.Hour: 120 * time.Second, time.Millisecond: 10 * time.Second, 30 * time.Second: 30 * time.Second} {
		f := newFixture(t)
		deps, a, dev := loginDeps(f)
		a.opts.Timeout = in
		s, err := Login(t.Context(), deps, "e")
		if err != nil {
			t.Fatal(err)
		}
		s.UserKey.Destroy()
		if dev.reqs[0].Timeout != want {
			t.Errorf("%v: %v", in, dev.reqs[0].Timeout)
		}
	}
}

func TestLoginServerWithoutEndpoint(t *testing.T) {
	for _, code := range []int{400, 404, 405} {
		f := newFixture(t)
		deps, a, dev := loginDeps(f)
		a.opts, a.optsErr = nil, &api.ErrRequestFailed{Status: code}
		if _, err := Login(t.Context(), deps, "e"); !errors.Is(err, ErrServerNoPasskey) || len(dev.reqs) != 0 {
			t.Errorf("%d: %v", code, err)
		}
	}
	f := newFixture(t)
	deps, a, _ := loginDeps(f)
	a.opts, a.optsErr = nil, &api.ErrRequestFailed{Status: http.StatusInternalServerError}
	if _, err := Login(t.Context(), deps, "e"); errors.Is(err, ErrServerNoPasskey) {
		t.Fatalf("a 500 is not a missing endpoint: %v", err)
	}
}

func TestLoginPRFNotEnabled(t *testing.T) {
	f := newFixture(t)
	deps, a, _ := loginDeps(f)
	a.tok.PRFOption = nil
	_, err := Login(t.Context(), deps, "e")
	if !errors.Is(err, ErrPRFNotEnabled) || !strings.Contains(err.Error(), "Use for vault encryption") {
		t.Fatalf("%v", err)
	}
}

func TestLoginOptionOfAnotherCredential(t *testing.T) {
	f := newFixture(t)
	deps, a, _ := loginDeps(f)
	a.tok.PRFOption.CredentialID = base64.RawURLEncoding.EncodeToString([]byte("another"))
	if _, err := Login(t.Context(), deps, "e"); !errors.Is(err, ErrCredentialMismatch) {
		t.Fatalf("%v", err)
	}
}

func TestLoginHostileDeviceAnswers(t *testing.T) {
	cases := map[string]struct {
		mod  func(r *PRFResult)
		want error
	}{
		"no credential id": {func(r *PRFResult) { r.CredentialID = nil }, ErrBadAssertion},
		"huge credential":  {func(r *PRFResult) { r.CredentialID = make([]byte, 2000) }, ErrBadAssertion},
		"short auth data":  {func(r *PRFResult) { r.AuthenticatorData = r.AuthenticatorData[:36] }, ErrBadAssertion},
		"other rp":         {func(r *PRFResult) { r.AuthenticatorData = authData("evil.example", 0x85) }, ErrBadAssertion},
		"no UV":            {func(r *PRFResult) { r.AuthenticatorData = authData(testRPID, 0x81) }, ErrBadAssertion},
		"no UP":            {func(r *PRFResult) { r.AuthenticatorData = authData(testRPID, 0x84) }, ErrBadAssertion},
		"no signature":     {func(r *PRFResult) { r.Signature = nil }, ErrBadAssertion},
		"no user handle":   {func(r *PRFResult) { r.UserHandle = nil }, ErrBadAssertion},
		"long user handle": {func(r *PRFResult) { r.UserHandle = make([]byte, 65) }, ErrBadAssertion},
		"no PRF":           {func(r *PRFResult) { r.PRF = nil }, ErrNoPRF},
	}
	for name, c := range cases {
		f := newFixture(t)
		deps, a, dev := loginDeps(f)
		dev.mod = c.mod
		if _, err := Login(t.Context(), deps, "e"); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
		if len(a.grants) != 0 {
			t.Errorf("%s: the grant went out", name)
		}
	}
	f := newFixture(t)
	deps, _, dev := loginDeps(f)
	dev.prfOut = make([]byte, 31)
	if _, err := Login(t.Context(), deps, "e"); !errors.Is(err, ErrPRFLength) {
		t.Fatalf("%v", err)
	}
}

func TestLoginDeviceAndServerErrorsPass(t *testing.T) {
	f := newFixture(t)
	deps, _, dev := loginDeps(f)
	dev.err = errors.New("no key")
	if _, err := Login(t.Context(), deps, "e"); err != dev.err {
		t.Fatalf("%v", err)
	}
	deps, a, _ := loginDeps(f)
	a.tok, a.tokErr = nil, &api.ErrPasskeyRejected{}
	var rej *api.ErrPasskeyRejected
	if _, err := Login(t.Context(), deps, "e"); !errors.As(err, &rej) {
		t.Fatalf("%v", err)
	}
}

func TestLoginWrongSecretOrKeySet(t *testing.T) {
	f := newFixture(t)
	deps, _, dev := loginDeps(f)
	dev.prfOut = make([]byte, 32)
	if _, err := Login(t.Context(), deps, "e"); !errors.Is(err, ErrWrongPasskey) {
		t.Fatalf("%v", err)
	}
}

func unlockDB(f *fixture, more ...db.PRFOption) *db.DB {
	d := db.New()
	d.UnlockMethod, d.RPID = db.UnlockMethodPasskey, testRPID
	d.PRFOptions = append(more, f.option())
	return d
}

func TestUnlockHappyPath(t *testing.T) {
	f := newFixture(t)
	other := db.PRFOption{CredentialID: base64.RawURLEncoding.EncodeToString([]byte("other-credential")), EncryptedPrivateKey: "2.x", EncryptedUserKey: "4.x"}
	d := unlockDB(f, other)
	dev := &fakeDevice{f: f}
	k, err := Unlock(t.Context(), dev, d, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Destroy()
	if string(keyBytes(t, k)) != string(f.userRaw) {
		t.Fatal("wrong key")
	}
	r := dev.reqs[0]
	if r.Login || r.RPID != testRPID || len(r.AllowCredentials) != 2 || string(r.AllowCredentials[0]) != "other-credential" ||
		string(r.AllowCredentials[1]) != string(f.credID) || r.Salt != Salt() || r.Timeout == 0 {
		t.Fatalf("%+v", r)
	}
	if r.ClientDataHash == [32]byte{} {
		t.Fatal("no client data hash")
	}
	dev.reqs = nil
	k2, err := Unlock(t.Context(), dev, d, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	k2.Destroy()
	if dev.reqs[0].ClientDataHash == r.ClientDataHash {
		t.Fatal("the client data hash repeats")
	}
	if dev.last.Len() != 0 {
		t.Fatal("the PRF buffer is not destroyed")
	}
}

func TestUnlockChecksRPIDAgain(t *testing.T) {
	f := newFixture(t)
	d := unlockDB(f)
	d.RPID = "evil.example"
	dev := &fakeDevice{f: f}
	if _, err := Unlock(t.Context(), dev, d, testOrigin); !errors.Is(err, twofactor.ErrRPIDMismatch) || len(dev.reqs) != 0 {
		t.Fatalf("%v", err)
	}
}

func TestUnlockRefusals(t *testing.T) {
	f := newFixture(t)
	dev := &fakeDevice{f: f}
	pw := db.New()
	pw.PRFOptions = []db.PRFOption{f.option()}
	empty := unlockDB(f)
	empty.PRFOptions = nil
	badID := unlockDB(f)
	badID.PRFOptions[0].CredentialID = "!!"
	many := unlockDB(f)
	many.PRFOptions = make([]db.PRFOption, db.MaxPRFOptions+1)
	for name, c := range map[string]struct {
		d    *db.DB
		want error
	}{"nil": {nil, ErrNoOptions}, "password db": {pw, ErrNoOptions}, "no options": {empty, ErrNoOptions}, "bad id": {badID, ErrKeySet}, "too many": {many, ErrKeySet}} {
		if _, err := Unlock(t.Context(), dev, c.d, testOrigin); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(dev.reqs) != 0 {
		t.Fatal("the device was called")
	}
}

func TestUnlockUnknownCredentialAndBadAnswers(t *testing.T) {
	f := newFixture(t)
	d := unlockDB(f)
	dev := &fakeDevice{f: f, mod: func(r *PRFResult) { r.CredentialID = []byte("unknown") }}
	if _, err := Unlock(t.Context(), dev, d, testOrigin); !errors.Is(err, ErrCredentialMismatch) {
		t.Fatalf("%v", err)
	}
	dev = &fakeDevice{f: f, mod: func(r *PRFResult) { r.AuthenticatorData = authData(testRPID, 0x81) }}
	if _, err := Unlock(t.Context(), dev, d, testOrigin); !errors.Is(err, ErrBadAssertion) {
		t.Fatalf("%v", err)
	}
	dev = &fakeDevice{f: f, err: errors.New("cancelled")}
	if _, err := Unlock(t.Context(), dev, d, testOrigin); err != dev.err {
		t.Fatalf("%v", err)
	}
	dev = &fakeDevice{f: f, prfOut: make([]byte, 32)}
	if _, err := Unlock(t.Context(), dev, d, testOrigin); !errors.Is(err, ErrWrongPasskey) {
		t.Fatalf("%v", err)
	}
}

func TestUnlockPicksOptionByReturnedCredential(t *testing.T) {
	f := newFixture(t)
	g := newFixture(t)
	d := unlockDB(g)
	d.PRFOptions = append(d.PRFOptions, f.option())
	dev := &fakeDevice{f: f}
	k, err := Unlock(t.Context(), dev, d, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Destroy()
	if string(keyBytes(t, k)) != string(f.userRaw) {
		t.Fatal("picked the wrong option")
	}
}
