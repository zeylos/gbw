package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/locked"
)

const wantEmail = "Alice@Example.com"

func checkHeaders(t *testing.T, g captured, wantVersion string) {
	t.Helper()
	for k, v := range map[string]string{
		"Bitwarden-Client-Name": "cli", "Device-Type": "8", "User-Agent": "gbw/9.9.9", "Bitwarden-Client-Version": wantVersion,
	} {
		if g.Header.Get(k) != v {
			t.Errorf("%s %s: header %s = %q, want %q", g.Method, g.Path, k, g.Header.Get(k), v)
		}
	}
}

func parseForm(t *testing.T, g captured) url.Values {
	t.Helper()
	if g.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		t.Errorf("content type %q", g.Header.Get("Content-Type"))
	}
	v, err := url.ParseQuery(string(g.Body))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func wantForm(t *testing.T, got url.Values, want map[string]string) {
	t.Helper()
	for k, v := range want {
		if got.Get(k) != v {
			t.Errorf("form field %s = %q, want %q", k, got.Get(k), v)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("unexpected form field %s", k)
		}
	}
}

const tokenJSON = `{"access_token":"A","refresh_token":"R","Key":"2.k|k|k","token_type":"Bearer"}`

func TestPrelogin(t *testing.T) {
	s := &stub{body: `{"Kdf":1,"KdfIterations":3,"KdfMemory":64,"KdfParallelism":4}`}
	srv := newServer(t, s)
	c := clientFor(t, srv, nil)
	k, err := c.Prelogin(ctx(t), wantEmail)
	if err != nil {
		t.Fatal(err)
	}
	g := s.last(t)
	if g.Method != "POST" || g.Path != "/identity/accounts/prelogin" || g.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("request %+v", g)
	}
	if string(g.Body) != `{"email":"Alice@Example.com"}` {
		t.Fatalf("body %s", g.Body)
	}
	if g.Header.Get("auth-email") != "" || g.Header.Get("Authorization") != "" {
		t.Fatal("prelogin sends auth headers")
	}
	checkHeaders(t, g, ClientVersion)
	if k.Type != 1 || k.Iterations != 3 || *k.Memory != 64 || *k.Parallelism != 4 {
		t.Fatalf("kdf %+v", k)
	}
	for body, want := range map[string]string{
		`{"kdf":"0","kdfIterations":"600000"}`:                                    "ok",
		`{"Kdf":0,"KdfIterations":600000,"KdfMemory":null,"KdfParallelism":null}`: "ok",
		`{"Kdf":2,"KdfIterations":1}`:                                             "bad",
		`{"Kdf":"x","KdfIterations":1}`:                                           "bad",
		`{"Kdf":0}`:                                                               "bad",
		`{"Kdf":0,"KdfIterations":-1}`:                                            "bad",
		`{"Kdf":0,"KdfIterations":99999999999}`:                                   "bad",
		`{"Kdf":0,"KdfIterations":1.5}`:                                           "bad",
		`{"Kdf":0,"KdfIterations":[1]}`:                                           "bad",
		`{"Kdf":0,"KdfIterations":1,"KdfMemory":{}}`:                              "bad",
		`null`: "bad",
		``:     "bad",
		`[]`:   "bad",
	} {
		s.set(200, body)
		k, err := c.Prelogin(ctx(t), "a@b")
		if (err == nil) != (want == "ok") {
			t.Errorf("%q: %+v %v", body, k, err)
		}
		if err != nil && !errors.Is(err, ErrBadResponse) {
			t.Errorf("%q: error %v is not ErrBadResponse", body, err)
		}
	}
	s.set(500, "")
	var rf *ErrRequestFailed
	if _, err := c.Prelogin(ctx(t), "a@b"); !errors.As(err, &rf) || rf.Status != 500 {
		t.Fatalf("status error %v", err)
	}
}

func TestLoginPassword(t *testing.T) {
	s := &stub{body: tokenJSON}
	srv := newServer(t, s)
	c := clientFor(t, srv, nil)
	h := hashBuf(t)
	tok, err := c.LoginPassword(ctx(t), wantEmail, h, nil)
	if err != nil || tok.AccessToken != "A" || tok.RefreshToken != "R" || tok.Key != "2.k|k|k" {
		t.Fatalf("%+v %v", tok, err)
	}
	g := s.last(t)
	if g.Method != "POST" || g.Path != "/identity/connect/token" {
		t.Fatalf("request %+v", g)
	}
	checkHeaders(t, g, ClientVersion)
	if g.Header.Get("auth-email") != base64.RawURLEncoding.EncodeToString([]byte(wantEmail)) {
		t.Fatalf("auth-email %q", g.Header.Get("auth-email"))
	}
	var want string
	_ = h.With(func(p []byte) error { want = base64.StdEncoding.EncodeToString(p); return nil })
	wantForm(t, parseForm(t, g), map[string]string{
		"grant_type": "password", "scope": "api offline_access", "client_id": "cli", "deviceType": "8",
		"deviceIdentifier": "11111111-2222-3333-4444-555555555555", "deviceName": "gbw", "devicePushToken": "",
		"username": wantEmail, "password": want,
	})
	if strings.Contains(string(g.Body), want) {
		t.Fatal("password hash is not escaped")
	}

	if _, err := c.LoginPassword(ctx(t), wantEmail, h, &TwoFactor{Token: "123 456", Provider: WebAuthn}); err != nil {
		t.Fatal(err)
	}
	f := parseForm(t, s.last(t))
	if f.Get("twoFactorToken") != "123 456" || f.Get("twoFactorProvider") != "7" {
		t.Fatalf("two-factor fields %v", f)
	}

	for body, ok := range map[string]bool{
		`{"access_token":"A","refresh_token":"R","key":"K"}`: true,
		`{"access_token":"A","refresh_token":"R"}`:           false,
		`{"access_token":1,"refresh_token":"R","Key":"K"}`:   false,
		`{"access_token":"","refresh_token":"R","Key":"K"}`:  false,
		`{`: false,
	} {
		s.set(200, body)
		if _, err := c.LoginPassword(ctx(t), "a@b", h, nil); (err == nil) != ok {
			t.Errorf("%q: %v", body, err)
		}
	}

	d := hashBuf(t)
	d.Destroy()
	if _, err := c.LoginPassword(ctx(t), "a@b", d, nil); err == nil {
		t.Fatal("destroyed hash accepted")
	}
}

func TestLoginSSO(t *testing.T) {
	s := &stub{body: tokenJSON}
	srv := newServer(t, s)
	c := clientFor(t, srv, nil)
	if _, err := c.LoginSSO(ctx(t), wantEmail, "CODE", "VER", "http://localhost:8065", &TwoFactor{Token: "1", Provider: Email}); err != nil {
		t.Fatal(err)
	}
	g := s.last(t)
	checkHeaders(t, g, ClientVersion)
	if g.Header.Get("auth-email") == "" {
		t.Fatal("no auth-email")
	}
	wantForm(t, parseForm(t, g), map[string]string{
		"grant_type": "authorization_code", "scope": "api offline_access", "client_id": "cli", "deviceType": "8",
		"deviceIdentifier": "11111111-2222-3333-4444-555555555555", "deviceName": "gbw", "devicePushToken": "",
		"code": "CODE", "code_verifier": "VER", "redirect_uri": "http://localhost:8065", "twoFactorToken": "1", "twoFactorProvider": "1",
	})
}

func TestRegister(t *testing.T) {
	s := &stub{body: tokenJSON}
	srv := newServer(t, s)
	c := clientFor(t, srv, nil)
	secret, _ := locked.FromBytes([]byte("s3cr&t+/="))
	defer secret.Destroy()
	if err := c.Register(ctx(t), wantEmail, APIKey{ClientID: "user.abc", ClientSecret: secret}); err != nil {
		t.Fatal(err)
	}
	g := s.last(t)
	checkHeaders(t, g, ClientVersion)
	if g.Header.Get("auth-email") != "" {
		t.Fatal("register sends auth-email")
	}
	wantForm(t, parseForm(t, g), map[string]string{
		"grant_type": "client_credentials", "scope": "api", "client_id": "user.abc", "deviceType": "8",
		"deviceIdentifier": "11111111-2222-3333-4444-555555555555", "deviceName": "gbw", "devicePushToken": "",
		"username": wantEmail, "client_secret": "s3cr&t+/=",
	})
	s.set(400, `{"error":"invalid_client"}`)
	var ia *ErrIncorrectAPIKey
	if err := c.Register(ctx(t), "a@b", APIKey{ClientID: "x", ClientSecret: secret}); !errors.As(err, &ia) {
		t.Fatalf("error %v", err)
	}
	s.set(200, "not json at all")
	if err := c.Register(ctx(t), "a@b", APIKey{ClientID: "x", ClientSecret: secret}); err != nil {
		t.Fatalf("body of a 200 must be ignored: %v", err)
	}
}

func TestRefreshToken(t *testing.T) {
	s := &stub{body: `{"access_token":"NEW","refresh_token":"R2"}`}
	srv := newServer(t, s)
	c := clientFor(t, srv, nil)
	a, err := c.RefreshToken(ctx(t), "R&1")
	if err != nil || a != "NEW" {
		t.Fatalf("%q %v", a, err)
	}
	g := s.last(t)
	checkHeaders(t, g, ClientVersion)
	if g.Header.Get("auth-email") != "" || g.Header.Get("Authorization") != "" {
		t.Fatal("refresh sends auth headers")
	}
	wantForm(t, parseForm(t, g), map[string]string{"grant_type": "refresh_token", "client_id": "cli", "refresh_token": "R&1"})
	for _, st := range []int{400, 401, 500} {
		s.set(st, `{"access_token":"NEW"}`)
		var rf *ErrRequestFailed
		if _, err := c.RefreshToken(ctx(t), "r"); !errors.As(err, &rf) || rf.Status != st {
			t.Errorf("status %d: %v", st, err)
		}
	}
	s.set(200, `{"access_token":null}`)
	if _, err := c.RefreshToken(ctx(t), "r"); !errors.Is(err, ErrBadResponse) {
		t.Fatalf("null token: %v", err)
	}
}

func TestSendEmailLogin(t *testing.T) {
	s := &stub{}
	srv := newServer(t, s)
	c := clientFor(t, srv, nil)
	if err := c.SendEmailLogin(ctx(t), wantEmail, "SESSION"); err != nil {
		t.Fatal(err)
	}
	g := s.last(t)
	if g.Method != "POST" || g.Path != "/api/two-factor/send-email-login" || g.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("request %+v", g)
	}
	checkHeaders(t, g, ClientVersion)
	if g.Header.Get("auth-email") == "" {
		t.Fatal("no auth-email")
	}
	var m map[string]string
	if err := json.Unmarshal(g.Body, &m); err != nil || len(m) != 3 || m["email"] != wantEmail || m["DeviceIdentifier"] != "11111111-2222-3333-4444-555555555555" || m["SsoEmail2faSessionToken"] != "SESSION" {
		t.Fatalf("body %s", g.Body)
	}
	s.set(400, "")
	if err := c.SendEmailLogin(ctx(t), "a@b", "x"); err == nil {
		t.Fatal("400 accepted")
	}
}

func TestSyncRequest(t *testing.T) {
	s := &stub{body: syncJSON(nil)}
	srv := newServer(t, s)
	c := clientFor(t, srv, nil)
	if _, err := c.Sync(ctx(t), "ACCESS"); err != nil {
		t.Fatal(err)
	}
	g := s.last(t)
	if g.Method != "GET" || g.Path != "/api/sync" || g.Header.Get("Authorization") != "Bearer ACCESS" {
		t.Fatalf("request %+v", g)
	}
	checkHeaders(t, g, SyncClientVersion)
	s.set(401, "")
	if _, err := c.Sync(ctx(t), "x"); !errors.Is(err, ErrRequestUnauthorized) {
		t.Fatalf("401: %v", err)
	}
	s.set(503, "")
	var rf *ErrRequestFailed
	if _, err := c.Sync(ctx(t), "x"); !errors.As(err, &rf) || rf.Status != 503 {
		t.Fatalf("503: %v", err)
	}
}

func str(s string) *string { return &s }

func TestWriteCalls(t *testing.T) {
	s := &stub{}
	srv := newServer(t, s)
	c := clientFor(t, srv, nil)
	jwt := "h." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"user-1234"}`)) + ".s"
	match := 2
	login := &db.Login{Username: str("2.u"), Password: str("2.p"), URIs: []db.URI{{URI: str("2.uri"), MatchType: &match}, {URI: str("2.uri2")}}}

	if err := c.AddCipher(ctx(t), jwt, CipherWrite{Type: db.TypeLogin, Name: "2.n", Notes: str("2.notes"), FolderID: str("fold-1"), Login: login}); err != nil {
		t.Fatal(err)
	}
	g := s.last(t)
	if g.Method != "POST" || g.Path != "/api/ciphers" || g.Header.Get("Authorization") != "Bearer "+jwt {
		t.Fatalf("request %+v", g)
	}
	checkHeaders(t, g, ClientVersion)
	var m map[string]json.RawMessage
	if err := json.Unmarshal(g.Body, &m); err != nil {
		t.Fatal(err)
	}
	wantKeys := []string{"type", "folderId", "name", "notes", "login", "card", "identity", "secureNote", "encryptedFor"}
	if len(m) != len(wantKeys) {
		t.Fatalf("keys %v", m)
	}
	for _, k := range wantKeys {
		if _, ok := m[k]; !ok {
			t.Errorf("missing key %s", k)
		}
	}
	if string(m["type"]) != "1" || string(m["card"]) != "null" || string(m["secureNote"]) != "null" || string(m["encryptedFor"]) != `"user-1234"` || string(m["folderId"]) != `"fold-1"` {
		t.Fatalf("body %s", g.Body)
	}
	if string(m["login"]) != `{"Username":"2.u","Password":"2.p","Totp":null,"Uris":[{"Uri":"2.uri","Match":2},{"Uri":"2.uri2","Match":null}]}` {
		t.Fatalf("login %s", m["login"])
	}

	empty := &db.Login{Username: str("u")}
	_ = c.AddCipher(ctx(t), "opaque", CipherWrite{Type: db.TypeLogin, Name: "n", Login: empty})
	if body := string(s.last(t).Body); !strings.Contains(body, `"Uris":null`) || strings.Contains(body, "encryptedFor") {
		t.Fatalf("empty uris or no user id: %s", body)
	}
	_ = c.AddCipher(ctx(t), "opaque", CipherWrite{Type: db.TypeSecureNote, Name: "n", EncryptedFor: "uid-9"})
	if body := string(s.last(t).Body); !strings.Contains(body, `"type":2`) || !strings.Contains(body, `"secureNote":{}`) || !strings.Contains(body, `"encryptedFor":"uid-9"`) {
		t.Fatalf("note body %s", body)
	}
	if err := c.AddCipher(ctx(t), "x", CipherWrite{Type: db.TypeSSHKey, Name: "n"}); err == nil {
		t.Fatal("ssh key add accepted")
	}
	if err := c.AddCipher(ctx(t), "x", CipherWrite{Type: db.TypeLogin, Name: "n"}); err == nil {
		t.Fatal("login without data accepted")
	}

	ft := 1
	var lid uint16 = 100
	err := c.EditCipher(ctx(t), jwt, "cipher/../x", CipherWrite{Type: db.TypeCard, Name: "n", OrgID: str("org-1"),
		Card:    &db.Card{Number: str("2.num")},
		Fields:  []db.Field{{Type: &ft, Name: str("2.fn"), Value: str("2.fv")}, {LinkedID: &lid}},
		History: []db.HistoryEntry{{LastUsedDate: "2020-01-01T00:00:00Z", Password: "2.old"}}})
	if err != nil {
		t.Fatal(err)
	}
	g = s.last(t)
	if g.Method != "PUT" || g.Path != "/api/ciphers/cipher/../x" {
		t.Fatalf("request %+v", g)
	}
	if !strings.Contains(g.Header.Get("Authorization"), "Bearer") {
		t.Fatal("no bearer")
	}
	checkHeaders(t, g, ClientVersion)
	m = nil
	_ = json.Unmarshal(g.Body, &m)
	for _, k := range []string{"type", "folderId", "organizationId", "name", "notes", "login", "card", "identity", "fields", "secureNote", "passwordHistory", "encryptedFor"} {
		if _, ok := m[k]; !ok {
			t.Errorf("edit: missing key %s", k)
		}
	}
	if string(m["type"]) != "3" || string(m["organizationId"]) != `"org-1"` ||
		string(m["fields"]) != `[{"Type":1,"Name":"2.fn","Value":"2.fv","LinkedId":null},{"Type":null,"Name":null,"Value":null,"LinkedId":100}]` ||
		string(m["passwordHistory"]) != `[{"LastUsedDate":"2020-01-01T00:00:00Z","Password":"2.old"}]` ||
		string(m["card"]) != `{"CardholderName":null,"Number":"2.num","Brand":null,"ExpMonth":null,"ExpYear":null,"Code":null}` {
		t.Fatalf("edit body %s", g.Body)
	}
	_ = c.EditCipher(ctx(t), "x", "id1", CipherWrite{Type: db.TypeIdentity, Name: "n", Identity: &db.Identity{SSN: str("s")}})
	if body := string(s.last(t).Body); !strings.Contains(body, `"fields":[]`) || !strings.Contains(body, `"passwordHistory":[]`) || !strings.Contains(body, `"SSN":"s"`) {
		t.Fatalf("identity body %s", body)
	}

	if err := c.RemoveCipher(ctx(t), "tok", "id 1"); err != nil {
		t.Fatal(err)
	}
	g = s.last(t)
	if g.Method != "DELETE" || g.Path != "/api/ciphers/id 1" || g.Header.Get("Authorization") != "Bearer tok" || len(g.Body) != 0 {
		t.Fatalf("remove %+v", g)
	}
	checkHeaders(t, g, ClientVersion)

	if err := c.TrashCipher(ctx(t), "tok", "id 1"); err != nil {
		t.Fatal(err)
	}
	g = s.last(t)
	if g.Method != "PUT" || g.Path != "/api/ciphers/id 1/delete" || g.Header.Get("Authorization") != "Bearer tok" || len(g.Body) != 0 {
		t.Fatalf("trash %+v", g)
	}
	checkHeaders(t, g, ClientVersion)

	s.set(401, "")
	for name, err := range map[string]error{
		"trash":  c.TrashCipher(ctx(t), "x", "i"),
		"add":    c.AddCipher(ctx(t), "x", CipherWrite{Type: db.TypeSecureNote, Name: "n"}),
		"edit":   c.EditCipher(ctx(t), "x", "i", CipherWrite{Type: db.TypeSecureNote, Name: "n"}),
		"remove": c.RemoveCipher(ctx(t), "x", "i"),
	} {
		if !errors.Is(err, ErrRequestUnauthorized) {
			t.Errorf("%s 401: %v", name, err)
		}
	}
	s.set(404, "")
	var rf *ErrRequestFailed
	if err := c.RemoveCipher(ctx(t), "x", "i"); !errors.As(err, &rf) || rf.Status != 404 {
		t.Fatalf("404: %v", err)
	}
}

func TestFolders(t *testing.T) {
	s := &stub{body: `{"Data":[{"Id":"f1","Name":"2.a"},{"id":"f2","name":"2.b"}],"Object":"list"}`}
	srv := newServer(t, s)
	c := clientFor(t, srv, nil)
	fs, err := c.Folders(ctx(t), "tok")
	if err != nil || len(fs) != 2 || fs[1].ID != "f2" || fs[1].Name != "2.b" {
		t.Fatalf("%+v %v", fs, err)
	}
	g := s.last(t)
	if g.Method != "GET" || g.Path != "/api/folders" || g.Header.Get("Authorization") != "Bearer tok" {
		t.Fatalf("request %+v", g)
	}
	checkHeaders(t, g, ClientVersion)
	for _, body := range []string{`{"data":[{"Id":"f1"}]}`, `{"data":{}}`, `{"data":[1]}`, `[]`, ``, `{"data":[{"Id":"a/b","Name":"x"}]}`} {
		s.set(200, body)
		if _, err := c.Folders(ctx(t), "t"); !errors.Is(err, ErrBadResponse) {
			t.Errorf("%q: %v", body, err)
		}
	}
	s.set(200, `{"data":null}`)
	if fs, err := c.Folders(ctx(t), "t"); err != nil || len(fs) != 0 {
		t.Errorf("null data: %v %v", fs, err)
	}

	s.set(200, `{"Id":"new-1","Name":"x"}`)
	id, err := c.CreateFolder(ctx(t), "tok", "2.name")
	if err != nil || id != "new-1" {
		t.Fatalf("%q %v", id, err)
	}
	g = s.last(t)
	if g.Method != "POST" || g.Path != "/api/folders" || string(g.Body) != `{"name":"2.name"}` {
		t.Fatalf("create %+v %s", g, g.Body)
	}
	checkHeaders(t, g, ClientVersion)
	s.set(200, `{"Name":"x"}`)
	if _, err := c.CreateFolder(ctx(t), "t", "n"); !errors.Is(err, ErrBadResponse) {
		t.Fatalf("no id: %v", err)
	}
	s.set(401, "")
	if _, err := c.CreateFolder(ctx(t), "t", "n"); !errors.Is(err, ErrRequestUnauthorized) {
		t.Fatalf("401: %v", err)
	}
}

func TestHeadersOnEveryCall(t *testing.T) {
	s := &stub{body: `{}`}
	srv := newServer(t, s)
	c := clientFor(t, srv, nil)
	h := hashBuf(t)
	secret, _ := locked.FromBytes([]byte("x"))
	defer secret.Destroy()
	calls := map[string]func(){
		"prelogin": func() { _, _ = c.Prelogin(ctx(t), "a@b") },
		"login":    func() { _, _ = c.LoginPassword(ctx(t), "a@b", h, nil) },
		"sso":      func() { _, _ = c.LoginSSO(ctx(t), "a@b", "c", "v", "r", nil) },
		"register": func() { _ = c.Register(ctx(t), "a@b", APIKey{ClientID: "i", ClientSecret: secret}) },
		"refresh":  func() { _, _ = c.RefreshToken(ctx(t), "r") },
		"email":    func() { _ = c.SendEmailLogin(ctx(t), "a@b", "t") },
		"sync":     func() { _, _ = c.Sync(ctx(t), "a") },
		"add":      func() { _ = c.AddCipher(ctx(t), "a", CipherWrite{Type: db.TypeSecureNote, Name: "n"}) },
		"edit":     func() { _ = c.EditCipher(ctx(t), "a", "i", CipherWrite{Type: db.TypeSecureNote, Name: "n"}) },
		"remove":   func() { _ = c.RemoveCipher(ctx(t), "a", "i") },
		"folders":  func() { _, _ = c.Folders(ctx(t), "a") },
		"create":   func() { _, _ = c.CreateFolder(ctx(t), "a", "n") },
	}
	for name, call := range calls {
		before := len(s.got)
		call()
		if len(s.got) != before+1 {
			t.Fatalf("%s: no request", name)
		}
		want := ClientVersion
		if name == "sync" {
			want = SyncClientVersion
		}
		checkHeaders(t, s.last(t), want)
	}
	_ = context.Background
}

func TestNewRejectsBadOptions(t *testing.T) {
	srv := newServer(t, &stub{})
	for _, o := range []Options{
		{BaseURL: srv.URL, IdentityURL: srv.URL},
		{HTTP: srv.Client(), BaseURL: "", IdentityURL: srv.URL},
		{HTTP: srv.Client(), BaseURL: srv.URL, IdentityURL: "ftp://x"},
		{HTTP: srv.Client(), BaseURL: "file:///etc", IdentityURL: srv.URL},
	} {
		if _, err := New(o); err == nil {
			t.Errorf("accepted %+v", o)
		}
	}
}
