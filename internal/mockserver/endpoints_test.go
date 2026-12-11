package mockserver_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/testutil/seed"
)

func TestPreloginCasing(t *testing.T) {
	for _, pascal := range []bool{false, true} {
		srv := newServer(t, mockserver.Options{PreloginPascalCase: pascal})
		a := srv.AddAccount(mockserver.AccountConfig{Email: "k@example.com", Password: "x",
			KDF: seed.KDF{Type: seed.KDFArgon2id, Iterations: 3, Memory: 16, Parallelism: 2}})
		_ = a
		c := newClient(t, srv)
		st, body := c.doJSON("POST", "/identity/accounts/prelogin", jsonObj{"email": "K@example.com"})
		if st != 200 {
			t.Fatal(st, body)
		}
		kdfKey, itKey := "kdf", "kdfIterations"
		if pascal {
			kdfKey, itKey = "Kdf", "KdfIterations"
		}
		if body[kdfKey] != float64(1) || body[itKey] != float64(3) {
			t.Fatalf("pascal=%v: %v", pascal, body)
		}
		if _, has := body["kdfSettings"]; has == pascal {
			t.Fatalf("pascal=%v kdfSettings=%v", pascal, has)
		}
	}
}

func TestPreloginUnknownEmailIsStable(t *testing.T) {
	srv := newServer(t, mockserver.Options{})
	c := newClient(t, srv)
	_, a := c.doJSON("POST", "/identity/accounts/prelogin", jsonObj{"email": "nobody@example.com"})
	_, b := c.doJSON("POST", "/identity/accounts/prelogin", jsonObj{"email": "nobody@example.com"})
	if a["kdfIterations"] != b["kdfIterations"] || a["kdf"] == nil {
		t.Fatal(a, b)
	}
	if st, _ := c.do("POST", "/identity/accounts/prelogin", []byte("not json")); st != 422 {
		t.Fatal(st)
	}
}

func TestHappyPathAndVault(t *testing.T) {
	srv := newServer(t, mockserver.Options{})
	a := newAccount(t, srv, "alice@example.com", mockserver.TwoFactor{})
	b := newAccount(t, srv, "bob@example.com", mockserver.TwoFactor{})
	a.AddFolder("work")
	loginID := a.AddItem(seed.Item{Type: seed.TypeLogin, Name: "github", Folder: "work",
		Login: &seed.Login{Username: "octo", Password: "s3cret", URIs: []seed.URI{{URI: "https://github.com"}}}})
	a.AddNote("my-note", "note body")
	a.AddCard("my-card", seed.Card{Number: "4111", Code: "123"})
	a.AddIdentity("my-id", seed.Identity{FirstName: "Al"})
	sshID := a.AddSSHKey("my-ssh", seed.SSHKey{PrivateKey: "k", PublicKey: "p", KeyFingerprint: "f"})
	org := a.AddOrg("acme", b)
	orgItem := org.AddLogin("org-login", "ou", "op")

	c := newClient(t, srv)
	tok := c.mustLogin(a)
	for _, k := range []string{"access_token", "refresh_token", "expires_in", "token_type", "Key", "PrivateKey", "Kdf", "KdfIterations", "KdfMemory", "KdfParallelism"} {
		if _, ok := tok[k]; !ok {
			t.Errorf("token response lacks %s", k)
		}
	}
	uk := userKey(t, a, str(t, tok["Key"]))
	if _, err := seed.DecryptBytes(uk, str(t, tok["PrivateKey"])); err != nil {
		t.Fatal("private key", err)
	}

	doc := c.sync()
	prof := object(t, doc["profile"])
	if str(t, prof["key"]) != str(t, tok["Key"]) {
		t.Fatal("profile key differs")
	}
	ciphers := list(t, doc["ciphers"])
	gh := findByName(t, uk, ciphers, "github")
	if pw, _ := seed.DecryptString(uk, str(t, object(t, gh["login"])["password"])); pw != "s3cret" {
		t.Fatalf("password %q", pw)
	}
	if gh["folderId"] == nil || gh["type"] != float64(1) || gh["object"] != "cipherDetails" {
		t.Fatal(gh)
	}
	findByName(t, uk, ciphers, "my-ssh")
	findByName(t, uk, ciphers, "my-card")
	if len(list(t, doc["folders"])) != 1 || len(list(t, doc["collections"])) != 1 {
		t.Fatal("folders or collections")
	}
	for _, k := range []string{"domains", "policies", "sends", "userDecryption", "object"} {
		if _, ok := doc[k]; !ok {
			t.Errorf("sync lacks %s", k)
		}
	}
	// Organization key: RSA decrypt with the account private key, then decrypt the org item.
	privDER, err := seed.DecryptBytes(uk, str(t, prof["privateKey"]))
	if err != nil || len(privDER) == 0 {
		t.Fatal(err)
	}
	orgs := list(t, prof["organizations"])
	if len(orgs) != 1 || !strings.HasPrefix(str(t, object(t, orgs[0])["key"]), "4.") {
		t.Fatal(orgs)
	}
	orgItemJSON := findOrgItem(t, ciphers, orgItem)
	if orgItemJSON["organizationId"] != org.ID() || len(list(t, orgItemJSON["collectionIds"])) != 1 {
		t.Fatal(orgItemJSON)
	}
	if n, err := seed.DecryptString(org.Key(), str(t, orgItemJSON["name"])); err != nil || n != "org-login" {
		t.Fatal(n, err)
	}

	// Without the 2024.12.0 header the server hides SSH keys, like Vaultwarden.
	c.hdr.Set("Bitwarden-Client-Version", "1.15.0")
	_, old := c.doJSON("GET", "/api/sync", nil)
	for _, ci := range list(t, old["ciphers"]) {
		if object(t, ci)["id"] == sshID {
			t.Fatal("ssh key served to an old client")
		}
	}
	c.hdr.Del("Bitwarden-Client-Version")
	_, none := c.doJSON("GET", "/api/sync", nil)
	if len(list(t, none["ciphers"])) != len(ciphers)-1 {
		t.Fatal("ssh key served without the header")
	}

	// Write calls.
	enc := func(s string) string { cs, _ := seed.EncryptString(uk, s); return cs }
	post := jsonObj{"type": 1, "folderId": nil, "name": enc("added"), "notes": nil,
		"login": jsonObj{"username": enc("u"), "password": enc("p"), "totp": nil, "uris": []any{}}}
	if st, _ := c.doJSON("POST", "/api/ciphers", post); st != 422 {
		t.Fatalf("post without encryptedFor: %d", st)
	}
	post["encryptedFor"] = a.ID()
	st, created := c.doJSON("POST", "/api/ciphers", post)
	if st != 200 {
		t.Fatal(st, created)
	}
	id := str(t, created["id"])
	put := jsonObj{"type": 1, "folderId": nil, "organizationId": nil, "name": enc("renamed"), "notes": nil, "encryptedFor": a.ID(),
		"login":           jsonObj{"Username": enc("u2"), "Password": enc("p2"), "Totp": nil, "Uris": []any{jsonObj{"Uri": enc("https://x.example"), "Match": nil}}},
		"fields":          []any{jsonObj{"Type": 0, "Name": enc("f"), "Value": enc("v"), "LinkedId": nil}},
		"passwordHistory": []any{jsonObj{"LastUsedDate": "2026-01-01T00:00:00Z", "Password": enc("old")}}}
	if st, body := c.doJSON("PUT", "/api/ciphers/"+id, put); st != 200 {
		t.Fatal(st, body)
	}
	got := a.Cipher(id)
	if n, _ := a.DecryptString(str(t, got["name"])); n != "renamed" {
		t.Fatal(n)
	}
	if object(t, got["login"])["uri"] == nil || len(list(t, got["fields"])) != 1 || object(t, list(t, got["passwordHistory"])[0])["lastUsedDate"] == nil {
		t.Fatalf("normalized fields: %v", got)
	}
	// Plaintext and bad bodies.
	bad := jsonObj{"type": 1, "name": "plain", "encryptedFor": a.ID(), "login": jsonObj{}}
	if st, _ := c.doJSON("POST", "/api/ciphers", bad); st != 400 {
		t.Fatalf("plaintext name: %d", st)
	}
	if st, _ := c.doJSON("PUT", "/api/ciphers/"+loginID+"x", put); st != 404 {
		t.Fatalf("unknown id: %d", st)
	}
	if st, _ := c.do("DELETE", "/api/ciphers/"+id, nil); st != 200 {
		t.Fatal(st)
	}
	if a.Cipher(id) != nil {
		t.Fatal("cipher still stored")
	}
	if st, _ := c.do("DELETE", "/api/ciphers/"+id, nil); st != 400 {
		t.Fatalf("second delete: %d", st)
	}

	// Folders.
	st, f := c.doJSON("POST", "/api/folders", jsonObj{"name": enc("new-folder")})
	if st != 200 || f["id"] == nil {
		t.Fatal(st, f)
	}
	st, fl := c.doJSON("GET", "/api/folders", nil)
	if st != 200 || len(list(t, fl["data"])) != 2 || fl["object"] != "list" {
		t.Fatal(st, fl)
	}
	if st, _ := c.doJSON("POST", "/api/folders", jsonObj{"name": "plain"}); st != 400 {
		t.Fatal(st)
	}

	// Member bob sees the organization item.
	cb := newClient(t, srv)
	cb.mustLogin(b)
	bdoc := cb.sync()
	if len(list(t, bdoc["ciphers"])) != 1 {
		t.Fatal("bob ciphers")
	}
}

func findOrgItem(t *testing.T, ciphers []any, id string) jsonObj {
	t.Helper()
	for _, c := range ciphers {
		if o := object(t, c); o["id"] == id {
			return o
		}
	}
	t.Fatal("org item missing")
	return nil
}

func TestOrgCreateShared(t *testing.T) {
	srv := newServer(t, mockserver.Options{})
	a := newAccount(t, srv, "a@example.com", mockserver.TwoFactor{})
	org := a.AddOrg("acme")
	c := newClient(t, srv)
	c.mustLogin(a)
	enc := func(s string) string { cs, _ := seed.EncryptString(org.Key(), s); return cs }
	cipher := jsonObj{"type": 1, "name": enc("shared"), "organizationId": org.ID(), "encryptedFor": a.ID(), "login": jsonObj{"username": nil}}
	st, body := c.doJSON("POST", "/api/ciphers/create", jsonObj{"cipher": cipher, "collectionIds": []string{org.CollectionID()}})
	if st != 200 || body["organizationId"] != org.ID() {
		t.Fatal(st, body)
	}
	if st, _ := c.doJSON("POST", "/api/ciphers/create", jsonObj{"cipher": cipher, "collectionIds": []string{}}); st != 400 {
		t.Fatal(st)
	}
	if got := a.CipherNames(); len(got) != 1 || got[0] != "shared" {
		t.Fatal(got)
	}
}

func TestLoginErrors(t *testing.T) {
	for _, fl := range []mockserver.Flavor{mockserver.Vaultwarden, mockserver.Official} {
		srv := newServer(t, mockserver.Options{Flavor: fl})
		a := newAccount(t, srv, "a@example.com", mockserver.TwoFactor{})
		c := newClient(t, srv)
		st, body := c.login(a, url.Values{"password": {"AAAA"}})
		if st != 400 {
			t.Fatal(st)
		}
		if fl == mockserver.Official {
			em := object(t, body["ErrorModel"])
			if body["error"] != "invalid_grant" || body["error_description"] != "invalid_username_or_password" || em["Message"] == nil {
				t.Fatal(body)
			}
		} else {
			if body["error"] != "" || object(t, body["errorModel"])["message"] != "Username or password is incorrect. Try again" {
				t.Fatal(body)
			}
		}
		// Unknown user gives the same answer.
		st2, _ := c.doJSON("POST", "/identity/connect/token", loginForm(a, url.Values{"username": {"nobody@example.com"}}))
		if st2 != 400 {
			t.Fatal(st2)
		}
	}
}

func TestMissingFormFields(t *testing.T) {
	srv := newServer(t, mockserver.Options{})
	a := newAccount(t, srv, "a@example.com", mockserver.TwoFactor{})
	c := newClient(t, srv)
	for _, f := range []string{"client_id", "scope", "deviceIdentifier", "deviceName", "deviceType", "username", "password"} {
		form := loginForm(a, nil)
		form.Del(f)
		st, body := c.doJSON("POST", "/identity/connect/token", form)
		msg := object(t, body["errorModel"])["message"]
		if st != 400 || !strings.HasSuffix(str(t, msg), "cannot be blank") {
			t.Errorf("%s: %d %v", f, st, body)
		}
	}
	form := loginForm(a, url.Values{"scope": {"api"}})
	if st, body := c.doJSON("POST", "/identity/connect/token", form); st != 400 || !strings.Contains(str(t, object(t, body["errorModel"])["message"]), "not supported") {
		t.Fatal(st, body)
	}
	form = loginForm(a, nil)
	form.Del("grant_type")
	if st, _ := c.doJSON("POST", "/identity/connect/token", form); st != 422 {
		t.Fatal(st)
	}
	if st, _ := c.doJSON("POST", "/identity/connect/token", loginForm(a, url.Values{"grant_type": {"magic"}})); st != 400 {
		t.Fatal(st)
	}
}

func TestRefreshAndExpiry(t *testing.T) {
	srv := newServer(t, mockserver.Options{})
	a := newAccount(t, srv, "a@example.com", mockserver.TwoFactor{})
	c := newClient(t, srv)
	tok := c.mustLogin(a)
	srv.ExpireAccessTokens()
	if st, _ := c.do("GET", "/api/sync", nil); st != 401 {
		t.Fatal(st)
	}
	st, r := c.doJSON("POST", "/identity/connect/token", url.Values{
		"grant_type": {"refresh_token"}, "client_id": {"cli"}, "refresh_token": {str(t, tok["refresh_token"])}})
	if st != 200 || r["access_token"] == nil {
		t.Fatal(st, r)
	}
	c.token = str(t, r["access_token"])
	c.sync()
	// The refresh token rotates: the old one is dead.
	if st, _ := c.doJSON("POST", "/identity/connect/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {str(t, tok["refresh_token"])}}); st != 400 {
		t.Fatal(st)
	}
	if st, _ := c.doJSON("POST", "/identity/connect/token", url.Values{"grant_type": {"refresh_token"}}); st != 400 {
		t.Fatal(st)
	}
	// A short token life.
	srv2 := newServer(t, mockserver.Options{AccessTokenTTL: 1})
	a2 := newAccount(t, srv2, "b@example.com", mockserver.TwoFactor{})
	c2 := newClient(t, srv2)
	c2.mustLogin(a2)
	if st, _ := c2.do("GET", "/api/sync", nil); st != 401 {
		t.Fatalf("a token that lived for 1 ns still works: %d", st)
	}
}

func TestAPIKeyLogin(t *testing.T) {
	srv := newServer(t, mockserver.Options{})
	a := newAccount(t, srv, "a@example.com", mockserver.TwoFactor{TOTPSecret: "JBSWY3DPEHPK3PXP"})
	c := newClient(t, srv)
	form := url.Values{
		"grant_type": {"client_credentials"}, "scope": {"api"}, "client_id": {a.ClientID()}, "client_secret": {a.ClientSecret()},
		"deviceType": {"8"}, "deviceIdentifier": {"d1"}, "deviceName": {"rbw"},
	}
	st, body := c.doJSON("POST", "/identity/connect/token", form)
	if st != 200 || body["access_token"] == nil || body["refresh_token"] != nil {
		t.Fatal(st, body)
	}
	form.Set("client_secret", "wrong")
	if st, _ := c.doJSON("POST", "/identity/connect/token", form); st != 400 {
		t.Fatal(st)
	}
	form.Set("client_id", "nouser")
	if st, _ := c.doJSON("POST", "/identity/connect/token", form); st != 400 {
		t.Fatal(st)
	}
	srvO := newServer(t, mockserver.Options{Flavor: mockserver.Official})
	aO := newAccount(t, srvO, "a@example.com", mockserver.TwoFactor{})
	form.Set("client_id", aO.ClientID())
	form.Set("client_secret", "wrong")
	_, e := newClient(t, srvO).doJSON("POST", "/identity/connect/token", form)
	if e["error"] != "invalid_client" {
		t.Fatal(e)
	}
}

func TestSSOLogin(t *testing.T) {
	srv := newServer(t, mockserver.Options{})
	a := newAccount(t, srv, "a@example.com", mockserver.TwoFactor{})
	verifier := "v3rifier-v3rifier-v3rifier-v3rifier-v3rifier-0123456789"
	sum := sha256sum(verifier)
	srv.AddSSOCode("code-1", a, sum)
	c := newClient(t, srv)
	form := url.Values{
		"grant_type": {"authorization_code"}, "scope": {"api offline_access"}, "client_id": {"cli"}, "code": {"code-1"},
		"code_verifier": {"wrong"}, "redirect_uri": {"http://localhost:8065"},
		"deviceType": {"8"}, "deviceIdentifier": {"d1"}, "deviceName": {"rbw"},
	}
	if st, body := c.doJSON("POST", "/identity/connect/token", form); st != 400 {
		t.Fatal(st, body)
	}
	form.Set("code_verifier", verifier)
	st, body := c.doJSON("POST", "/identity/connect/token", form)
	if st != 200 || body["Key"] == nil || body["refresh_token"] == nil {
		t.Fatal(st, body)
	}
	if st, _ := c.doJSON("POST", "/identity/connect/token", form); st != 400 {
		t.Fatalf("a code works twice: %d", st)
	}
	form.Del("code_verifier")
	if st, _ := c.doJSON("POST", "/identity/connect/token", form); st != 400 {
		t.Fatal(st)
	}
}

func TestMiscEndpoints(t *testing.T) {
	srv := newServer(t, mockserver.Options{})
	c := newClient(t, srv)
	if st, _ := c.do("GET", "/alive", nil); st != 200 {
		t.Fatal(st)
	}
	st, cfg := c.doJSON("GET", "/api/config", nil)
	if st != 200 || object(t, cfg["server"])["name"] != "Vaultwarden" {
		t.Fatal(st, cfg)
	}
	if st, _ := c.do("GET", "/api/sync", nil); st != 401 {
		t.Fatal(st)
	}
	if st, _ := c.do("GET", "/notifications/hub", nil); st != http.StatusNotImplemented {
		t.Fatal(st)
	}
	srv.HandleNotifications(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	if st, _ := c.do("GET", "/notifications/hub", nil); st != http.StatusTeapot {
		t.Fatal(st)
	}
	if n := len(srv.RequestsTo("GET", "/alive")); n != 1 {
		t.Fatal(n)
	}
}

func TestRequestLog(t *testing.T) {
	srv := newServer(t, mockserver.Options{})
	a := newAccount(t, srv, "a@example.com", mockserver.TwoFactor{})
	c := newClient(t, srv)
	c.hdr.Set("auth-email", "YUBleGFtcGxlLmNvbQ")
	c.mustLogin(a)
	reqs := srv.RequestsTo("POST", "/identity/connect/token")
	if len(reqs) != 1 || reqs[0].Form.Get("grant_type") != "password" || reqs[0].Account != "a@example.com" || reqs[0].Status != 200 {
		t.Fatalf("%+v", reqs)
	}
	c.sync()
	s := srv.RequestsTo("GET", "/api/sync")
	if s[0].Account != "a@example.com" || s[0].Header.Get("Bitwarden-Client-Version") != "2024.12.0" {
		t.Fatalf("%+v", s[0])
	}
	srv.ResetRequests()
	if len(srv.Requests()) != 0 {
		t.Fatal("reset")
	}
}

func TestTLS(t *testing.T) {
	srv := newServer(t, mockserver.Options{TLS: true})
	c := newClient(t, srv)
	if st, _ := c.do("GET", "/alive", nil); st != 200 {
		t.Fatal(st)
	}
	if !strings.HasPrefix(srv.URL(), "https://") || len(srv.CACertPEM()) == 0 {
		t.Fatal(srv.URL())
	}
	plain := &http.Client{}
	if _, err := plain.Get(srv.URL() + "/alive"); err == nil {
		t.Fatal("a client without the CA must fail")
	}
	// TLS options pass to the server.
	srv2 := newServer(t, mockserver.Options{TLS: true, TLSConfig: tls13Only()})
	c2 := newClient(t, srv2)
	if st, _ := c2.do("GET", "/alive", nil); st != 200 {
		t.Fatal(st)
	}
}

func TestSoftDeleteAndRestore(t *testing.T) {
	srv := newServer(t, mockserver.Options{})
	a := newAccount(t, srv, "alice@example.com", mockserver.TwoFactor{})
	id := a.AddLogin("github", "octo", "pw")
	c := newClient(t, srv)
	c.mustLogin(a)

	if code, _ := c.do("PUT", "/api/ciphers/"+id+"/delete", nil); code != 200 {
		t.Fatalf("trash status %d", code)
	}
	if a.Cipher(id)["deletedDate"] == nil {
		t.Fatal("a trashed cipher must have a deletedDate")
	}
	deleted := false
	for _, ci := range list(t, c.sync()["ciphers"]) {
		if object(t, ci)["id"] == id {
			deleted = object(t, ci)["deletedDate"] != nil
		}
	}
	if !deleted {
		t.Fatal("sync must still send the trashed cipher with its deletedDate")
	}
	if code, _ := c.do("PUT", "/api/ciphers/nope/delete", nil); code != 400 {
		t.Fatalf("unknown id status %d", code)
	}

	if code, _ := c.do("PUT", "/api/ciphers/"+id+"/restore", nil); code != 200 {
		t.Fatalf("restore status %d", code)
	}
	if a.Cipher(id)["deletedDate"] != nil {
		t.Fatal("a restored cipher must have no deletedDate")
	}
	if code, _ := c.do("DELETE", "/api/ciphers/"+id, nil); code != 200 || a.Cipher(id) != nil {
		t.Fatalf("permanent delete status %d", code)
	}
}

func TestSoftDeleteOfOrgCipherReachesAllMembers(t *testing.T) {
	srv := newServer(t, mockserver.Options{})
	a := newAccount(t, srv, "alice@example.com", mockserver.TwoFactor{})
	b := newAccount(t, srv, "bob@example.com", mockserver.TwoFactor{})
	id := a.AddOrg("acme", b).AddLogin("shared", "u", "pw")
	c := newClient(t, srv)
	c.mustLogin(a)
	if code, _ := c.do("PUT", "/api/ciphers/"+id+"/delete", nil); code != 200 {
		t.Fatalf("status %d", code)
	}
	for _, acct := range []*mockserver.Account{a, b} {
		if ci := acct.Cipher(id); ci == nil || ci["deletedDate"] == nil {
			t.Errorf("%s: %v", acct.Email(), ci)
		}
	}
}
