package seed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// ErrAlreadySeeded means that an account of the seed set exists already on the server.
var ErrAlreadySeeded = errors.New("the server has seeded accounts already: run again with -reset or start Vaultwarden with an empty data directory")

type Options struct {
	// BaseURL is the root of the server, for example http://127.0.0.1:8000.
	BaseURL    string
	HTTPClient *http.Client
	// Logf receives progress lines when it is not nil.
	Logf func(format string, args ...any)
	// TwoFactorCode returns a valid second factor code for an account. Record needs it for accounts with TwoFactor.
	TwoFactorCode func(Account) (string, error)
}

type Result struct {
	BaseURL       string         `json:"baseUrl"`
	Accounts      []Account      `json:"accounts"`
	Organizations []Organization `json:"organizations"`
	Skipped       []string       `json:"skipped,omitempty"`
}

type Account struct {
	Name           string   `json:"name"`
	Email          string   `json:"email"`
	MasterPassword string   `json:"masterPassword"`
	KDF            KDF      `json:"kdf"`
	UserID         string   `json:"userId"`
	Folders        []Folder `json:"folders"`
	Ciphers        []Cipher `json:"ciphers"`
	// ClientID and ClientSecret are the API key of the account (login with client credentials, rbw register).
	ClientID     string `json:"clientId,omitempty"`
	ClientSecret string `json:"clientSecret,omitempty"`
	// TwoFactor is set when the account needs a second factor at login.
	TwoFactor *TwoFactor `json:"twoFactor,omitempty"`
}

// TwoFactor describes the authenticator app factor of an account.
type TwoFactor struct {
	Provider string `json:"provider"`
	// Secret is the base32 TOTP secret (SHA-1, 6 digits, 30 s).
	Secret string `json:"secret"`
	// LastStep is the time step (Unix time / 30) that the server marked as used when the seed enabled the factor.
	// The server accepts only a later step for the next login.
	LastStep int64 `json:"lastStep"`
}

type Folder struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Cipher struct {
	ID             string `json:"id"`
	FolderID       string `json:"folderId,omitempty"`
	OrganizationID string `json:"organizationId,omitempty"`
	Item
}

type Organization struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	CollectionID   string   `json:"collectionId"`
	CollectionName string   `json:"collectionName"`
	Owner          string   `json:"owner"`
	Members        []string `json:"members"`
}

type accountSpec struct {
	name, password string
	email          string
	kdf            KDF
	items          func() ([]Item, error)
	twoFactor      bool
}

type live struct {
	spec     accountSpec
	email    string
	userKey  Key
	keys     *KeyPair
	token    string
	hash     string
	device   string
	result   *Account
	folderID map[string]string
}

// Run seeds an empty server. It fails with ErrAlreadySeeded when the server has the accounts already.
func Run(ctx context.Context, opt Options) (*Result, error) {
	hc := opt.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 2 * time.Minute}
	}
	logf := opt.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	c := &apiClient{base: strings.TrimRight(opt.BaseURL, "/"), hc: hc}
	res := &Result{BaseURL: c.base}

	specs := []accountSpec{
		{name: "alice", password: "alice-master-password", kdf: KDF{Type: KDFPBKDF2, Iterations: 600000}, items: aliceItems},
		{name: "bob", password: "bob-master-password", kdf: KDF{Type: KDFArgon2id, Iterations: 3, Memory: 64, Parallelism: 4},
			items: func() ([]Item, error) { return bobItems(), nil }},
		{name: "carol", password: "carol-master-password", kdf: KDF{Type: KDFPBKDF2, Iterations: 600000},
			items: func() ([]Item, error) { return carolItems(), nil }},
		{name: "dave", password: "dave-master-password", kdf: KDF{Type: KDFPBKDF2, Iterations: 600000},
			items: func() ([]Item, error) { return daveItems(), nil }, twoFactor: true},
	}

	accts := map[string]*live{}
	for _, s := range specs {
		a, err := c.createAccount(ctx, s)
		if err != nil {
			return nil, fmt.Errorf("account %s: %w", s.name, err)
		}
		logf("account %s registered (%s)", s.name, a.email)
		accts[s.name] = a
	}

	org, orgKey, err := c.createOrganization(ctx, accts["alice"], accts["carol"])
	if err != nil {
		return nil, fmt.Errorf("organization: %w", err)
	}
	logf("organization %s created, carol is a member", org.ID)
	res.Organizations = append(res.Organizations, *org)

	for _, s := range specs {
		a := accts[s.name]
		items, err := s.items()
		if err != nil {
			return nil, err
		}
		if err := c.fillVault(ctx, a, items, org, orgKey); err != nil {
			return nil, fmt.Errorf("vault of %s: %w", s.name, err)
		}
		logf("vault of %s filled: %d folders, %d ciphers", s.name, len(a.result.Folders), len(a.result.Ciphers))
		if s.twoFactor {
			tf, err := c.enableAuthenticator(ctx, a)
			if err != nil {
				return nil, fmt.Errorf("two-factor of %s: %w", s.name, err)
			}
			a.result.TwoFactor = tf
			logf("authenticator enabled for %s", s.name)
		}
		res.Accounts = append(res.Accounts, *a.result)
	}
	res.Skipped = append(res.Skipped, "email two-factor: Vaultwarden enables it only with SMTP")
	return res, nil
}

func (c *apiClient) createAccount(ctx context.Context, s accountSpec) (*live, error) {
	email := s.email
	if email == "" {
		email = s.name + "@example.com"
	}
	mk, err := MasterKey(s.password, email, s.kdf)
	if err != nil {
		return nil, err
	}
	hash, err := MasterPasswordHash(mk, s.password)
	if err != nil {
		return nil, err
	}
	device := newUUID()
	if _, err := c.login(ctx, email, hash, device); err == nil {
		return nil, ErrAlreadySeeded
	} else if he, ok := err.(*HTTPError); !ok || he.Status != http.StatusBadRequest {
		return nil, fmt.Errorf("login check: %w", err)
	}

	stretched, err := StretchKey(mk)
	if err != nil {
		return nil, err
	}
	userKey, err := NewKey()
	if err != nil {
		return nil, err
	}
	protected, err := EncryptBytes(stretched, userKey.Bytes())
	if err != nil {
		return nil, err
	}
	keys, err := NewKeyPair(userKey)
	if err != nil {
		return nil, err
	}

	var token string
	if err := c.json(ctx, http.MethodPost, "/identity/accounts/register/send-verification-email", "",
		map[string]any{"email": email, "name": strings.ToUpper(s.name[:1]) + s.name[1:] + " Test"}, &token); err != nil {
		return nil, fmt.Errorf("send-verification-email: %w", err)
	}
	body := map[string]any{
		"email":                  email,
		"emailVerificationToken": token,
		"masterPasswordHash":     hash,
		"masterPasswordHint":     nil,
		"key":                    protected,
		"kdf":                    s.kdf.Type,
		"kdfIterations":          s.kdf.Iterations,
		"kdfMemory":              nilIfZero(s.kdf.Memory),
		"kdfParallelism":         nilIfZero(s.kdf.Parallelism),
		"keys":                   map[string]string{"encryptedPrivateKey": keys.EncryptedPrivate, "publicKey": keys.PublicB64},
	}
	if err := c.json(ctx, http.MethodPost, "/identity/accounts/register/finish", "", body, nil); err != nil {
		return nil, fmt.Errorf("register/finish: %w", err)
	}

	tr, err := c.login(ctx, email, hash, device)
	if err != nil {
		return nil, fmt.Errorf("login: %w", err)
	}
	if got, err := DecryptBytes(stretched, tr.Key); err != nil || string(got) != string(userKey.Bytes()) {
		return nil, fmt.Errorf("server returned another user key (%v)", err)
	}
	var profile struct {
		ID string `json:"id"`
	}
	if err := c.json(ctx, http.MethodGet, "/api/accounts/profile", tr.AccessToken, nil, &profile); err != nil {
		return nil, fmt.Errorf("profile: %w", err)
	}
	var apiKey struct {
		APIKey string `json:"apiKey"`
	}
	if err := c.json(ctx, http.MethodPost, "/api/accounts/api-key", tr.AccessToken,
		map[string]string{"masterPasswordHash": hash}, &apiKey); err != nil {
		return nil, fmt.Errorf("api-key: %w", err)
	}
	return &live{
		spec: s, email: email, userKey: userKey, keys: keys, token: tr.AccessToken, hash: hash, device: device,
		folderID: map[string]string{},
		result: &Account{Name: s.name, Email: email, MasterPassword: s.password, KDF: s.kdf, UserID: profile.ID,
			Folders: []Folder{}, Ciphers: []Cipher{}, ClientID: "user." + profile.ID, ClientSecret: apiKey.APIKey},
	}, nil
}

// enableAuthenticator turns on the authenticator app factor with a secret that the server proposes.
func (c *apiClient) enableAuthenticator(ctx context.Context, a *live) (*TwoFactor, error) {
	var gen struct {
		Authenticator struct {
			Key string `json:"key"`
		} `json:"authenticator"`
		UserVerificationToken string `json:"userVerificationToken"`
	}
	if err := c.json(ctx, http.MethodPost, "/api/two-factor/get-authenticator", a.token,
		map[string]string{"masterPasswordHash": a.hash}, &gen); err != nil {
		return nil, fmt.Errorf("get-authenticator: %w", err)
	}
	step := TOTPStep(time.Now())
	code, err := TOTPCode(gen.Authenticator.Key, step)
	if err != nil {
		return nil, err
	}
	err = c.json(ctx, http.MethodPut, "/api/two-factor/authenticator", a.token, map[string]string{
		"key": gen.Authenticator.Key, "token": code, "userVerificationToken": gen.UserVerificationToken}, nil)
	if err != nil {
		return nil, fmt.Errorf("activate authenticator: %w", err)
	}
	return &TwoFactor{Provider: "authenticator", Secret: gen.Authenticator.Key, LastStep: step}, nil
}

func nilIfZero(i int) any {
	if i == 0 {
		return nil
	}
	return i
}

// createOrganization makes the organization of the owner and adds the member. The server has no mail,
// so an invited user with a password is in the "accepted" state at once. Only the confirm step remains.
func (c *apiClient) createOrganization(ctx context.Context, owner, member *live) (*Organization, Key, error) {
	orgKey, err := NewKey()
	if err != nil {
		return nil, Key{}, err
	}
	ownerPub, err := ParsePublicKey(owner.keys.PublicB64)
	if err != nil {
		return nil, Key{}, err
	}
	encKey, err := EncryptRSA(ownerPub, orgKey.Bytes())
	if err != nil {
		return nil, Key{}, err
	}
	orgPair, err := NewKeyPair(orgKey)
	if err != nil {
		return nil, Key{}, err
	}
	encColl, err := EncryptString(orgKey, collectionName)
	if err != nil {
		return nil, Key{}, err
	}
	var created struct {
		ID string `json:"id"`
	}
	err = c.json(ctx, http.MethodPost, "/api/organizations", owner.token, map[string]any{
		"name": orgName, "billingEmail": owner.email, "collectionName": encColl, "key": encKey, "planType": 0,
		"keys": map[string]string{"encryptedPrivateKey": orgPair.EncryptedPrivate, "publicKey": orgPair.PublicB64},
	}, &created)
	if err != nil {
		return nil, Key{}, fmt.Errorf("create: %w", err)
	}
	org := &Organization{ID: created.ID, Name: orgName, CollectionName: collectionName, Owner: owner.spec.name}

	var colls struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := c.json(ctx, http.MethodGet, "/api/organizations/"+org.ID+"/collections", owner.token, nil, &colls); err != nil {
		return nil, Key{}, fmt.Errorf("list collections: %w", err)
	}
	if len(colls.Data) != 1 {
		return nil, Key{}, fmt.Errorf("expected 1 collection, got %d", len(colls.Data))
	}
	org.CollectionID = colls.Data[0].ID

	err = c.json(ctx, http.MethodPost, "/api/organizations/"+org.ID+"/users/invite", owner.token, map[string]any{
		"emails": []string{member.email}, "type": 2, "groups": []string{}, "permissions": map[string]any{},
		"collections": []map[string]any{{"id": org.CollectionID, "readOnly": false, "hidePasswords": false, "manage": false}},
	}, nil)
	if err != nil {
		return nil, Key{}, fmt.Errorf("invite: %w", err)
	}
	var members struct {
		Data []struct {
			ID     string `json:"id"`
			Email  string `json:"email"`
			Status int    `json:"status"`
		} `json:"data"`
	}
	if err := c.json(ctx, http.MethodGet, "/api/organizations/"+org.ID+"/users", owner.token, nil, &members); err != nil {
		return nil, Key{}, fmt.Errorf("list members: %w", err)
	}
	memberID := ""
	for _, m := range members.Data {
		if strings.EqualFold(m.Email, member.email) {
			memberID = m.ID
		}
	}
	if memberID == "" {
		return nil, Key{}, fmt.Errorf("invited member %s not listed", member.email)
	}
	memberPub, err := ParsePublicKey(member.keys.PublicB64)
	if err != nil {
		return nil, Key{}, err
	}
	encForMember, err := EncryptRSA(memberPub, orgKey.Bytes())
	if err != nil {
		return nil, Key{}, err
	}
	err = c.json(ctx, http.MethodPost, "/api/organizations/"+org.ID+"/users/"+memberID+"/confirm", owner.token,
		map[string]any{"key": encForMember}, nil)
	if err != nil {
		return nil, Key{}, fmt.Errorf("confirm: %w", err)
	}
	org.Members = []string{owner.spec.name, member.spec.name}
	return org, orgKey, nil
}

func (c *apiClient) fillVault(ctx context.Context, a *live, items []Item, org *Organization, orgKey Key) error {
	var names []string
	for _, it := range items {
		if it.Folder != "" && a.folderID[it.Folder] == "" {
			a.folderID[it.Folder] = "pending"
			names = append(names, it.Folder)
		}
	}
	for _, n := range names {
		enc, err := EncryptString(a.userKey, n)
		if err != nil {
			return err
		}
		var f struct {
			ID string `json:"id"`
		}
		if err := c.json(ctx, http.MethodPost, "/api/folders", a.token, map[string]string{"name": enc}, &f); err != nil {
			return fmt.Errorf("folder %q: %w", n, err)
		}
		a.folderID[n] = f.ID
		a.result.Folders = append(a.result.Folders, Folder{ID: f.ID, Name: n})
	}

	for _, it := range items {
		inOrg := it.Org != ""
		parent := a.userKey
		if inOrg {
			parent = orgKey
		}
		body, err := cipherJSON(parent, it)
		if err == nil {
			body["encryptedFor"] = a.result.UserID
		}
		if err != nil {
			return fmt.Errorf("cipher %q: %w", it.Name, err)
		}
		if f := a.folderID[it.Folder]; f != "" {
			body["folderId"] = f
		}
		var created struct {
			ID string `json:"id"`
		}
		if inOrg {
			body["organizationId"] = org.ID
			err = c.json(ctx, http.MethodPost, "/api/ciphers/create", a.token,
				map[string]any{"cipher": body, "collectionIds": []string{org.CollectionID}}, &created)
		} else {
			err = c.json(ctx, http.MethodPost, "/api/ciphers", a.token, body, &created)
		}
		if err != nil {
			return fmt.Errorf("cipher %q: %w", it.Name, err)
		}
		if it.Deleted {
			if err := c.json(ctx, http.MethodPut, "/api/ciphers/"+created.ID+"/delete", a.token, nil, nil); err != nil {
				return fmt.Errorf("soft delete %q: %w", it.Name, err)
			}
		}
		rc := Cipher{ID: created.ID, FolderID: a.folderID[it.Folder], Item: it}
		if inOrg {
			rc.OrganizationID = org.ID
		}
		a.result.Ciphers = append(a.result.Ciphers, rc)
	}
	return nil
}

// cipherJSON builds the request body of one cipher. All strings are cipherstrings.
func cipherJSON(parent Key, it Item) (map[string]any, error) {
	body := map[string]any{"type": it.Type, "favorite": false, "reprompt": it.Reprompt, "key": nil}
	k := parent
	if it.ItemKey {
		ik, err := NewKey()
		if err != nil {
			return nil, err
		}
		if body["key"], err = EncryptBytes(parent, ik.Bytes()); err != nil {
			return nil, err
		}
		k = ik
	}
	e := encoder{key: k}
	body["name"] = e.must(it.Name)
	body["notes"] = e.opt(it.Notes)

	switch it.Type {
	case TypeLogin:
		l := it.Login
		uris := []map[string]any{}
		for _, u := range l.URIs {
			uris = append(uris, map[string]any{"uri": e.opt(u.URI), "match": u.Match, "uriChecksum": nil})
		}
		body["login"] = map[string]any{
			"username": e.opt(l.Username), "password": e.opt(l.Password), "totp": e.opt(l.TOTP),
			"uris": uris, "passwordRevisionDate": nil, "autofillOnPageLoad": nil,
		}
	case TypeSecureNote:
		body["secureNote"] = map[string]any{"type": 0}
	case TypeCard:
		c := it.Card
		body["card"] = map[string]any{
			"cardholderName": e.opt(c.CardholderName), "brand": e.opt(c.Brand), "number": e.opt(c.Number),
			"expMonth": e.opt(c.ExpMonth), "expYear": e.opt(c.ExpYear), "code": e.opt(c.Code),
		}
	case TypeIdentity:
		i := it.Identity
		body["identity"] = map[string]any{
			"title": e.opt(i.Title), "firstName": e.opt(i.FirstName), "middleName": e.opt(i.MiddleName),
			"lastName": e.opt(i.LastName), "address1": e.opt(i.Address1), "address2": e.opt(i.Address2),
			"address3": e.opt(i.Address3), "city": e.opt(i.City), "state": e.opt(i.State),
			"postalCode": e.opt(i.PostalCode), "country": e.opt(i.Country), "company": e.opt(i.Company),
			"email": e.opt(i.Email), "phone": e.opt(i.Phone), "ssn": e.opt(i.SSN), "username": e.opt(i.Username),
			"passportNumber": e.opt(i.PassportNumber), "licenseNumber": e.opt(i.LicenseNumber),
		}
	case TypeSSHKey:
		s := it.SSHKey
		body["sshKey"] = map[string]any{
			"privateKey": e.must(s.PrivateKey), "publicKey": e.must(s.PublicKey), "keyFingerprint": e.must(s.KeyFingerprint),
		}
	default:
		return nil, fmt.Errorf("unknown type %d", it.Type)
	}

	if len(it.Fields) > 0 {
		fields := []map[string]any{}
		for _, f := range it.Fields {
			fm := map[string]any{"type": f.Type, "name": e.must(f.Name), "value": e.opt(f.Value), "linkedId": nil}
			if f.Type == FieldLinked {
				fm["linkedId"] = f.LinkedID
			}
			fields = append(fields, fm)
		}
		body["fields"] = fields
	}
	if len(it.History) > 0 {
		hist := []map[string]any{}
		for _, h := range it.History {
			hist = append(hist, map[string]any{"password": e.must(h.Password), "lastUsedDate": h.LastUsedDate})
		}
		body["passwordHistory"] = hist
	}
	return body, e.err
}

// encoder encrypts strings and keeps the first error.
type encoder struct {
	key Key
	err error
}

// must encrypts the string, also when it is empty.
func (e *encoder) must(s string) string {
	cs, err := EncryptString(e.key, s)
	if err != nil && e.err == nil {
		e.err = err
	}
	return cs
}

// opt returns nil for an empty string, like the official clients.
func (e *encoder) opt(s string) any {
	if s == "" {
		return nil
	}
	return e.must(s)
}

var orgDeleteButton = regexp.MustCompile(`data-vw-org-uuid="([0-9a-f-]{36})" data-vw-org-name="` + orgName + `"`)

// Reset deletes the seed accounts through the admin panel, so that Run can seed again.
func Reset(ctx context.Context, opt Options, adminToken string) error {
	hc := http.Client{Timeout: 2 * time.Minute}
	if opt.HTTPClient != nil {
		hc = *opt.HTTPClient
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return err
	}
	hc.Jar = jar
	c := &apiClient{base: strings.TrimRight(opt.BaseURL, "/"), hc: &hc}
	form := url.Values{"token": {adminToken}}
	if _, err := c.doRaw(ctx, http.MethodPost, "/admin", "", "application/x-www-form-urlencoded",
		strings.NewReader(form.Encode()), nil); err != nil {
		return fmt.Errorf("admin login: %w", err)
	}
	page, err := c.doRaw(ctx, http.MethodGet, "/admin/organizations/overview", "", "", nil, nil)
	if err != nil {
		return fmt.Errorf("list organizations: %w", err)
	}
	for _, m := range orgDeleteButton.FindAllSubmatch(page, -1) {
		if err := c.json(ctx, http.MethodPost, "/admin/organizations/"+string(m[1])+"/delete", "", nil, nil); err != nil {
			return fmt.Errorf("delete organization %s: %w", m[1], err)
		}
	}
	var users []struct {
		ID    string `json:"id"`
		Email string `json:"email"`
	}
	if err := c.json(ctx, http.MethodGet, "/admin/users", "", nil, &users); err != nil {
		return fmt.Errorf("list users: %w", err)
	}
	for _, u := range users {
		if !strings.HasSuffix(u.Email, "@example.com") {
			continue
		}
		if err := c.json(ctx, http.MethodPost, "/admin/users/"+u.ID+"/delete", "", nil, nil); err != nil {
			return fmt.Errorf("delete %s: %w", u.Email, err)
		}
	}
	return nil
}

// WriteJSON is a helper for programs that store the result.
func (r *Result) WriteJSON() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }
