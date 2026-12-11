package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/zeylos/gbw/internal/db"
)

// CipherWrite is the content of an add or edit call. Every string is already a cipherstring, except FolderID, OrgID and EncryptedFor.
type CipherWrite struct {
	Type     string // db.TypeLogin, db.TypeCard, db.TypeIdentity or db.TypeSecureNote
	Name     string
	Notes    *string
	FolderID *string
	OrgID    *string // edit only
	Login    *db.Login
	Card     *db.Card
	Identity *db.Identity
	// Key is the per-item key of the entry, as stored. Edit only: the server replaces the stored key with the
	// request value, so an edit without it destroys the item key. rbw has this defect.
	Key *string
	// Fields and History are for edit only, as in rbw.
	Fields  []db.Field
	History []db.HistoryEntry
	// EncryptedFor is the user id. Vaultwarden 1.37 refuses a write without it. When empty, the id comes from the access token.
	EncryptedFor string
}

type wireURI struct {
	Uri   *string
	Match *int
}

type wireLogin struct {
	Username *string
	Password *string
	Totp     *string
	Uris     []wireURI
}

type wireCard struct {
	CardholderName, Number, Brand, ExpMonth, ExpYear, Code *string
}

type wireIdentity struct {
	Title, FirstName, MiddleName, LastName, Address1, Address2, Address3, City, State *string
	PostalCode, Country, Phone, Email, SSN, LicenseNumber, PassportNumber, Username   *string
}

type wireField struct {
	Type     *int
	Name     *string
	Value    *string
	LinkedId *uint16
}

type wireHistory struct {
	LastUsedDate string
	Password     string
}

// ciphersPost has the fields of rbw CiphersPostReq. Absent values are null, as in rbw.
type ciphersPost struct {
	Type         int           `json:"type"`
	FolderID     *string       `json:"folderId"`
	Name         string        `json:"name"`
	Notes        *string       `json:"notes"`
	Login        *wireLogin    `json:"login"`
	Card         *wireCard     `json:"card"`
	Identity     *wireIdentity `json:"identity"`
	SecureNote   *struct{}     `json:"secureNote"`
	EncryptedFor *string       `json:"encryptedFor,omitempty"`
}

// ciphersPut has the fields of rbw CiphersPutReq.
type ciphersPut struct {
	Type            int           `json:"type"`
	FolderID        *string       `json:"folderId"`
	OrganizationID  *string       `json:"organizationId"`
	Name            string        `json:"name"`
	Notes           *string       `json:"notes"`
	Login           *wireLogin    `json:"login"`
	Card            *wireCard     `json:"card"`
	Identity        *wireIdentity `json:"identity"`
	Fields          []wireField   `json:"fields"`
	SecureNote      *struct{}     `json:"secureNote"`
	PasswordHistory []wireHistory `json:"passwordHistory"`
	Key             *string       `json:"key,omitempty"`
	EncryptedFor    *string       `json:"encryptedFor,omitempty"`
}

func cipherTypeNumber(t string) (int, error) {
	switch t {
	case db.TypeLogin:
		return 1, nil
	case db.TypeSecureNote:
		return 2, nil
	case db.TypeCard:
		return 3, nil
	case db.TypeIdentity:
		return 4, nil
	}
	return 0, fmt.Errorf("api: cipher type %q cannot be written", t)
}

type wireData struct {
	login      *wireLogin
	card       *wireCard
	identity   *wireIdentity
	secureNote *struct{}
}

func buildData(w *CipherWrite) (wireData, error) {
	var d wireData
	switch w.Type {
	case db.TypeLogin:
		if w.Login == nil {
			return d, fmt.Errorf("api: login entry without login data")
		}
		l := &wireLogin{Username: w.Login.Username, Password: w.Login.Password, Totp: w.Login.TOTP}
		for _, u := range w.Login.URIs {
			l.Uris = append(l.Uris, wireURI{Uri: u.URI, Match: u.MatchType})
		}
		d.login = l
	case db.TypeCard:
		if w.Card == nil {
			return d, fmt.Errorf("api: card entry without card data")
		}
		k := w.Card
		d.card = &wireCard{k.CardholderName, k.Number, k.Brand, k.ExpMonth, k.ExpYear, k.Code}
	case db.TypeIdentity:
		if w.Identity == nil {
			return d, fmt.Errorf("api: identity entry without identity data")
		}
		k := w.Identity
		d.identity = &wireIdentity{k.Title, k.FirstName, k.MiddleName, k.LastName, k.Address1, k.Address2, k.Address3, k.City, k.State,
			k.PostalCode, k.Country, k.Phone, k.Email, k.SSN, k.LicenseNumber, k.PassportNumber, k.Username}
	case db.TypeSecureNote:
		d.secureNote = &struct{}{}
	default:
		return d, fmt.Errorf("api: cipher type %q cannot be written", w.Type)
	}
	return d, nil
}

func encryptedFor(w *CipherWrite, access string) *string {
	id := w.EncryptedFor
	if id == "" {
		id = SubjectFromToken(access)
	}
	if id == "" || !ValidID(id) {
		return nil
	}
	return &id
}

// SubjectFromToken returns the sub claim of a JWT access token without checking the signature, or "".
func SubjectFromToken(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return ""
	}
	var claims struct {
		Sub string `json:"sub"`
	}
	if json.Unmarshal(raw, &claims) != nil || !ValidID(claims.Sub) {
		return ""
	}
	return claims.Sub
}

// AddCipher creates a cipher: POST /ciphers. rbw hardcodes type 1 in the body; gbw sends the real type.
func (c *Client) AddCipher(ctx context.Context, access string, w CipherWrite) error {
	n, err := cipherTypeNumber(w.Type)
	if err != nil {
		return err
	}
	d, err := buildData(&w)
	if err != nil {
		return err
	}
	body, err := json.Marshal(ciphersPost{Type: n, FolderID: w.FolderID, Name: w.Name, Notes: w.Notes,
		Login: d.login, Card: d.card, Identity: d.identity, SecureNote: d.secureNote, EncryptedFor: encryptedFor(&w, access)})
	if err != nil {
		return err
	}
	return c.statusOnly(ctx, jsonRequest(http.MethodPost, c.apiURL("/ciphers"), body, access))
}

// EditCipher replaces a cipher: PUT /ciphers/{id}.
func (c *Client) EditCipher(ctx context.Context, access, id string, w CipherWrite) error {
	n, err := cipherTypeNumber(w.Type)
	if err != nil {
		return err
	}
	d, err := buildData(&w)
	if err != nil {
		return err
	}
	p := ciphersPut{Type: n, FolderID: w.FolderID, OrganizationID: w.OrgID, Name: w.Name, Notes: w.Notes,
		Login: d.login, Card: d.card, Identity: d.identity, SecureNote: d.secureNote,
		Fields: []wireField{}, PasswordHistory: []wireHistory{}, Key: w.Key, EncryptedFor: encryptedFor(&w, access)}
	for _, f := range w.Fields {
		p.Fields = append(p.Fields, wireField{Type: f.Type, Name: f.Name, Value: f.Value, LinkedId: f.LinkedID})
	}
	for _, h := range w.History {
		p.PasswordHistory = append(p.PasswordHistory, wireHistory{LastUsedDate: h.LastUsedDate, Password: h.Password})
	}
	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return c.statusOnly(ctx, jsonRequest(http.MethodPut, c.apiURL("/ciphers/"+url.PathEscape(id)), body, access))
}

// RemoveCipher deletes a cipher for good: DELETE /ciphers/{id}.
func (c *Client) RemoveCipher(ctx context.Context, access, id string) error {
	return c.statusOnly(ctx, jsonRequest(http.MethodDelete, c.apiURL("/ciphers/"+url.PathEscape(id)), nil, access))
}

// TrashCipher moves a cipher to the trash: PUT /ciphers/{id}/delete.
func (c *Client) TrashCipher(ctx context.Context, access, id string) error {
	return c.statusOnly(ctx, jsonRequest(http.MethodPut, c.apiURL("/ciphers/"+url.PathEscape(id)+"/delete"), nil, access))
}

func (c *Client) statusOnly(ctx context.Context, req request) error {
	r, err := c.send(ctx, req)
	if err != nil {
		return err
	}
	if r.status != http.StatusOK {
		return statusError(r.status)
	}
	return nil
}

// Folders lists the folders: GET /folders. Names are encrypted.
func (c *Client) Folders(ctx context.Context, access string) ([]Folder, error) {
	r, err := c.send(ctx, jsonRequest(http.MethodGet, c.apiURL("/folders"), nil, access))
	if err != nil {
		return nil, err
	}
	if r.status != http.StatusOK {
		return nil, statusError(r.status)
	}
	var res struct{ Data []rawFolder }
	if err := json.Unmarshal(r.body, &res); err != nil {
		return nil, fmt.Errorf("%w: folders: %v", ErrBadResponse, err)
	}
	out := make([]Folder, 0, len(res.Data))
	for _, f := range res.Data {
		if f.ID == nil || f.Name == nil || !ValidID(*f.ID) {
			return nil, fmt.Errorf("%w: folders: invalid folder", ErrBadResponse)
		}
		out = append(out, Folder{ID: *f.ID, Name: *f.Name})
	}
	return out, nil
}

// CreateFolder creates a folder: POST /folders. The name is a cipherstring. It returns the new id.
func (c *Client) CreateFolder(ctx context.Context, access, name string) (string, error) {
	body, _ := json.Marshal(struct {
		Name string `json:"name"`
	}{name})
	r, err := c.send(ctx, jsonRequest(http.MethodPost, c.apiURL("/folders"), body, access))
	if err != nil {
		return "", err
	}
	if r.status != http.StatusOK {
		return "", statusError(r.status)
	}
	var res rawFolder
	if err := json.Unmarshal(r.body, &res); err != nil || res.ID == nil || !ValidID(*res.ID) {
		return "", fmt.Errorf("%w: create folder: no id", ErrBadResponse)
	}
	return *res.ID, nil
}
