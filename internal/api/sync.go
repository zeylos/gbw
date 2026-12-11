package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"

	"github.com/zeylos/gbw/internal/db"
)

// Folder is a vault folder. Name is still encrypted.
type Folder struct {
	ID   string
	Name string
}

// SyncResult is the content of the sync response. Nothing in it is decrypted.
type SyncResult struct {
	Key   string // protected user key; empty when the profile has none
	Email string // profile email
	// PRFOptions are the passkey key sets of the server, at most db.MaxPRFOptions.
	PRFOptions []db.PRFOption
	PrivateKey string            // protected RSA private key
	OrgKeys    map[string]string // organization id to RSA-encrypted key
	Folders    []Folder
	Entries    []db.Entry
	// Warnings lists each skipped cipher, folder, or organization, and each other problem that did not stop the sync.
	Warnings []string
}

const maxWarnings = 1000

type warnList struct {
	list []string
	more int
}

func (w *warnList) add(format string, a ...any) {
	if len(w.list) >= maxWarnings {
		w.more++
		return
	}
	w.list = append(w.list, fmt.Sprintf(format, a...))
}

func (w *warnList) result() []string {
	if w.more > 0 {
		return append(w.list, fmt.Sprintf("%d more warnings are not shown", w.more))
	}
	return w.list
}

// intVal accepts only a JSON integer literal.
type intVal struct{ v int }

func (i *intVal) UnmarshalJSON(b []byte) error {
	n, err := strconv.ParseInt(string(b), 10, 32)
	if err != nil {
		return fmt.Errorf("not an integer")
	}
	i.v = int(n)
	return nil
}

type rawCipher struct {
	ID              *string
	FolderID        *string `json:"FolderId"`
	OrganizationID  *string `json:"OrganizationId"`
	Name            *string
	Login           *rawLogin
	Card            *rawCard
	Identity        *rawIdentity
	SecureNote      *struct{}
	SSHKey          *rawSSHKey `json:"SshKey"`
	Notes           *string
	PasswordHistory []rawHistory
	Fields          []rawField
	DeletedDate     *string
	Key             *string
	Reprompt        *intVal
}

type rawLogin struct {
	Username *string
	Password *string
	Totp     *string
	Uris     []rawURI
}

type rawURI struct {
	Uri   *string
	Match *intVal
}

type rawCard struct {
	CardholderName, Number, Brand, ExpMonth, ExpYear, Code *string
}

type rawIdentity struct {
	Title, FirstName, MiddleName, LastName, Address1, Address2, Address3, City, State *string
	PostalCode, Country, Phone, Email, SSN, LicenseNumber, PassportNumber, Username   *string
}

type rawSSHKey struct {
	PrivateKey, PublicKey, Fingerprint, KeyFingerprint *string
}

type rawField struct {
	Type     *intVal
	Name     *string
	Value    *string
	LinkedID *intVal `json:"LinkedId"`
}

type rawHistory struct {
	LastUsedDate *string
	Password     *string
}

type rawFolder struct {
	ID   *string
	Name *string
}

// ValidID reports whether s can serve as a Bitwarden object id: 1 to 64 characters of [A-Za-z0-9_-].
func ValidID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

var linkedIDs = func() map[int]bool {
	m := map[int]bool{100: true, 101: true}
	for _, r := range [][2]int{{300, 305}, {400, 418}} {
		for i := r[0]; i <= r[1]; i++ {
			m[i] = true
		}
	}
	return m
}()

func optID(s *string) (*string, bool) {
	if s == nil {
		return nil, true
	}
	return s, ValidID(*s)
}

// Sync downloads the vault. It uses the Bitwarden-Client-Version that rbw uses for sync.
// A cipher that gbw cannot read is skipped and listed in Warnings.
func (c *Client) Sync(ctx context.Context, access string) (*SyncResult, error) {
	r, err := c.send(ctx, request{method: http.MethodGet, url: c.apiURL("/sync"), access: access, version: SyncClientVersion, limit: MaxSyncResponse})
	if err != nil {
		return nil, err
	}
	if r.status != http.StatusOK {
		return nil, statusError(r.status)
	}
	return DecodeSync(r.body)
}

// DecodeSync converts a sync response body. It never panics.
func DecodeSync(body []byte) (*SyncResult, error) {
	var top struct {
		Ciphers []json.RawMessage
		Profile json.RawMessage
		Folders []json.RawMessage
		// UserDecryption matches the key userDecryption of both servers without regard to case.
		UserDecryption json.RawMessage
	}
	if err := json.Unmarshal(body, &top); err != nil {
		return nil, fmt.Errorf("%w: sync: %v", ErrBadResponse, err)
	}
	if top.Ciphers == nil || len(top.Profile) == 0 {
		return nil, fmt.Errorf("%w: sync: no ciphers or no profile", ErrBadResponse)
	}
	var w warnList
	res := &SyncResult{OrgKeys: map[string]string{}}

	var prof struct {
		Key           *string
		PrivateKey    *string
		Email         *string
		Organizations []json.RawMessage
	}
	if err := json.Unmarshal(top.Profile, &prof); err != nil {
		return nil, fmt.Errorf("%w: sync profile: %v", ErrBadResponse, err)
	}
	if prof.PrivateKey == nil || *prof.PrivateKey == "" {
		return nil, fmt.Errorf("%w: sync profile: no PrivateKey", ErrBadResponse)
	}
	if prof.Key != nil {
		res.Key = *prof.Key
	}
	if prof.Email != nil {
		res.Email = *prof.Email
	}
	res.PrivateKey = *prof.PrivateKey
	res.PRFOptions = decodePRFOptions(top.UserDecryption, &w)
	for i, raw := range prof.Organizations {
		var ok struct {
			ID  *string
			Key *string
		}
		if json.Unmarshal(raw, &ok) != nil || ok.ID == nil || ok.Key == nil || !ValidID(*ok.ID) || *ok.Key == "" {
			w.add("organization #%d skipped: invalid", i)
			continue
		}
		res.OrgKeys[*ok.ID] = *ok.Key
	}

	folderNames := map[string]string{}
	for i, raw := range top.Folders {
		var f rawFolder
		if json.Unmarshal(raw, &f) != nil || f.ID == nil || f.Name == nil || !ValidID(*f.ID) {
			w.add("folder #%d skipped: invalid", i)
			continue
		}
		res.Folders = append(res.Folders, Folder{ID: *f.ID, Name: *f.Name})
		folderNames[*f.ID] = *f.Name
	}

	seen := map[string]bool{}
	for i, raw := range top.Ciphers {
		var c rawCipher
		if err := json.Unmarshal(raw, &c); err != nil {
			w.add("cipher #%d skipped: %v", i, err)
			continue
		}
		e, skip, reason := c.toEntry(folderNames)
		label := "#" + strconv.Itoa(i)
		if c.ID != nil && ValidID(*c.ID) {
			label = *c.ID
		}
		switch {
		case reason != "":
			w.add("cipher %s skipped: %s", label, reason)
		case skip:
		case seen[e.ID]:
			w.add("cipher %s skipped: duplicate id", label)
		default:
			seen[e.ID] = true
			res.Entries = append(res.Entries, *e)
		}
	}
	res.Warnings = w.result()
	return res, nil
}

// toEntry converts like rbw SyncResCipher::to_entry. skip is true for a deleted cipher. A non-empty reason skips the cipher with a warning.
func (c *rawCipher) toEntry(folders map[string]string) (e *db.Entry, skip bool, reason string) {
	if c.DeletedDate != nil {
		return nil, true, ""
	}
	if c.ID == nil || !ValidID(*c.ID) {
		return nil, false, "missing or invalid id"
	}
	if c.Name == nil {
		return nil, false, "no name"
	}
	if c.Reprompt == nil || (c.Reprompt.v != 0 && c.Reprompt.v != 1) {
		return nil, false, "unknown reprompt value"
	}
	folderID, ok := optID(c.FolderID)
	if !ok {
		return nil, false, "invalid folder id"
	}
	orgID, ok := optID(c.OrganizationID)
	if !ok {
		return nil, false, "invalid organization id"
	}
	out := &db.Entry{
		ID: *c.ID, OrgID: orgID, FolderID: folderID, Name: *c.Name,
		Notes: c.Notes, Key: c.Key, MasterPasswordReprompt: c.Reprompt.v == 1,
	}
	if folderID != nil {
		if n, found := folders[*folderID]; found {
			out.Folder = &n
		}
	}
	for _, h := range c.PasswordHistory {
		if h.Password != nil && h.LastUsedDate != nil {
			out.History = append(out.History, db.HistoryEntry{LastUsedDate: *h.LastUsedDate, Password: *h.Password})
		}
	}
	for _, f := range c.Fields {
		df := db.Field{Name: f.Name, Value: f.Value}
		if f.Type != nil {
			if f.Type.v < 0 || f.Type.v > 3 {
				return nil, false, "unknown custom field type"
			}
			t := f.Type.v
			df.Type = &t
		}
		if f.LinkedID != nil {
			if !linkedIDs[f.LinkedID.v] {
				return nil, false, "unknown linked id"
			}
			l := uint16(f.LinkedID.v)
			df.LinkedID = &l
		}
		out.Fields = append(out.Fields, df)
	}
	switch {
	case c.Login != nil:
		out.Type = db.TypeLogin
		l := &db.Login{Username: c.Login.Username, Password: c.Login.Password, TOTP: c.Login.Totp}
		for _, u := range c.Login.Uris {
			if u.Uri == nil {
				continue
			}
			du := db.URI{URI: u.Uri}
			if u.Match != nil {
				if u.Match.v < 0 || u.Match.v > 5 {
					return nil, false, "unknown URI match type"
				}
				m := u.Match.v
				du.MatchType = &m
			}
			l.URIs = append(l.URIs, du)
		}
		out.Login = l
	case c.Card != nil:
		out.Type = db.TypeCard
		k := c.Card
		out.Card = &db.Card{CardholderName: k.CardholderName, Number: k.Number, Brand: k.Brand, ExpMonth: k.ExpMonth, ExpYear: k.ExpYear, Code: k.Code}
	case c.Identity != nil:
		out.Type = db.TypeIdentity
		k := c.Identity
		out.Identity = &db.Identity{
			Title: k.Title, FirstName: k.FirstName, MiddleName: k.MiddleName, LastName: k.LastName,
			Address1: k.Address1, Address2: k.Address2, Address3: k.Address3, City: k.City, State: k.State,
			PostalCode: k.PostalCode, Country: k.Country, Phone: k.Phone, Email: k.Email, SSN: k.SSN,
			LicenseNumber: k.LicenseNumber, PassportNumber: k.PassportNumber, Username: k.Username,
		}
	case c.SecureNote != nil:
		out.Type = db.TypeSecureNote
	case c.SSHKey != nil:
		out.Type = db.TypeSSHKey
		k := c.SSHKey
		fp := k.Fingerprint
		if fp == nil {
			fp = k.KeyFingerprint
		}
		out.SSHKey = &db.SSHKey{PrivateKey: k.PrivateKey, PublicKey: k.PublicKey, Fingerprint: fp}
	default:
		return nil, false, "unknown cipher type"
	}
	return out, false, ""
}

// decodePRFOptions reads userDecryption.webAuthnPrfOptions. An invalid entry, a repeated credential id, and
// an entry over the limit of db.MaxPRFOptions are skipped with a warning.
func decodePRFOptions(raw json.RawMessage, w *warnList) []db.PRFOption {
	if len(raw) == 0 {
		return nil
	}
	var ud struct {
		WebAuthnPrfOptions []json.RawMessage
	}
	if err := json.Unmarshal(raw, &ud); err != nil {
		w.add("userDecryption skipped: invalid")
		return nil
	}
	var out []db.PRFOption
	seen := map[string]bool{}
	for i, item := range ud.WebAuthnPrfOptions {
		var o struct {
			EncryptedPrivateKey *string
			EncryptedUserKey    *string
			CredentialID        *string `json:"CredentialId"`
		}
		if json.Unmarshal(item, &o) != nil {
			w.add("PRF option #%d skipped: invalid", i)
			continue
		}
		opt, ok := newPRFOption(o.CredentialID, o.EncryptedPrivateKey, o.EncryptedUserKey)
		switch {
		case !ok:
			w.add("PRF option #%d skipped: invalid", i)
		case seen[opt.CredentialID]:
			w.add("PRF option #%d skipped: duplicate credential id", i)
		case len(out) >= db.MaxPRFOptions:
			w.add("PRF option #%d skipped: more than %d options", i, db.MaxPRFOptions)
		default:
			seen[opt.CredentialID] = true
			out = append(out, opt)
		}
	}
	return out
}
