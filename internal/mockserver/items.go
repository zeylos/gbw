package mockserver

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/zeylos/gbw/internal/testutil/seed"
)

// AddFolder creates a folder and returns its id. The name is plain text: the server encrypts it.
func (a *Account) AddFolder(name string) string {
	a.srv.t.Helper()
	enc, err := seed.EncryptString(a.userKey, name)
	must(a.srv.t, err)
	a.srv.mu.Lock()
	defer a.srv.mu.Unlock()
	return a.srv.newFolder(a, enc)["id"].(string)
}

func (s *Server) newFolder(a *Account, encName string) obj {
	f := obj{"id": newUUID(), "name": encName, "object": "folder", "revisionDate": timestamp(s.Now())}
	a.folders = append(a.folders, f)
	return f
}

// AddLogin adds a login to the account and returns its id.
func (a *Account) AddLogin(name, user, password string, uris ...string) string {
	l := &seed.Login{Username: user, Password: password}
	for _, u := range uris {
		l.URIs = append(l.URIs, seed.URI{URI: u})
	}
	return a.AddItem(seed.Item{Type: seed.TypeLogin, Name: name, Login: l})
}

// AddNote adds a secure note.
func (a *Account) AddNote(name, notes string) string {
	return a.AddItem(seed.Item{Type: seed.TypeSecureNote, Name: name, Notes: notes})
}

// AddCard adds a card.
func (a *Account) AddCard(name string, c seed.Card) string {
	return a.AddItem(seed.Item{Type: seed.TypeCard, Name: name, Card: &c})
}

// AddIdentity adds an identity.
func (a *Account) AddIdentity(name string, i seed.Identity) string {
	return a.AddItem(seed.Item{Type: seed.TypeIdentity, Name: name, Identity: &i})
}

// AddSSHKey adds an SSH key.
func (a *Account) AddSSHKey(name string, k seed.SSHKey) string {
	return a.AddItem(seed.Item{Type: seed.TypeSSHKey, Name: name, SSHKey: &k})
}

// AddItem adds any item. Item.Folder names a folder, which the call creates when it is missing.
// Item.Org is ignored: use Org.AddItem for an organization item.
func (a *Account) AddItem(it seed.Item) string {
	a.srv.t.Helper()
	body, err := encryptItem(a.userKey, it)
	must(a.srv.t, err)
	a.srv.mu.Lock()
	defer a.srv.mu.Unlock()
	if it.Folder != "" {
		body["folderId"] = a.srv.folderByName(a, it.Folder)
	}
	w := a.srv.newCipher(body, it.Deleted)
	a.ciphers = append(a.ciphers, w)
	return w["id"].(string)
}

// folderByName must run with the server lock held.
func (s *Server) folderByName(a *Account, name string) string {
	for _, f := range a.folders {
		if pt, err := seed.DecryptString(a.userKey, f["name"].(string)); err == nil && pt == name {
			return f["id"].(string)
		}
	}
	enc, err := seed.EncryptString(a.userKey, name)
	must(s.t, err)
	return s.newFolder(a, enc)["id"].(string)
}

func (s *Server) newCipher(body obj, deleted bool) obj {
	now := timestamp(s.Now())
	w := blankCipher(newUUID(), now)
	applyCipherBody(w, body)
	if oid, ok := body["organizationId"].(string); ok && oid != "" {
		w["organizationId"] = oid
	}
	if deleted {
		w["deletedDate"] = now
	}
	return w
}

func blankCipher(id, now string) obj {
	return obj{
		"archivedDate": nil, "attachments": nil, "bankAccount": nil, "card": nil, "collectionIds": []any{},
		"creationDate": now, "deletedDate": nil, "driversLicense": nil, "edit": true, "favorite": false,
		"fields": []any{}, "folderId": nil, "id": id, "identity": nil, "key": nil, "login": nil, "name": nil,
		"notes": nil, "object": "cipherDetails", "organizationId": nil, "organizationUseTotp": true,
		"passport": nil, "passwordHistory": []any{}, "permissions": obj{"delete": true, "restore": true},
		"reprompt": 0, "revisionDate": now, "secureNote": nil, "sshKey": nil, "type": 1, "viewPassword": true,
	}
}

// encryptItem builds the request body of a cipher, as an official client does.
func encryptItem(parent seed.Key, it seed.Item) (obj, error) {
	body := obj{"type": it.Type, "favorite": false, "reprompt": it.Reprompt, "key": nil}
	k := parent
	var firstErr error
	if it.ItemKey {
		ik, err := seed.NewKey()
		if err != nil {
			return nil, err
		}
		cs, err := seed.EncryptBytes(parent, ik.Bytes())
		if err != nil {
			return nil, err
		}
		body["key"], k = cs, ik
	}
	must := func(s string) string {
		cs, err := seed.EncryptString(k, s)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		return cs
	}
	opt := func(s string) any {
		if s == "" {
			return nil
		}
		return must(s)
	}
	body["name"] = must(it.Name)
	body["notes"] = opt(it.Notes)
	switch it.Type {
	case seed.TypeLogin:
		l := it.Login
		if l == nil {
			l = &seed.Login{}
		}
		uris := []any{}
		for _, u := range l.URIs {
			uris = append(uris, obj{"uri": opt(u.URI), "match": u.Match, "uriChecksum": nil})
		}
		body["login"] = obj{"username": opt(l.Username), "password": opt(l.Password), "totp": opt(l.TOTP), "uris": uris}
	case seed.TypeSecureNote:
		body["secureNote"] = obj{"type": 0}
	case seed.TypeCard:
		c := it.Card
		body["card"] = obj{
			"cardholderName": opt(c.CardholderName), "brand": opt(c.Brand), "number": opt(c.Number),
			"expMonth": opt(c.ExpMonth), "expYear": opt(c.ExpYear), "code": opt(c.Code),
		}
	case seed.TypeIdentity:
		i := it.Identity
		body["identity"] = obj{
			"title": opt(i.Title), "firstName": opt(i.FirstName), "middleName": opt(i.MiddleName),
			"lastName": opt(i.LastName), "address1": opt(i.Address1), "address2": opt(i.Address2),
			"address3": opt(i.Address3), "city": opt(i.City), "state": opt(i.State),
			"postalCode": opt(i.PostalCode), "country": opt(i.Country), "company": opt(i.Company),
			"email": opt(i.Email), "phone": opt(i.Phone), "ssn": opt(i.SSN), "username": opt(i.Username),
			"passportNumber": opt(i.PassportNumber), "licenseNumber": opt(i.LicenseNumber),
		}
	case seed.TypeSSHKey:
		s := it.SSHKey
		body["sshKey"] = obj{"privateKey": must(s.PrivateKey), "publicKey": must(s.PublicKey), "keyFingerprint": must(s.KeyFingerprint)}
	}
	if len(it.Fields) > 0 {
		fs := []any{}
		for _, f := range it.Fields {
			fm := obj{"type": f.Type, "name": must(f.Name), "value": opt(f.Value), "linkedId": nil}
			if f.Type == seed.FieldLinked {
				fm["linkedId"] = f.LinkedID
			}
			fs = append(fs, fm)
		}
		body["fields"] = fs
	}
	if len(it.History) > 0 {
		hs := []any{}
		for _, h := range it.History {
			hs = append(hs, obj{"password": must(h.Password), "lastUsedDate": h.LastUsedDate})
		}
		body["passwordHistory"] = hs
	}
	return body, firstErr
}

// lowerFirst lowercases the first letter of each key, as Vaultwarden does for the stored cipher data.
func lowerFirst(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := obj{}
		for k, val := range x {
			nk := k
			if k == "SSN" {
				nk = "ssn"
			} else if k != "" {
				nk = strings.ToLower(k[:1]) + k[1:]
			}
			out[nk] = lowerFirst(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = lowerFirst(x[i])
		}
		return out
	}
	return v
}

func asInt(v any) (int, bool) {
	switch x := v.(type) {
	case json.Number:
		n, err := x.Int64()
		return int(n), err == nil
	case int:
		return x, true
	case float64:
		return int(x), true
	}
	return 0, false
}

// applyCipherBody copies the fields of a request body into the stored cipher.
func applyCipherBody(w, body obj) {
	typ, _ := asInt(body["type"])
	w["type"] = typ
	for _, k := range []string{"name", "notes", "key", "folderId"} {
		w[k] = body[k]
	}
	if v, ok := body["favorite"].(bool); ok {
		w["favorite"] = v
	}
	if r, ok := asInt(body["reprompt"]); ok && (r == 0 || r == 1) {
		w["reprompt"] = r
	} else {
		w["reprompt"] = 0
	}
	for _, k := range []string{"login", "card", "identity", "secureNote", "sshKey", "bankAccount", "driversLicense", "passport"} {
		w[k] = nil
	}
	names := map[int]string{1: "login", 2: "secureNote", 3: "card", 4: "identity", 5: "sshKey", 6: "bankAccount", 7: "driversLicense", 8: "passport"}
	if k, ok := names[typ]; ok {
		td, _ := lowerFirst(body[k]).(obj)
		if td == nil {
			td = obj{}
		}
		if typ == 1 {
			login := obj{
				"autofillOnPageLoad": nil, "password": nil, "passwordRevisionDate": nil, "totp": nil,
				"uri": nil, "uris": []any{}, "username": nil,
			}
			for kk, vv := range td {
				login[kk] = vv
			}
			if us, ok := login["uris"].([]any); ok && len(us) > 0 {
				if u0, ok := us[0].(obj); ok {
					login["uri"] = u0["uri"]
				}
			} else if login["uris"] == nil {
				login["uris"] = []any{}
			}
			td = login
		}
		w[k] = td
	}
	w["fields"] = nonNilList(lowerFirst(body["fields"]))
	w["passwordHistory"] = nonNilList(lowerFirst(body["passwordHistory"]))
}

func nonNilList(v any) any {
	if l, ok := v.([]any); ok {
		return l
	}
	return []any{}
}

var cipherStringRe = regexp.MustCompile(`^[0-9]\.[A-Za-z0-9+/=_-]*(\|[A-Za-z0-9+/=_-]*){0,2}$`)

// checkCipherStrings returns the name of the first field that holds a value that is not a cipherstring.
// Vaultwarden does not check this. The mock does, to catch a client that sends plaintext.
func checkCipherStrings(body obj) string {
	bad := func(path string, v any) string {
		if v == nil {
			return ""
		}
		if s, ok := v.(string); !ok || !cipherStringRe.MatchString(s) {
			return path
		}
		return ""
	}
	if p := bad("name", body["name"]); p != "" {
		return p
	}
	if p := bad("notes", body["notes"]); p != "" {
		return p
	}
	if login, ok := lowerFirst(body["login"]).(obj); ok {
		for _, k := range []string{"username", "password", "totp"} {
			if p := bad("login."+k, login[k]); p != "" {
				return p
			}
		}
		if us, ok := login["uris"].([]any); ok {
			for _, u := range us {
				if um, ok := u.(obj); ok {
					if p := bad("login.uris.uri", um["uri"]); p != "" {
						return p
					}
				}
			}
		}
	}
	return ""
}
