package mockserver

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/zeylos/gbw/internal/testutil/seed"
)

type httpErr struct {
	status int
	msg    string
	// rocket marks a request that Rocket rejects before the handler runs: an HTML 422 page.
	rocket bool
}

func (s *Server) writeErr(w http.ResponseWriter, e *httpErr) {
	if e.rocket {
		rocketForm(w)
		return
	}
	s.apiError(w, e.status, e.msg)
}

// authLocked returns the account of the bearer token. The caller holds s.mu.
func (s *Server) authLocked(r *http.Request) *Account {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return nil
	}
	at := s.access[tok]
	if at == nil || !s.Now().Before(at.expires) {
		return nil
	}
	return at.acct
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	w.WriteHeader(http.StatusUnauthorized)
}

// clientVersionAtLeast reports whether the header is a version that is at least year.month.patch.
func clientVersionAtLeast(h string, min [3]int) bool {
	h = strings.TrimSpace(h)
	if i := strings.IndexAny(h, "-+"); i >= 0 {
		h = h[:i]
	}
	parts := strings.Split(h, ".")
	if len(parts) != 3 {
		return false
	}
	var v [3]int
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return false
		}
		v[i] = n
	}
	for i := range v {
		if v[i] != min[i] {
			return v[i] > min[i]
		}
	}
	return true
}

func (s *Server) handleSync(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	a := s.authLocked(r)
	if a == nil {
		s.mu.Unlock()
		unauthorized(w)
		return
	}
	showSSH := clientVersionAtLeast(r.Header.Get("Bitwarden-Client-Version"), [3]int{2024, 12, 0})
	doc := s.syncDocLocked(a, showSSH, r.URL.Query().Get("excludeDomains") == "true")
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, doc)
}

func (s *Server) visibleCiphersLocked(a *Account, showSSH bool) []any {
	out := []any{}
	add := func(list []obj) {
		for _, c := range list {
			if t, _ := asInt(c["type"]); t == 5 && !showSSH {
				continue
			}
			out = append(out, c)
		}
	}
	add(a.ciphers)
	for _, o := range a.orgs {
		add(o.ciphers)
	}
	return out
}

func (s *Server) syncDocLocked(a *Account, showSSH, excludeDomains bool) obj {
	folders := []any{}
	for _, f := range a.folders {
		folders = append(folders, f)
	}
	doc := obj{}
	for k, v := range a.extra {
		doc[k] = v
	}
	doc["object"] = "sync"
	doc["ciphers"] = s.visibleCiphersLocked(a, showSSH)
	doc["folders"] = folders
	if a.profile != nil {
		doc["profile"] = a.profile
		colls := []any{}
		for _, c := range a.colls {
			colls = append(colls, c)
		}
		doc["collections"] = colls
		return doc
	}
	orgs, colls := []any{}, []any{}
	for _, o := range a.orgs {
		orgs = append(orgs, o.profileEntry(a))
		colls = append(colls, o.collection())
	}
	doc["collections"] = colls
	doc["profile"] = obj{
		"_status": 0,
		"accountKeys": obj{
			"object": "privateKeys",
			"publicKeyEncryptionKeyPair": obj{
				"object": "publicKeyEncryptionKeyPair", "publicKey": a.keys.PublicB64,
				"signedPublicKey": nil, "wrappedPrivateKey": a.keys.EncryptedPrivate,
			},
			"securityState": nil, "signatureKeyPair": nil,
		},
		"avatarColor": nil, "creationDate": a.created, "culture": "en-US", "email": a.email, "emailVerified": true,
		"forcePasswordReset": false, "id": a.id, "key": a.protectedKey, "name": a.name, "object": "profile",
		"organizations": orgs, "organizationsNew": orgs, "premium": true, "premiumFromOrganization": false,
		"privateKey": a.keys.EncryptedPrivate, "providerOrganizations": []any{}, "providers": []any{},
		"securityStamp": a.id, "twoFactorEnabled": a.tf.enabled(), "usesKeyConnector": false,
	}
	if excludeDomains {
		doc["domains"] = nil
	} else {
		doc["domains"] = obj{"equivalentDomains": []any{}, "globalEquivalentDomains": []any{}, "object": "domains"}
	}
	doc["policies"], doc["policiesNew"], doc["sends"] = []any{}, []any{}, []any{}
	doc["userDecryption"] = obj{
		"masterPasswordUnlock": obj{
			"kdf":                       a.kdfJSON(),
			"masterKeyEncryptedUserKey": a.protectedKey, "masterKeyWrappedUserKey": a.protectedKey, "salt": a.email,
		},
		"userKeyId": nil,
	}
	if prf := a.syncPRFOptionsLocked(); len(prf) > 0 {
		doc["userDecryption"].(obj)["webAuthnPrfOptions"] = prf
	}
	return doc
}

func (a *Account) kdfJSON() obj {
	k := obj{"iterations": a.kdf.Iterations, "kdfType": a.kdf.Type, "memory": nil, "parallelism": nil}
	if a.kdf.Type == seed.KDFArgon2id {
		k["memory"], k["parallelism"] = a.kdf.Memory, a.kdf.Parallelism
	}
	return k
}

func (s *Server) handleFolders(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.authLocked(r)
	if a == nil {
		unauthorized(w)
		return
	}
	data := []any{}
	for _, f := range a.folders {
		data = append(data, f)
	}
	writeJSON(w, http.StatusOK, obj{"data": data, "object": "list", "continuationToken": nil})
}

func (s *Server) folderName(w http.ResponseWriter, r *http.Request) (string, bool) {
	var b obj
	if err := decodeJSONBody(r, &b); err != nil {
		rocketForm(w)
		return "", false
	}
	name, ok := b["name"].(string)
	if !ok {
		rocketForm(w)
		return "", false
	}
	if !cipherStringRe.MatchString(name) {
		s.apiError(w, http.StatusBadRequest, "mockserver: the folder name is not a cipherstring")
		return "", false
	}
	return name, true
}

func (s *Server) handleFolderCreate(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.authLocked(r)
	if a == nil {
		unauthorized(w)
		return
	}
	name, ok := s.folderName(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, s.newFolder(a, name))
}

func (a *Account) folder(id string) obj {
	for _, f := range a.folders {
		if f["id"] == id {
			return f
		}
	}
	return nil
}

func (s *Server) handleFolderUpdate(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.authLocked(r)
	if a == nil {
		unauthorized(w)
		return
	}
	name, ok := s.folderName(w, r)
	if !ok {
		return
	}
	f := a.folder(r.PathValue("id"))
	if f == nil {
		s.apiError(w, http.StatusBadRequest, "Invalid folder")
		return
	}
	f["name"], f["revisionDate"] = name, timestamp(s.Now())
	writeJSON(w, http.StatusOK, f)
}

func (s *Server) handleFolderDelete(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.authLocked(r)
	if a == nil {
		unauthorized(w)
		return
	}
	id := r.PathValue("id")
	for i, f := range a.folders {
		if f["id"] == id {
			a.folders = append(a.folders[:i:i], a.folders[i+1:]...)
			for _, c := range a.ciphers {
				if c["folderId"] == id {
					c["folderId"] = nil
				}
			}
			w.WriteHeader(http.StatusOK)
			return
		}
	}
	s.apiError(w, http.StatusBadRequest, "Invalid folder")
}

// findCipherLocked returns the cipher and the list that holds it.
func (s *Server) findCipherLocked(a *Account, id string) (obj, *[]obj) {
	for i := range a.ciphers {
		if a.ciphers[i]["id"] == id {
			return a.ciphers[i], &a.ciphers
		}
	}
	for _, o := range a.orgs {
		for i := range o.ciphers {
			if o.ciphers[i]["id"] == id {
				return o.ciphers[i], &o.ciphers
			}
		}
	}
	return nil, nil
}

func (s *Server) validateCipherBody(a *Account, body obj) *httpErr {
	if v, present := body["encryptedFor"]; !present || v == nil {
		if !s.opt.LenientEncryptedFor {
			return &httpErr{rocket: true}
		}
	} else if id, ok := v.(string); !ok {
		return &httpErr{rocket: true}
	} else if id != a.id {
		return &httpErr{status: http.StatusUnprocessableEntity, msg: "Invalid user cipher"}
	}
	if _, ok := asInt(body["type"]); !ok {
		return &httpErr{rocket: true}
	}
	if v, present := body["name"]; present && v != nil {
		if _, ok := v.(string); !ok {
			return &httpErr{rocket: true}
		}
	}
	if n, _ := body["name"].(string); strings.TrimSpace(n) == "" {
		return &httpErr{status: http.StatusBadRequest, msg: "The Name field is required."}
	}
	typ, _ := asInt(body["type"])
	keys := map[int]string{1: "login", 2: "secureNote", 3: "card", 4: "identity", 5: "sshKey", 6: "bankAccount", 7: "driversLicense", 8: "passport"}
	k, ok := keys[typ]
	if !ok {
		return &httpErr{status: http.StatusBadRequest, msg: "Invalid type"}
	}
	if body[k] == nil {
		return &httpErr{status: http.StatusBadRequest, msg: "Data missing"}
	}
	if f, ok := body["folderId"].(string); ok && f != "" && a.folder(f) == nil {
		return &httpErr{status: http.StatusBadRequest, msg: "Invalid folder"}
	}
	if p := checkCipherStrings(body); p != "" {
		return &httpErr{status: http.StatusBadRequest, msg: "mockserver: the field " + p + " is not a cipherstring"}
	}
	return nil
}

func (a *Account) orgByID(id string) *Org {
	for _, o := range a.orgs {
		if o.id == id {
			return o
		}
	}
	return nil
}

func (s *Server) handleCipherCreate(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.authLocked(r)
	if a == nil {
		unauthorized(w)
		return
	}
	var body obj
	if err := decodeJSONBody(r, &body); err != nil {
		rocketForm(w)
		return
	}
	if e := s.validateCipherBody(a, body); e != nil {
		s.writeErr(w, e)
		return
	}
	if oid, _ := body["organizationId"].(string); oid != "" {
		s.apiError(w, http.StatusBadRequest, "You don't have permission to add cipher directly to organization")
		return
	}
	c := s.newCipher(body, false)
	a.ciphers = append(a.ciphers, c)
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) handleCipherCreateShared(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.authLocked(r)
	if a == nil {
		unauthorized(w)
		return
	}
	var wrap obj
	if err := decodeJSONBody(r, &wrap); err != nil {
		rocketForm(w)
		return
	}
	body, ok := wrap["cipher"].(obj)
	if !ok {
		rocketForm(w)
		return
	}
	if e := s.validateCipherBody(a, body); e != nil {
		s.writeErr(w, e)
		return
	}
	oid, _ := body["organizationId"].(string)
	if oid == "" {
		c := s.newCipher(body, false)
		a.ciphers = append(a.ciphers, c)
		writeJSON(w, http.StatusOK, c)
		return
	}
	o := a.orgByID(oid)
	if o == nil {
		s.apiError(w, http.StatusBadRequest, "You don't have permission to add item to organization")
		return
	}
	cols, _ := wrap["collectionIds"].([]any)
	if len(cols) == 0 {
		s.apiError(w, http.StatusBadRequest, "You don't have permission to add cipher directly to organization")
		return
	}
	for _, c := range cols {
		if c != o.collID {
			s.apiError(w, http.StatusBadRequest, "Invalid collection ID provided")
			return
		}
	}
	c := s.newCipher(body, false)
	c["collectionIds"] = cols
	o.ciphers = append(o.ciphers, c)
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) handleCipherGet(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.authLocked(r)
	if a == nil {
		unauthorized(w)
		return
	}
	c, _ := s.findCipherLocked(a, r.PathValue("id"))
	if c == nil {
		s.apiError(w, http.StatusNotFound, "Cipher doesn't exist")
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) handleCipherUpdate(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.authLocked(r)
	if a == nil {
		unauthorized(w)
		return
	}
	var body obj
	if err := decodeJSONBody(r, &body); err != nil {
		rocketForm(w)
		return
	}
	c, _ := s.findCipherLocked(a, r.PathValue("id"))
	if c == nil {
		s.apiError(w, http.StatusNotFound, "Cipher doesn't exist")
		return
	}
	if e := s.validateCipherBody(a, body); e != nil {
		s.writeErr(w, e)
		return
	}
	cur, _ := c["organizationId"].(string)
	if want, _ := body["organizationId"].(string); cur != want {
		s.apiError(w, http.StatusBadRequest, "Organization mismatch. Please resync the client before updating the cipher")
		return
	}
	if ds, ok := body["lastKnownRevisionDate"].(string); ok {
		if dt, err := time.Parse(time.RFC3339Nano, ds); err == nil {
			if rev, err := time.Parse(time.RFC3339Nano, c["revisionDate"].(string)); err == nil && rev.Sub(dt) > time.Second {
				s.apiError(w, http.StatusBadRequest, "The client copy of this cipher is out of date. Resync the client and try again.")
				return
			}
		}
	}
	applyCipherBody(c, body)
	c["revisionDate"] = timestamp(s.Now())
	if cur != "" {
		s.updateOrgCopiesLocked(a, c, body)
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) handleCipherDelete(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.authLocked(r)
	if a == nil {
		unauthorized(w)
		return
	}
	id := r.PathValue("id")
	c, list := s.findCipherLocked(a, id)
	if c == nil {
		s.apiError(w, http.StatusBadRequest, "Cipher doesn't exist")
		return
	}
	org, _ := c["organizationId"].(string)
	removeCipher(list, id)
	if org != "" {
		for _, b := range s.accounts {
			if b == a {
				continue
			}
			if _, l := s.findCipherLocked(b, id); l != nil {
				removeCipher(l, id)
			}
		}
	}
	w.WriteHeader(http.StatusOK)
}

func removeCipher(list *[]obj, id string) {
	for i := range *list {
		if (*list)[i]["id"] == id {
			*list = append((*list)[:i:i], (*list)[i+1:]...)
			return
		}
	}
}

// updateOrgCopiesLocked applies an edit of an organization cipher to the copies of the other members. A fixture
// holds one copy for each member, while a real server holds one. The folder is per user and stays as it is.
func (s *Server) updateOrgCopiesLocked(a *Account, c, body obj) {
	for _, b := range s.accounts {
		if b == a {
			continue
		}
		if oc, _ := s.findCipherLocked(b, c["id"].(string)); oc != nil {
			folder := oc["folderId"]
			applyCipherBody(oc, body)
			oc["folderId"], oc["revisionDate"] = folder, c["revisionDate"]
		}
	}
}

func (s *Server) handleCipherSoftDelete(w http.ResponseWriter, r *http.Request) {
	s.setDeleted(w, r, true)
}

func (s *Server) handleCipherRestore(w http.ResponseWriter, r *http.Request) {
	s.setDeleted(w, r, false)
}

func (s *Server) setDeleted(w http.ResponseWriter, r *http.Request, deleted bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.authLocked(r)
	if a == nil {
		unauthorized(w)
		return
	}
	c, _ := s.findCipherLocked(a, r.PathValue("id"))
	if c == nil {
		s.apiError(w, http.StatusBadRequest, "Cipher doesn't exist")
		return
	}
	now := timestamp(s.Now())
	set := func(c obj) {
		c["revisionDate"] = now
		if deleted {
			c["deletedDate"] = now
		} else {
			c["deletedDate"] = nil
		}
	}
	set(c)
	if org, _ := c["organizationId"].(string); org != "" {
		for _, b := range s.accounts {
			if oc, _ := s.findCipherLocked(b, r.PathValue("id")); oc != nil && b != a {
				set(oc)
			}
		}
	}
	if deleted {
		w.WriteHeader(http.StatusOK)
		return
	}
	writeJSON(w, http.StatusOK, c)
}

// Cipher returns a copy of the stored cipher in the form of the sync response, or nil.
func (a *Account) Cipher(id string) map[string]any {
	s := a.srv
	s.mu.Lock()
	defer s.mu.Unlock()
	c, _ := s.findCipherLocked(a, id)
	if c == nil {
		return nil
	}
	return deepCopy(c).(obj)
}

// CipherIDs returns the ids of the ciphers of the account, also the organization ciphers.
func (a *Account) CipherIDs() []string {
	s := a.srv
	s.mu.Lock()
	defer s.mu.Unlock()
	var ids []string
	for _, c := range s.visibleCiphersLocked(a, true) {
		ids = append(ids, c.(obj)["id"].(string))
	}
	return ids
}

// CipherNames returns the decrypted names of all ciphers that the account can decrypt.
func (a *Account) CipherNames() []string {
	s := a.srv
	s.mu.Lock()
	defer s.mu.Unlock()
	var names []string
	for _, c := range s.visibleCiphersLocked(a, true) {
		cm := c.(obj)
		key := a.userKey
		if oid, _ := cm["organizationId"].(string); oid != "" {
			for _, o := range a.orgs {
				if o.id == oid {
					key = o.key
				}
			}
		}
		if cs, ok := cm["name"].(string); ok {
			if n, err := seed.DecryptString(key, cs); err == nil {
				names = append(names, n)
			}
		}
	}
	return names
}

// FolderIDs returns the ids of the folders of the account.
func (a *Account) FolderIDs() []string {
	a.srv.mu.Lock()
	defer a.srv.mu.Unlock()
	var ids []string
	for _, f := range a.folders {
		ids = append(ids, f["id"].(string))
	}
	return ids
}
