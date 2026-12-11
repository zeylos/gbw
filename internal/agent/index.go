package agent

import (
	"crypto/sha256"
	"sync"

	"github.com/zeylos/gbw/internal/db"
)

// cacheState tells how far the agent trusts the db that it loaded.
type cacheState uint8

const (
	// cacheSynced: the db is the db that this process saved, or a sync succeeded since the unlock.
	cacheSynced cacheState = iota
	// cacheOffline: the MAC is valid under the unlocked vault, but no sync succeeded in this process. Reads work, writes are refused.
	cacheOffline
	// cacheUnverified: the MAC is absent or wrong and no sync succeeded. The index must not serve any decrypt.
	cacheUnverified
)

type role uint8

const (
	roleName role = iota + 1
	roleFolder
	roleUsername
	roleURI
	roleSSHPublicKey
	roleSSHFingerprint
	roleCardBrand
	roleIdentityFirstName
	roleIdentityLastName

	rolePassword
	roleTOTP
	roleNotes
	roleCardHolder
	roleCardNumber
	roleCardExpMonth
	roleCardExpYear
	roleCardCode
	roleIdentityField
	roleSSHPrivateKey
	roleFieldName
	roleFieldValue
	roleHistoryPassword

	// roleKey is the per-item key. The agent never returns it.
	roleKey
)

// protected reports whether a field of an entry with the reprompt flag needs the master password. The list
// shows the unprotected roles in the official clients.
func (r role) protected() bool {
	switch r {
	case roleName, roleFolder, roleUsername, roleURI, roleSSHPublicKey, roleSSHFingerprint,
		roleCardBrand, roleIdentityFirstName, roleIdentityLastName:
		return false
	}
	return true
}

// entryInfo is what the agent knows about an entry from its own data. A decrypt request cannot change it.
type entryInfo struct {
	id       string
	name     string
	orgID    string
	key      string
	reprompt bool
}

type ref struct {
	entry *entryInfo // nil for a folder name
	role  role
}

// index maps the SHA-256 of a cipherstring text to the places where the agent saw it.
type index struct {
	m map[[sha256.Size]byte][]ref
	// entries maps an entry id to what the agent knows about it, for the encrypt action with an entry id.
	entries map[string]*entryInfo
	state   cacheState
	// ssh lists the SSH key entries that have a public key, in db order.
	ssh []sshRef
}

// sshRef holds the cipherstrings of one SSH key entry.
type sshRef struct {
	entry         *entryInfo
	name, pub, pr string
}

func (ix *index) lookup(cs string) []ref {
	return ix.m[sha256.Sum256([]byte(cs))]
}

func (ix *index) needsReprompt(r ref) bool {
	return r.entry != nil && r.role.protected() && r.entry.reprompt
}

func buildIndex(d *db.DB, state cacheState) *index {
	ix := &index{m: make(map[[sha256.Size]byte][]ref, len(d.Entries)*6), entries: make(map[string]*entryInfo, len(d.Entries)), state: state}
	add := func(s *string, e *entryInfo, r role) {
		if s == nil || *s == "" {
			return
		}
		k := sha256.Sum256([]byte(*s))
		ix.m[k] = append(ix.m[k], ref{entry: e, role: r})
	}
	for i := range d.Folders {
		add(&d.Folders[i].Name, nil, roleFolder)
	}
	for i := range d.Entries {
		en := &d.Entries[i]
		e := &entryInfo{id: en.ID, name: en.Name, reprompt: bool(en.MasterPasswordReprompt)}
		if en.OrgID != nil {
			e.orgID = *en.OrgID
		}
		if en.Key != nil {
			e.key = *en.Key
		}
		if _, dup := ix.entries[en.ID]; !dup {
			ix.entries[en.ID] = e
		}
		add(&en.Name, e, roleName)
		add(en.Folder, nil, roleFolder)
		add(en.Key, e, roleKey)
		add(en.Notes, e, roleNotes)
		if l := en.Login; l != nil {
			add(l.Username, e, roleUsername)
			add(l.Password, e, rolePassword)
			add(l.TOTP, e, roleTOTP)
			for j := range l.URIs {
				add(l.URIs[j].URI, e, roleURI)
			}
		}
		if c := en.Card; c != nil {
			add(c.CardholderName, e, roleCardHolder)
			add(c.Number, e, roleCardNumber)
			add(c.Brand, e, roleCardBrand)
			add(c.ExpMonth, e, roleCardExpMonth)
			add(c.ExpYear, e, roleCardExpYear)
			add(c.Code, e, roleCardCode)
		}
		if id := en.Identity; id != nil {
			add(id.FirstName, e, roleIdentityFirstName)
			add(id.LastName, e, roleIdentityLastName)
			for _, s := range []*string{id.Title, id.MiddleName, id.Address1, id.Address2, id.Address3, id.City, id.State,
				id.PostalCode, id.Country, id.Phone, id.Email, id.SSN, id.LicenseNumber, id.PassportNumber, id.Username} {
				add(s, e, roleIdentityField)
			}
		}
		if k := en.SSHKey; k != nil {
			add(k.PrivateKey, e, roleSSHPrivateKey)
			add(k.PublicKey, e, roleSSHPublicKey)
			add(k.Fingerprint, e, roleSSHFingerprint)
			if k.PublicKey != nil && *k.PublicKey != "" {
				r := sshRef{entry: e, name: en.Name, pub: *k.PublicKey}
				if k.PrivateKey != nil {
					r.pr = *k.PrivateKey
				}
				ix.ssh = append(ix.ssh, r)
			}
		}
		for j := range en.Fields {
			add(en.Fields[j].Name, e, roleFieldName)
			add(en.Fields[j].Value, e, roleFieldValue)
		}
		for j := range en.History {
			add(&en.History[j].Password, e, roleHistoryPassword)
		}
	}
	return ix
}

const ownSetSize = 4096

// ownSet remembers the SHA-256 of the last cipherstrings that the encrypt action returned.
type ownSet struct {
	mu   sync.Mutex
	ring [ownSetSize][sha256.Size]byte
	used int
	next int
	have map[[sha256.Size]byte]int
}

func (s *ownSet) add(cs string) {
	k := sha256.Sum256([]byte(cs))
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.have == nil {
		s.have = make(map[[sha256.Size]byte]int, ownSetSize)
	}
	if s.used == ownSetSize {
		old := s.ring[s.next]
		if s.have[old]--; s.have[old] <= 0 {
			delete(s.have, old)
		}
	} else {
		s.used++
	}
	s.ring[s.next] = k
	s.next = (s.next + 1) % ownSetSize
	s.have[k]++
}

func (s *ownSet) has(cs string) bool {
	k := sha256.Sum256([]byte(cs))
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.have[k] > 0
}

// approvals holds the reprompt approvals of one connection. An approval is valid for one lock epoch only.
type approvals struct {
	mu     sync.Mutex
	epoch  uint64
	ok     map[string]struct{}
	denied map[string]string
}

type approvalsKey struct{}

func (a *approvals) reset(epoch uint64) {
	if a.epoch != epoch || a.ok == nil {
		a.epoch = epoch
		a.ok = map[string]struct{}{}
		a.denied = map[string]string{}
	}
}

// check returns whether the entry is approved, and the error text of an earlier refusal.
func (a *approvals) check(epoch uint64, id string) (approved bool, denied string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.reset(epoch)
	_, approved = a.ok[id]
	return approved, a.denied[id]
}

func (a *approvals) approve(epoch uint64, ids []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.reset(epoch)
	for _, id := range ids {
		a.ok[id] = struct{}{}
	}
}

func (a *approvals) deny(epoch uint64, text string, ids []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.reset(epoch)
	for _, id := range ids {
		a.denied[id] = text
	}
}
