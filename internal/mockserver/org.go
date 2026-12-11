package mockserver

import (
	"github.com/zeylos/gbw/internal/testutil/seed"
)

// Org is an organization with one collection.
type Org struct {
	srv      *Server
	id       string
	name     string
	key      seed.Key
	collID   string
	collName string
	members  map[string]*member
	order    []*Account
	ciphers  []obj
}

type member struct {
	userID  string
	encKey  string
	ownerOf bool
}

// AddOrg creates an organization. The account is the owner. The extra accounts are confirmed members.
func (a *Account) AddOrg(name string, members ...*Account) *Org {
	s := a.srv
	s.t.Helper()
	orgKey, err := seed.NewKey()
	must(s.t, err)
	collName, err := seed.EncryptString(orgKey, name+"-collection")
	must(s.t, err)
	o := &Org{
		srv: s, id: newUUID(), name: name, key: orgKey, collID: newUUID(), collName: collName,
		members: map[string]*member{},
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, m := range append([]*Account{a}, members...) {
		pub, err := seed.ParsePublicKey(m.keys.PublicB64)
		must(s.t, err)
		enc, err := seed.EncryptRSA(pub, orgKey.Bytes())
		must(s.t, err)
		o.members[m.id] = &member{userID: newUUID(), encKey: enc, ownerOf: i == 0}
		o.order = append(o.order, m)
		m.orgs = append(m.orgs, o)
	}
	s.orgs = append(s.orgs, o)
	return o
}

// ID is the organization id.
func (o *Org) ID() string { return o.id }

// CollectionID is the id of the collection of the organization.
func (o *Org) CollectionID() string { return o.collID }

// Key is the organization key.
func (o *Org) Key() seed.Key { return o.key }

// AddItem adds an item that all members see through the collection.
func (o *Org) AddItem(it seed.Item) string {
	o.srv.t.Helper()
	body, err := encryptItem(o.key, it)
	must(o.srv.t, err)
	o.srv.mu.Lock()
	defer o.srv.mu.Unlock()
	body["organizationId"] = o.id
	w := o.srv.newCipher(body, it.Deleted)
	w["collectionIds"] = []any{o.collID}
	o.ciphers = append(o.ciphers, w)
	return w["id"].(string)
}

// AddLogin adds a login item.
func (o *Org) AddLogin(name, user, password string, uris ...string) string {
	l := &seed.Login{Username: user, Password: password}
	for _, u := range uris {
		l.URIs = append(l.URIs, seed.URI{URI: u})
	}
	return o.AddItem(seed.Item{Type: seed.TypeLogin, Name: name, Login: l})
}

func (o *Org) profileEntry(a *Account) obj {
	m := o.members[a.id]
	perm := obj{}
	for _, k := range []string{
		"accessEventLogs", "accessImportExport", "accessReports", "createNewCollections", "deleteAnyCollection",
		"editAnyCollection", "manageGroups", "managePolicies", "manageResetPassword", "manageScim", "manageSso", "manageUsers",
	} {
		perm[k] = false
	}
	typ := 2
	if m.ownerOf {
		typ = 0
	}
	e := obj{
		"accessSecretsManager": false, "allowAdminAccessToAllCollectionItems": true, "enabled": true,
		"familySponsorshipAvailable": false, "familySponsorshipFriendlyName": nil, "familySponsorshipLastSyncDate": nil,
		"familySponsorshipToDelete": nil, "familySponsorshipValidUntil": nil, "hasPublicAndPrivateKeys": true,
		"id": o.id, "identifier": nil, "key": m.encKey, "keyConnectorEnabled": false, "keyConnectorUrl": nil,
		"limitCollectionCreation": true, "limitCollectionDeletion": true, "limitItemDeletion": false,
		"maxCollections": nil, "maxStorageGb": 32767, "name": o.name, "object": "profileOrganization",
		"organizationUserId": m.userID, "permissions": perm, "productTierType": 3, "providerId": nil,
		"providerName": nil, "providerType": nil, "resetPasswordEnrolled": false, "seats": 20, "selfHost": true,
		"ssoBound": false, "status": 2, "type": typ, "use2fa": true, "useActivateAutofillPolicy": false,
		"useAdminSponsoredFamilies": false, "useApi": true, "useCustomPermissions": true, "useDirectory": false,
		"useDisableSMAdsForUsers": true, "useEvents": false, "useGroups": false, "useInviteLinks": false,
		"useKeyConnector": false, "useMyItems": false, "useOrganizationDomains": false, "usePam": false,
		"usePasswordManager": true, "usePhishingBlocker": false, "usePolicies": true, "useResetPassword": false,
		"useRiskInsights": false, "useScim": false, "useSecretsManager": false, "useSso": false, "useTotp": true,
		"userId": a.id, "userIsClaimedByOrganization": false, "usersGetPremium": true,
	}
	return e
}

func (o *Org) collection() obj {
	return obj{
		"defaultUserCollectionEmail": nil, "externalId": nil, "hidePasswords": false, "id": o.collID,
		"manage": false, "name": o.collName, "object": "collectionDetails", "organizationId": o.id,
		"readOnly": false, "type": 0,
	}
}
