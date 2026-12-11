package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/zeylos/gbw/internal/db"
)

func syncJSON(ciphers []string) string {
	return fmt.Sprintf(`{"Ciphers":[%s],"Folders":[{"Id":"fold-1","Name":"2.work"},{"Id":"fold-2","Name":"2.other"}],"Profile":{"Key":"2.userkey","PrivateKey":"2.priv","Organizations":[{"Id":"org-1","Key":"4.orgkey"}]}}`, strings.Join(ciphers, ","))
}

func loginCipher(id string) string {
	return fmt.Sprintf(`{"Id":"%s","FolderId":"fold-1","OrganizationId":null,"Name":"2.name","Notes":"2.notes","Reprompt":0,"Key":"2.ik","DeletedDate":null,
	"Login":{"Username":"2.u","Password":"2.p","Totp":"2.t","Uris":[{"Uri":"2.a","Match":3},{"Uri":null,"Match":null},{"Uri":"2.b","Match":null}]},
	"PasswordHistory":[{"LastUsedDate":"2020-01-01T00:00:00Z","Password":"2.h1"},{"LastUsedDate":"2020-01-02T00:00:00Z","Password":null}],
	"Fields":[{"Type":0,"Name":"2.fn","Value":"2.fv","LinkedId":null},{"Type":3,"Name":null,"Value":null,"LinkedId":101}],
	"Card":null,"Identity":null,"SecureNote":null,"SshKey":null}`, id)
}

func ids(r *SyncResult) []string {
	var out []string
	for _, e := range r.Entries {
		out = append(out, e.ID)
	}
	return out
}

func TestDecodeSyncLogin(t *testing.T) {
	r, err := DecodeSync([]byte(syncJSON([]string{loginCipher("c1")})))
	if err != nil {
		t.Fatal(err)
	}
	if r.Key != "2.userkey" || r.PrivateKey != "2.priv" || r.OrgKeys["org-1"] != "4.orgkey" || len(r.Folders) != 2 || len(r.Warnings) != 0 {
		t.Fatalf("%+v", r)
	}
	e := r.Entries[0]
	if e.ID != "c1" || e.Type != db.TypeLogin || *e.FolderID != "fold-1" || *e.Folder != "2.work" || e.OrgID != nil || e.Name != "2.name" ||
		*e.Notes != "2.notes" || *e.Key != "2.ik" || e.MasterPasswordReprompt {
		t.Fatalf("%+v", e)
	}
	if len(e.Login.URIs) != 2 || *e.Login.URIs[0].URI != "2.a" || *e.Login.URIs[0].MatchType != 3 || e.Login.URIs[1].MatchType != nil {
		t.Fatalf("uris %+v", e.Login.URIs)
	}
	if len(e.History) != 1 || e.History[0].Password != "2.h1" {
		t.Fatalf("history %+v", e.History)
	}
	if len(e.Fields) != 2 || *e.Fields[0].Type != 0 || *e.Fields[1].LinkedID != 101 || e.Fields[1].Name != nil {
		t.Fatalf("fields %+v", e.Fields)
	}
}

func TestDecodeSyncCamelCaseAndTypes(t *testing.T) {
	camel := `{"ciphers":[
	{"id":"card1","name":"2.n","reprompt":1,"folderId":"fold-2","organizationId":"org-1","card":{"cardholderName":"2.c","number":"2.num","brand":"2.b","expMonth":"2.m","expYear":"2.y","code":"2.code"}},
	{"id":"ident1","name":"2.n","reprompt":0,"identity":{"title":"2.t","firstName":"2.f","middleName":"m","lastName":"l","address1":"a1","address2":"a2","address3":"a3","city":"c","state":"s","postalCode":"p","country":"co","phone":"ph","email":"e","ssn":"ssn","licenseNumber":"ln","passportNumber":"pn","username":"u"}},
	{"id":"note1","name":"2.n","reprompt":0,"secureNote":{"type":0}},
	{"id":"ssh1","name":"2.n","reprompt":0,"sshKey":{"privateKey":"2.pk","publicKey":"2.pub","keyFingerprint":"2.fp"}},
	{"ID":"UP1","NAME":"2.n","REPROMPT":0,"LOGIN":{"USERNAME":"2.u"}},
	{"id":"del1","name":"2.n","reprompt":0,"deletedDate":"2024-01-01T00:00:00Z","login":{}}
	],"folders":[{"id":"fold-2","name":"2.f2"}],"profile":{"key":"2.k","privateKey":"2.pk","organizations":[{"id":"org-1","key":"4.k"}]}}`
	r, err := DecodeSync([]byte(camel))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ids(r), ","); got != "card1,ident1,note1,ssh1,UP1" {
		t.Fatalf("ids %s warnings %v", got, r.Warnings)
	}
	card := r.Entries[0]
	if card.Type != db.TypeCard || !bool(card.MasterPasswordReprompt) || *card.Card.Number != "2.num" || *card.Card.ExpYear != "2.y" || *card.OrgID != "org-1" || *card.Folder != "2.f2" {
		t.Fatalf("%+v", card)
	}
	if id := r.Entries[1].Identity; r.Entries[1].Type != db.TypeIdentity || *id.PostalCode != "p" || *id.SSN != "ssn" || *id.PassportNumber != "pn" || *id.Username != "u" {
		t.Fatalf("%+v", id)
	}
	if r.Entries[2].Type != db.TypeSecureNote || r.Entries[2].Login != nil {
		t.Fatalf("%+v", r.Entries[2])
	}
	if k := r.Entries[3].SSHKey; r.Entries[3].Type != db.TypeSSHKey || *k.Fingerprint != "2.fp" || *k.PrivateKey != "2.pk" {
		t.Fatalf("%+v", k)
	}
	if r.Entries[4].Type != db.TypeLogin || *r.Entries[4].Login.Username != "2.u" {
		t.Fatalf("%+v", r.Entries[4])
	}
	if len(r.Warnings) != 0 {
		t.Fatalf("warnings %v", r.Warnings)
	}
}

func TestDecodeSyncTypeOrder(t *testing.T) {
	r, err := DecodeSync([]byte(syncJSON([]string{
		`{"Id":"a","Name":"n","Reprompt":0,"Login":{},"Card":{},"Identity":{}}`,
		`{"Id":"b","Name":"n","Reprompt":0,"Card":{},"Identity":{},"SecureNote":{}}`,
		`{"Id":"c","Name":"n","Reprompt":0,"SecureNote":{},"SshKey":{}}`,
	})))
	if err != nil {
		t.Fatal(err)
	}
	if r.Entries[0].Type != db.TypeLogin || r.Entries[1].Type != db.TypeCard || r.Entries[2].Type != db.TypeSecureNote {
		t.Fatalf("%+v", r.Entries)
	}
}

func TestDecodeSyncHardened(t *testing.T) {
	bad := map[string]string{
		"unknown type":       `{"Id":"bad1","Name":"n","Reprompt":0,"Type":99}`,
		"unknown match":      `{"Id":"bad2","Name":"n","Reprompt":0,"Login":{"Uris":[{"Uri":"x","Match":9}]}}`,
		"unknown field type": `{"Id":"bad3","Name":"n","Reprompt":0,"Login":{},"Fields":[{"Type":7,"Name":"n"}]}`,
		"unknown linked id":  `{"Id":"bad4","Name":"n","Reprompt":0,"Login":{},"Fields":[{"Type":3,"LinkedId":999}]}`,
		"reprompt 7":         `{"Id":"bad5","Name":"n","Reprompt":7,"Login":{}}`,
		"reprompt missing":   `{"Id":"bad5b","Name":"n","Login":{}}`,
		"reprompt string":    `{"Id":"bad5c","Name":"n","Reprompt":"1","Login":{}}`,
		"missing name":       `{"Id":"bad6","Reprompt":0,"Login":{}}`,
		"null name":          `{"Id":"bad6b","Name":null,"Reprompt":0,"Login":{}}`,
		"missing id":         `{"Name":"n","Reprompt":0,"Login":{}}`,
		"id with slash":      `{"Id":"../x","Name":"n","Reprompt":0,"Login":{}}`,
		"long id":            `{"Id":"` + strings.Repeat("a", 65) + `","Name":"n","Reprompt":0,"Login":{}}`,
		"folder id invalid":  `{"Id":"bad7","FolderId":"a b","Name":"n","Reprompt":0,"Login":{}}`,
		"number name":        `{"Id":"bad8","Name":5,"Reprompt":0,"Login":{}}`,
		"login is array":     `{"Id":"bad9","Name":"n","Reprompt":0,"Login":[]}`,
		"uris is object":     `{"Id":"bad10","Name":"n","Reprompt":0,"Login":{"Uris":{}}}`,
		"fields is string":   `{"Id":"bad11","Name":"n","Reprompt":0,"Login":{},"Fields":"x"}`,
		"history number":     `{"Id":"bad12","Name":"n","Reprompt":0,"Login":{},"PasswordHistory":[5]}`,
		"match float":        `{"Id":"bad13","Name":"n","Reprompt":0,"Login":{"Uris":[{"Uri":"x","Match":1.5}]}}`,
		"cipher is string":   `"just a string"`,
		"cipher is null":     `null`,
		"cipher is array":    `[1,2]`,
		"no object at all":   `{"Id":"bad14","Name":"n","Reprompt":0}`,
		"deleted bad type":   `{"Id":"bad15","Name":"n","Reprompt":0,"DeletedDate":5,"Login":{}}`,
		"org id invalid":     `{"Id":"bad16","OrganizationId":"x/y","Name":"n","Reprompt":0,"Login":{}}`,
	}
	list := []string{loginCipher("good1")}
	for _, b := range bad {
		list = append(list, b)
	}
	list = append(list, loginCipher("good2"), loginCipher("good1"))
	r, err := DecodeSync([]byte(syncJSON(list)))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ids(r), ","); got != "good1,good2" {
		t.Fatalf("entries %s", got)
	}
	if len(r.Warnings) != len(bad)+1 {
		t.Fatalf("%d warnings for %d bad ciphers: %v", len(r.Warnings), len(bad), r.Warnings)
	}
	dup := 0
	for _, w := range r.Warnings {
		if strings.Contains(w, "duplicate") {
			dup++
		}
		if strings.ContainsAny(w, "\n\r\x00") {
			t.Fatalf("warning with control character: %q", w)
		}
	}
	if dup != 1 {
		t.Fatalf("duplicate warnings: %d", dup)
	}
}

func TestDecodeSyncDeletedAndEmptyHistory(t *testing.T) {
	r, err := DecodeSync([]byte(syncJSON([]string{
		`{"Id":"d1","Name":"n","Reprompt":0,"DeletedDate":"2024-01-01","Login":{}}`,
		`{"Id":"k1","Name":"n","Reprompt":0,"FolderId":"missing-folder","Login":{}}`,
	})))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Entries) != 1 || r.Entries[0].Folder != nil || *r.Entries[0].FolderID != "missing-folder" || len(r.Warnings) != 0 {
		t.Fatalf("%+v %v", r.Entries, r.Warnings)
	}
}

func TestDecodeSyncTopLevelErrors(t *testing.T) {
	for name, body := range map[string]string{
		"empty":          ``,
		"not json":       `<html>`,
		"array":          `[]`,
		"null":           `null`,
		"no ciphers":     `{"Profile":{"Key":"k","PrivateKey":"p"}}`,
		"null ciphers":   `{"Ciphers":null,"Profile":{"Key":"k","PrivateKey":"p"}}`,
		"ciphers object": `{"Ciphers":{},"Profile":{"Key":"k","PrivateKey":"p"}}`,
		"no profile":     `{"Ciphers":[]}`,
		"profile string": `{"Ciphers":[],"Profile":"x"}`,
		"key number":     `{"Ciphers":[],"Profile":{"Key":5,"PrivateKey":"p"}}`,
		"no private key": `{"Ciphers":[],"Profile":{"Key":"k"}}`,
		"orgs not array": `{"Ciphers":[],"Profile":{"Key":"k","PrivateKey":"p","Organizations":{}}}`,
		"folders object": `{"Ciphers":[],"Folders":{},"Profile":{"Key":"k","PrivateKey":"p"}}`,
		"truncated":      `{"Ciphers":[{"Id":"a"`,
	} {
		if _, err := DecodeSync([]byte(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	r, err := DecodeSync([]byte(`{"Ciphers":[],"Profile":{"Key":"k","PrivateKey":"p","Organizations":[{"Id":"o1"},{"Id":"o2","Key":"4.x"},5,null]},"Folders":[{"Id":"f"},{"Id":"f2","Name":"n"},null]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.OrgKeys) != 1 || r.OrgKeys["o2"] != "4.x" || len(r.Folders) != 1 || len(r.Warnings) != 5 {
		t.Fatalf("%+v", r)
	}
}

func TestDecodeSyncDeepNesting(t *testing.T) {
	deep := strings.Repeat("[", 100000) + strings.Repeat("]", 100000)
	for _, body := range []string{
		`{"Ciphers":[` + deep + `],"Profile":{"Key":"k","PrivateKey":"p"}}`,
		`{"Ciphers":[{"Id":"a","Name":"n","Reprompt":0,"Login":{"Uris":` + deep + `}}],"Profile":{"Key":"k","PrivateKey":"p"}}`,
		deep,
	} {
		if _, err := DecodeSync([]byte(body)); err == nil {
			t.Error("deep JSON accepted")
		}
	}
	nested := strings.Repeat(`{"a":`, 500) + `1` + strings.Repeat(`}`, 500)
	r, err := DecodeSync([]byte(`{"Ciphers":[{"Id":"a","Name":"n","Reprompt":0,"Login":{},"Extra":` + nested + `}],"Profile":{"Key":"k","PrivateKey":"p"}}`))
	if err != nil || len(r.Entries) != 1 {
		t.Fatalf("%v", err)
	}
}

func TestDecodeSyncManyWarningsCapped(t *testing.T) {
	var parts []string
	for i := 0; i < maxWarnings+50; i++ {
		parts = append(parts, `{"Id":"x","Reprompt":0}`)
	}
	r, err := DecodeSync([]byte(syncJSON(parts)))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Warnings) != maxWarnings+1 || !strings.Contains(r.Warnings[maxWarnings], "50 more") {
		t.Fatalf("%d warnings, last %q", len(r.Warnings), r.Warnings[len(r.Warnings)-1])
	}
}

func TestSyncEntriesSurviveDBRoundTrip(t *testing.T) {
	r, err := DecodeSync([]byte(syncJSON([]string{loginCipher("c1")})))
	if err != nil {
		t.Fatal(err)
	}
	d := db.New()
	d.Entries = r.Entries
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	back, err := db.Parse(b)
	if err != nil || len(back.Entries) != 1 {
		t.Fatalf("%v", err)
	}
}
