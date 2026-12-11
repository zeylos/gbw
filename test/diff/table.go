package diff

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/zeylos/gbw/internal/testutil/seed"
)

// Table maps the values that change at each seed to stable tokens.
//
// An id has the token <id:NAME>. The table also holds literals (such as the RSA key of a seed
// run) and the passwords that the run generates. Normalize replaces values by tokens. Expand
// does the reverse for the arguments of a scenario.
type Table struct {
	IDs      map[string]string `json:"ids"`
	Literals []TableLiteral    `json:"literals"`
	byToken  map[string]string // token name -> id
	used     map[string]bool   // token names
}

// TableLiteral replaces an exact string by a token.
type TableLiteral struct {
	Value string `json:"value"`
	Token string `json:"token"`
}

func NewTable() *Table {
	return &Table{IDs: map[string]string{}, byToken: map[string]string{}, used: map[string]bool{}}
}

var uuidRE = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

// AddID registers an id. It returns the token name, which has a suffix when the name is taken.
func (t *Table) AddID(id, name string) string {
	id = strings.ToLower(id)
	if tok, ok := t.IDs[id]; ok {
		return tok
	}
	tok := name
	for n := 2; t.used[tok]; n++ {
		tok = fmt.Sprintf("%s#%d", name, n)
	}
	t.used[tok] = true
	t.IDs[id] = tok
	t.byToken[tok] = id
	hex := strings.ReplaceAll(id, "-", "")
	t.AddLiteral(hex, "<idhex:"+tok+">")
	t.AddLiteral(strings.ToUpper(hex), "<IDHEX:"+tok+">")
	return tok
}

// AddLiteral registers a string to replace. Empty strings are ignored.
func (t *Table) AddLiteral(value, token string) {
	if value == "" {
		return
	}
	t.Literals = append(t.Literals, TableLiteral{value, token})
}

func cipherToken(account string, c seed.Cipher, folders map[string]string) string {
	prefix := account
	if c.OrganizationID != "" {
		prefix = "org"
	} else if f := folders[c.FolderID]; f != "" {
		prefix += "/" + f
	}
	name := prefix + "/" + c.Name
	if c.Login != nil && c.Login.Username != "" {
		name += "@" + c.Login.Username
	}
	return name
}

// TableFromSeed builds the table of the ids that the seeder created.
func TableFromSeed(res *seed.Result) *Table {
	t := NewTable()
	for _, o := range res.Organizations {
		t.AddID(o.ID, "org/"+o.Name+":org")
		t.AddID(o.CollectionID, "org/"+o.Name+":collection")
	}
	for _, a := range res.Accounts {
		t.AddID(a.UserID, a.Name+":user")
		folders := map[string]string{}
		for _, f := range a.Folders {
			folders[f.ID] = f.Name
			t.AddID(f.ID, a.Name+"/"+f.Name+":folder")
		}
		for _, c := range a.Ciphers {
			t.AddID(c.ID, cipherToken(a.Name, c, folders))
			if s := c.SSHKey; s != nil {
				// The OpenSSH check bytes of a private key change at each seed run, and so does the whole RSA key.
				fields := [][2]string{{s.PrivateKey, "private_key"}}
				if strings.HasPrefix(s.PublicKey, "ssh-rsa ") {
					fields = append(fields, [2]string{s.PublicKey, "public_key"}, [2]string{s.KeyFingerprint, "fingerprint"})
				}
				for _, f := range fields {
					tok := "<random:" + c.Name + ":" + f[1] + ">"
					t.AddLiteral(f[0], tok)
					t.AddLiteral(jsonEscape(f[0]), tok)
				}
			}
		}
	}
	return t
}

// Learn registers the ids of the entries in the output of "list --raw" that the table does not know.
func (t *Table) Learn(account string, listRaw []byte) error {
	var entries []struct {
		ID     string  `json:"id"`
		Name   string  `json:"name"`
		User   *string `json:"user"`
		Folder *string `json:"folder"`
	}
	if err := json.Unmarshal(listRaw, &entries); err != nil {
		return fmt.Errorf("learn ids: %w", err)
	}
	type fresh struct{ id, name string }
	var added []fresh
	for _, e := range entries {
		if _, ok := t.IDs[strings.ToLower(e.ID)]; ok {
			continue
		}
		name := account
		if e.Folder != nil && *e.Folder != "" {
			name += "/" + *e.Folder
		}
		name += "/" + e.Name
		if e.User != nil && *e.User != "" {
			name += "@" + *e.User
		}
		added = append(added, fresh{e.ID, name})
	}
	// The server order of the new entries changes at each seed, so equal names would get their #N suffix at random.
	sort.SliceStable(added, func(i, j int) bool { return added[i].name < added[j].name })
	for i := 1; i < len(added); i++ {
		if added[i].name == added[i-1].name {
			return fmt.Errorf("learn ids: two new entries are named %q: the order of their suffixes is not deterministic", added[i].name)
		}
	}
	for _, f := range added {
		t.AddID(f.id, f.name)
	}
	return nil
}

var tokenRE = regexp.MustCompile(`<(id|ID|idhex|IDHEX):([^>]+)>`)

// Expand replaces the id tokens in an argument by the real ids.
func (t *Table) Expand(s string) (string, error) {
	var err error
	out := tokenRE.ReplaceAllStringFunc(s, func(m string) string {
		sub := tokenRE.FindStringSubmatch(m)
		id, ok := t.byToken[sub[2]]
		if !ok {
			err = fmt.Errorf("unknown id token %s", m)
			return m
		}
		switch sub[1] {
		case "ID":
			return strings.ToUpper(id)
		case "idhex":
			return strings.ReplaceAll(id, "-", "")
		case "IDHEX":
			return strings.ToUpper(strings.ReplaceAll(id, "-", ""))
		}
		return id
	})
	return out, err
}

// Normalize replaces ids and literals by tokens.
func (t *Table) Normalize(b []byte) []byte {
	lits := append([]TableLiteral(nil), t.Literals...)
	sort.SliceStable(lits, func(i, j int) bool { return len(lits[i].Value) > len(lits[j].Value) })
	for _, l := range lits {
		b = bytes.ReplaceAll(b, []byte(l.Value), []byte(l.Token))
	}
	return uuidRE.ReplaceAllFunc(b, func(m []byte) []byte {
		tok, ok := t.IDs[strings.ToLower(string(m))]
		if !ok {
			return m
		}
		if string(m) != strings.ToLower(string(m)) {
			return []byte("<ID:" + tok + ">")
		}
		return []byte("<id:" + tok + ">")
	})
}

// MarshalJSON output is stable: the maps are sorted and the literals keep their order.
func (t *Table) Marshal() ([]byte, error) {
	return json.MarshalIndent(t, "", "  ")
}

// UnmarshalTable loads a table that Marshal wrote.
func UnmarshalTable(b []byte) (*Table, error) {
	t := NewTable()
	if err := json.Unmarshal(b, t); err != nil {
		return nil, err
	}
	for id, tok := range t.IDs {
		t.byToken[tok] = id
		t.used[tok] = true
	}
	return t, nil
}

// jsonEscape returns the form of a string inside a JSON string literal.
func jsonEscape(s string) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	q := strings.TrimSuffix(b.String(), "\n")
	return q[1 : len(q)-1]
}
