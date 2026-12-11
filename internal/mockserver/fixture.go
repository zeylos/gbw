package mockserver

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/zeylos/gbw/internal/testutil/seed"
)

// LoadFixture serves the recorded accounts of a fixture directory (test/fixture).
//
// The directory holds seed.json and one directory per account with prelogin.json, token.json and
// sync.json. The server answers the recorded prelogin and sync bodies. A login works with the
// recorded master password and gets fresh tokens in the recorded token body. The recorded accounts
// are editable but have no plaintext keys, so Account.AddItem is not available for them.
func (s *Server) LoadFixture(dir string) []*Account {
	s.t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "seed.json"))
	must(s.t, err)
	var res seed.Result
	must(s.t, json.Unmarshal(raw, &res))
	var out []*Account
	for _, sa := range res.Accounts {
		read := func(name string) obj {
			b, err := os.ReadFile(filepath.Join(dir, sa.Name, name))
			must(s.t, err)
			var o obj
			must(s.t, json.Unmarshal(b, &o))
			return o
		}
		mk, err := seed.MasterKey(sa.MasterPassword, sa.Email, sa.KDF)
		must(s.t, err)
		hash, err := seed.MasterPasswordHash(mk, sa.MasterPassword)
		must(s.t, err)
		sync := read("sync.json")
		a := &Account{
			srv: s, email: lowerEmail(sa.Email), password: sa.MasterPassword, kdf: sa.KDF, passwordHash: hash,
			apiSecret: randomString(24), prelogin: read("prelogin.json"), tokenTpl: read("token.json"),
			incomplete: map[string]bool{}, devices: map[string]bool{},
		}
		a.profile, _ = sync["profile"].(obj)
		a.id, _ = a.profile["id"].(string)
		a.name, _ = a.profile["name"].(string)
		a.protectedKey, _ = a.profile["key"].(string)
		a.extra = obj{}
		for k, v := range sync {
			switch k {
			case "ciphers":
				for _, c := range v.([]any) {
					a.ciphers = append(a.ciphers, c.(obj))
				}
			case "folders":
				for _, f := range v.([]any) {
					a.folders = append(a.folders, f.(obj))
				}
			case "collections":
				for _, c := range v.([]any) {
					a.colls = append(a.colls, c.(obj))
				}
			case "profile":
			default:
				a.extra[k] = v
			}
		}
		if sa.ClientSecret != "" {
			a.apiSecret = sa.ClientSecret
		}
		if sa.TwoFactor != nil {
			a.tf = TwoFactor{TOTPSecret: sa.TwoFactor.Secret}
		}
		s.mu.Lock()
		s.accounts = append(s.accounts, a)
		s.byEmail[a.email] = a
		s.mu.Unlock()
		out = append(out, a)
	}
	return out
}
