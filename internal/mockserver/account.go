package mockserver

import (
	"crypto/rand"
	"fmt"

	"github.com/zeylos/gbw/internal/testutil/seed"
)

// AccountConfig describes an account that AddAccount creates.
type AccountConfig struct {
	Email    string
	Password string
	// KDF defaults to PBKDF2 with 600000 iterations.
	KDF       seed.KDF
	Name      string
	TwoFactor TwoFactor
}

// Account is a user of the mock server.
type Account struct {
	srv *Server

	// Immutable after creation.
	id, email, name string
	password        string
	kdf             seed.KDF
	passwordHash    string
	apiSecret       string
	userKey         seed.Key
	keys            *seed.KeyPair
	protectedKey    string
	created         string

	// A recorded account keeps the recorded answers as templates.
	prelogin obj
	tokenTpl obj
	profile  obj

	tf         TwoFactor
	totpLast   int64
	emailCode  emailState
	incomplete map[string]bool
	challenge  []byte
	devices    map[string]bool
	passkeys   []*Passkey

	folders []obj
	ciphers []obj
	orgs    []*Org
	// colls and extra hold the recorded collections and the other recorded sync parts.
	colls []obj
	extra obj
}

type emailState struct {
	code     string
	sentAt   int64
	attempts int
	sends    int
}

// AddAccount creates an account with its keys and adds it to the server.
func (s *Server) AddAccount(cfg AccountConfig) *Account {
	s.t.Helper()
	if cfg.Email == "" || cfg.Password == "" {
		s.t.Fatal("mockserver: AddAccount needs an email and a password")
	}
	kdf := cfg.KDF
	if kdf == (seed.KDF{}) {
		kdf = seed.KDF{Type: seed.KDFPBKDF2, Iterations: 600000}
	}
	mk, err := seed.MasterKey(cfg.Password, cfg.Email, kdf)
	must(s.t, err)
	hash, err := seed.MasterPasswordHash(mk, cfg.Password)
	must(s.t, err)
	stretch, err := seed.StretchKey(mk)
	must(s.t, err)
	userKey, err := seed.NewKey()
	must(s.t, err)
	protected, err := seed.EncryptBytes(stretch, userKey.Bytes())
	must(s.t, err)
	kp, err := seed.NewKeyPair(userKey)
	must(s.t, err)

	a := &Account{
		srv: s, id: newUUID(), email: lowerEmail(cfg.Email), name: cfg.Name, password: cfg.Password,
		kdf: kdf, passwordHash: hash, apiSecret: randomString(24), userKey: userKey, keys: kp,
		protectedKey: protected, tf: cfg.TwoFactor, created: timestamp(s.Now()),
		incomplete: map[string]bool{}, devices: map[string]bool{},
	}
	if a.name == "" {
		a.name = cfg.Email
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byEmail[a.email] != nil {
		s.t.Fatalf("mockserver: account %s exists", a.email)
	}
	s.accounts = append(s.accounts, a)
	s.byEmail[a.email] = a
	return a
}

func must(t interface {
	Helper()
	Fatal(...any)
}, err error) {
	t.Helper()
	if err != nil {
		t.Fatal("mockserver: ", err)
	}
}

// Account returns the account with this email, or nil.
func (s *Server) Account(email string) *Account {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.byEmail[lowerEmail(email)]
}

// ID is the user id.
func (a *Account) ID() string { return a.id }

// Email is the lowercase email.
func (a *Account) Email() string { return a.email }

// Password is the master password.
func (a *Account) Password() string { return a.password }

// KDF returns the KDF parameters.
func (a *Account) KDF() seed.KDF { return a.kdf }

// UserKey is the symmetric user key. It is nil-valued for a recorded account.
func (a *Account) UserKey() seed.Key { return a.userKey }

// ProtectedKey is the user key encrypted with the stretched master key.
func (a *Account) ProtectedKey() string { return a.protectedKey }

// ClientID is the API key client id of the account.
func (a *Account) ClientID() string { return "user." + a.id }

// ClientSecret is the API key secret of the account.
func (a *Account) ClientSecret() string { return a.apiSecret }

// SetTwoFactor replaces the two-factor configuration of the account.
func (a *Account) SetTwoFactor(tf TwoFactor) {
	a.srv.mu.Lock()
	a.tf = tf
	a.srv.mu.Unlock()
}

// MasterPasswordHash returns the base64 hash that a client sends in the password grant.
func (a *Account) MasterPasswordHash() string { return a.passwordHash }

// DecryptString decrypts a cipherstring of the user key, for assertions.
func (a *Account) DecryptString(cs string) (string, error) { return seed.DecryptString(a.userKey, cs) }

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprint("mockserver: ", err))
	}
	return b
}

func deepCopy(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = deepCopy(e)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = deepCopy(e)
		}
		return out
	}
	return v
}

// Org0Key returns the encrypted key of the first organization of the account as the server sends it, or "".
func (a *Account) Org0Key() string {
	a.srv.mu.Lock()
	defer a.srv.mu.Unlock()
	if len(a.orgs) == 0 {
		return ""
	}
	return a.orgs[0].members[a.id].encKey
}
