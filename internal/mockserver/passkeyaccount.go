package mockserver

import (
	"crypto/hkdf"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/zeylos/gbw/internal/testutil/seed"
)

// PasskeyStyle selects the wire details of the passkey login in which the two server families differ.
type PasskeyStyle int

const (
	// PasskeyStyleAuto follows Options.Flavor.
	PasskeyStyleAuto PasskeyStyle = iota
	// PasskeyStyleVaultwarden accepts clientDataJson and clientDataJSON, uses RFC 4122 user handles and camelCase
	// UserDecryptionOptions, with a PascalCase WebAuthnPrfOption.
	PasskeyStyleVaultwarden
	// PasskeyStyleOfficial accepts clientDataJSON only, uses .NET GUID user handles and PascalCase UserDecryptionOptions.
	PasskeyStyleOfficial
)

func (s *Server) passkeyStyle() PasskeyStyle {
	switch {
	case s.opt.PasskeyStyle != PasskeyStyleAuto:
		return s.opt.PasskeyStyle
	case s.opt.Flavor == Official:
		return PasskeyStyleOfficial
	}
	return PasskeyStyleVaultwarden
}

// PRFKeySet is the key set that a client stores with a passkey that has the PRF extension.
type PRFKeySet struct {
	// EncryptedPrivateKey is a type 2 cipherstring of the PKCS#8 DER RSA private key, under the key from the PRF output.
	EncryptedPrivateKey string
	// EncryptedUserKey is a type 4 cipherstring of the 64 byte user key, under the RSA public key.
	EncryptedUserKey string
	// EncryptedPublicKey is a type 2 cipherstring of the SPKI DER public key, under the user key.
	EncryptedPublicKey string
}

// PRFKey derives the 64 byte symmetric key of a PRF output: HKDF-Expand with SHA-256, the output as the key.
func PRFKey(prf []byte) (seed.Key, error) {
	if len(prf) != 32 {
		return seed.Key{}, errors.New("mockserver: the PRF output must have 32 bytes")
	}
	enc, err := hkdf.Expand(sha256.New, prf, "enc", 32)
	if err != nil {
		return seed.Key{}, err
	}
	mac, err := hkdf.Expand(sha256.New, prf, "mac", 32)
	if err != nil {
		return seed.Key{}, err
	}
	return seed.KeyFromBytes(append(enc, mac...))
}

// NewPRFKeySet builds a key set the way the Bitwarden clients do, with a fresh RSA-2048 key pair.
func NewPRFKeySet(userKey seed.Key, prf []byte) (PRFKeySet, error) {
	prfKey, err := PRFKey(prf)
	if err != nil {
		return PRFKeySet{}, err
	}
	kp, err := seed.NewKeyPair(prfKey)
	if err != nil {
		return PRFKeySet{}, err
	}
	userKeyForPasskey, err := seed.EncryptRSA(&kp.Private.PublicKey, userKey.Bytes())
	if err != nil {
		return PRFKeySet{}, err
	}
	pub, err := x509.MarshalPKIXPublicKey(&kp.Private.PublicKey)
	if err != nil {
		return PRFKeySet{}, err
	}
	encPub, err := seed.EncryptBytes(userKey, pub)
	if err != nil {
		return PRFKeySet{}, err
	}
	return PRFKeySet{EncryptedPrivateKey: kp.EncryptedPrivate, EncryptedUserKey: userKeyForPasskey, EncryptedPublicKey: encPub}, nil
}

// OpenUserKey runs the chain of a client: PRF output, symmetric key, RSA private key, user key.
func (ks PRFKeySet) OpenUserKey(prf []byte) (seed.Key, error) {
	prfKey, err := PRFKey(prf)
	if err != nil {
		return seed.Key{}, err
	}
	der, err := seed.DecryptBytes(prfKey, ks.EncryptedPrivateKey)
	if err != nil {
		return seed.Key{}, err
	}
	priv, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return seed.Key{}, err
	}
	rsaKey, isRSA := priv.(*rsa.PrivateKey)
	if !isRSA {
		return seed.Key{}, errors.New("mockserver: the private key is not RSA")
	}
	raw, err := seed.DecryptRSA(rsaKey, ks.EncryptedUserKey)
	if err != nil {
		return seed.Key{}, err
	}
	return seed.KeyFromBytes(raw)
}

// PasskeyConfig describes a passkey that AddPasskey registers for an account.
type PasskeyConfig struct {
	Name         string
	CredentialID []byte
	// COSEPublicKey is the CBOR COSE_Key of the credential. The server checks the signatures with it.
	COSEPublicKey []byte
	// Verify replaces the check with COSEPublicKey, for example softauthn.VerifyFunc(key).
	Verify func(credentialID, authenticatorData, clientDataHash, signature []byte) error
	// UserHandle overrides the user handle that the server expects. The default follows the style of the server.
	UserHandle []byte
	// PRFOutput is the 32 byte PRF output. The server then stores a real key set, built with it. Without it the
	// passkey has no key set.
	PRFOutput []byte
	// SupportsPRF marks a passkey with the PRF extension but without a key set. A PRFOutput implies it.
	SupportsPRF bool
}

// Passkey is a registered passkey credential of an account.
type Passkey struct {
	srv    *Server
	acct   *Account
	id     string
	name   string
	credID []byte
	handle []byte
	cose   []byte
	verify func(credentialID, authenticatorData, clientDataHash, signature []byte) error

	supportsPRF bool
	keys        PRFKeySet
	hasKeys     bool
	// lastIssuedMS is the issue time of the last challenge that this passkey answered.
	lastIssuedMS int64
}

func uuidBytes(id string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(id, "-", ""))
	if err != nil || len(b) != 16 {
		panic("mockserver: bad UUID " + id)
	}
	return b
}

// dotNetGUIDBytes is Guid.ToByteArray: the first three groups are little endian.
func dotNetGUIDBytes(id string) []byte {
	b := uuidBytes(id)
	b[0], b[1], b[2], b[3] = b[3], b[2], b[1], b[0]
	b[4], b[5] = b[5], b[4]
	b[6], b[7] = b[7], b[6]
	return b
}

func (s *Server) userHandleFor(a *Account) []byte {
	if s.passkeyStyle() == PasskeyStyleOfficial {
		return dotNetGUIDBytes(a.id)
	}
	return uuidBytes(a.id)
}

// UserHandle is the user handle that this server expects for the account.
func (a *Account) UserHandle() []byte { return a.srv.userHandleFor(a) }

// AddPasskey registers a passkey for the account.
func (a *Account) AddPasskey(cfg PasskeyConfig) *Passkey {
	s := a.srv
	s.t.Helper()
	if len(cfg.CredentialID) == 0 || (cfg.COSEPublicKey == nil && cfg.Verify == nil) {
		s.t.Fatal("mockserver: AddPasskey needs a credential id and a public key or a verifier")
	}
	p := &Passkey{srv: s, acct: a, id: newUUID(), name: cfg.Name, credID: append([]byte(nil), cfg.CredentialID...),
		cose: cfg.COSEPublicKey, verify: cfg.Verify, supportsPRF: cfg.SupportsPRF || cfg.PRFOutput != nil}
	if p.name == "" {
		p.name = "Passkey"
	}
	p.handle = cfg.UserHandle
	if p.handle == nil {
		p.handle = s.userHandleFor(a)
	}
	if cfg.PRFOutput != nil {
		ks, err := NewPRFKeySet(a.userKey, cfg.PRFOutput)
		must(s.t, err)
		p.keys, p.hasKeys = ks, true
	}
	s.mu.Lock()
	a.passkeys = append(a.passkeys, p)
	s.mu.Unlock()
	return p
}

// Passkeys returns the passkeys of the account.
func (a *Account) Passkeys() []*Passkey {
	a.srv.mu.Lock()
	defer a.srv.mu.Unlock()
	return append([]*Passkey(nil), a.passkeys...)
}

// ID is the credential record id.
func (p *Passkey) ID() string { return p.id }

// CredentialID returns the credential id.
func (p *Passkey) CredentialID() []byte { return append([]byte(nil), p.credID...) }

// UserHandle returns the user handle that the server expects with this passkey.
func (p *Passkey) UserHandle() []byte { return append([]byte(nil), p.handle...) }

// PRFEnabled reports whether the passkey has a key set.
func (p *Passkey) PRFEnabled() bool {
	p.srv.mu.Lock()
	defer p.srv.mu.Unlock()
	return p.prfEnabledLocked()
}

func (p *Passkey) prfEnabledLocked() bool { return p.supportsPRF && p.hasKeys }

// KeySet returns the key set of the passkey, and false when it has none.
func (p *Passkey) KeySet() (PRFKeySet, bool) {
	p.srv.mu.Lock()
	defer p.srv.mu.Unlock()
	return p.keys, p.hasKeys
}

// EnablePRF builds a key set from the PRF output, as the web vault does for "enable encryption".
func (p *Passkey) EnablePRF(prf []byte) {
	ks, err := NewPRFKeySet(p.acct.userKey, prf)
	must(p.srv.t, err)
	p.srv.mu.Lock()
	p.keys, p.hasKeys, p.supportsPRF = ks, true, true
	p.srv.mu.Unlock()
}

func (p *Passkey) b64CredentialID() string { return base64.RawURLEncoding.EncodeToString(p.credID) }

// loginPRFOption is the option in the token response, in PascalCase.
func (p *Passkey) loginPRFOption() obj {
	return obj{"EncryptedPrivateKey": p.keys.EncryptedPrivateKey, "EncryptedUserKey": p.keys.EncryptedUserKey,
		"CredentialId": p.b64CredentialID(), "Transports": []any{}}
}

// syncPRFOption is the option in the sync response, in camelCase.
func (p *Passkey) syncPRFOption() obj {
	return obj{"encryptedPrivateKey": p.keys.EncryptedPrivateKey, "encryptedUserKey": p.keys.EncryptedUserKey,
		"credentialId": p.b64CredentialID(), "transports": []any{}}
}

func (p *Passkey) prfStatus() int {
	switch {
	case !p.supportsPRF:
		return 0
	case p.hasKeys:
		return 2
	}
	return 1
}

func (p *Passkey) toJSON() obj {
	out := obj{"id": p.id, "name": p.name, "prfStatus": p.prfStatus(), "encryptedUserKey": nil, "encryptedPublicKey": nil,
		"object": "webauthnCredential"}
	if p.hasKeys {
		out["encryptedUserKey"], out["encryptedPublicKey"] = p.keys.EncryptedUserKey, p.keys.EncryptedPublicKey
	}
	return out
}

func (a *Account) syncPRFOptionsLocked() []any {
	var out []any
	for _, p := range a.passkeys {
		if p.prfEnabledLocked() {
			out = append(out, p.syncPRFOption())
		}
	}
	return out
}
