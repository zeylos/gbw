// Package softauthn is a software FIDO2 and U2F authenticator for tests. It speaks CTAPHID at the report level,
// so the real framing code runs against it. It signs with RS256 or ES256. Test code only: no production package
// may import it (see internal/buildcheck).
package softauthn

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// COSE algorithm identifiers.
const (
	ES256 = -7
	RS256 = -257
)

// Config sets the behaviour of a Key. Set it before the first Open.
type Config struct {
	Name string
	// Algorithms is the preference list for makeCredential. The default is RS256.
	Algorithms []int
	// TouchDelay is the time between the start of a request and the touch.
	TouchDelay time.Duration
	// NeverTouch makes the key wait until Press is called.
	NeverTouch        bool
	KeepaliveInterval time.Duration
	// ClientPin and AlwaysUv set the getInfo options. AlwaysUv makes getAssertion without PIN fail.
	ClientPin, AlwaysUv bool
	// U2FOnly removes the CBOR capability.
	U2FOnly bool
	// MaxCredentialCountInList and MaxCredentialIDLength are the getInfo limits. A zero value omits the field.
	MaxCredentialCountInList, MaxCredentialIDLength int
	// HiddenMaxIDLength is a limit that getInfo does not report (a CTAP 2.0 key). A longer credential id in
	// the allow list gives HiddenMaxIDStatus, or REQUEST_TOO_LARGE when that is zero.
	HiddenMaxIDLength int
	HiddenMaxIDStatus byte
	// RejectUPFalse makes getAssertion with up=false fail with UNSUPPORTED_OPTION.
	RejectUPFalse   bool
	CredentialIDLen int
	// OpenError makes Open fail.
	OpenError error
	Fault     Fault

	// PIN is the PIN of the key. A key with a PIN reports clientPin true.
	PIN string
	// PINSupported makes a key without PIN report clientPin false instead of no clientPin option.
	PINSupported bool
	// HMACSecret enables the hmac-secret extension.
	HMACSecret bool
	// PINProtocols is the list of pinUvAuthProtocols in the order of getInfo. An empty list models a CTAP 2.0
	// key: no list in getInfo and protocol 1 only.
	PINProtocols []int
	// PinUvAuthToken reports the option pinUvAuthToken (a CTAP 2.1 key) and enables subcommand 0x09.
	PinUvAuthToken bool
	// ResidentKey reports the option rk true.
	ResidentKey bool
	// Versions overrides the getInfo versions. The default is U2F_V2 and FIDO_2_0.
	Versions []string
	// ForcePINChange reports forcePINChange true in getInfo.
	ForcePINChange bool
}

// Fault injects defects.
type Fault struct {
	// Status is the CTAP status of every getAssertion and makeCredential answer.
	Status byte
	// PINRequired answers getAssertion with PUAT_REQUIRED although getInfo says nothing.
	PINRequired bool
	// MalformedCBOR answers getAssertion with a status 0 and truncated CBOR.
	MalformedCBOR bool
	// GetInfoStatus and GetInfoMalformed break getInfo.
	GetInfoStatus    byte
	GetInfoMalformed bool
	// WrongCID sends every packet on another channel.
	WrongCID bool
	// PacketDelay waits before each packet of an answer.
	PacketDelay time.Duration
	// BadRPIDHash and NoUPFlag corrupt the authenticator data of a getAssertion answer.
	BadRPIDHash, NoUPFlag bool
	// NoAnswer makes the key ignore CBOR and MSG messages.
	NoAnswer bool
	// WrongKeyAgreementKey makes getKeyAgreement answer with a key that the key does not use.
	WrongKeyAgreementKey bool
	// HMACOutputWrongLength makes the hmac-secret output 16 bytes too long.
	HMACOutputWrongLength bool
	// NoEDFlag clears the ED flag but keeps the extension data in the authenticator data.
	NoEDFlag bool
	// NoUVFlag clears the UV flag of a verified assertion. The key then uses the secret without UV.
	NoUVFlag bool
	// CredProtectRefusal hides a discoverable credential from an assertion without UV (credProtect level 3).
	CredProtectRefusal bool
	// DropUserID leaves the user entity out of an assertion.
	DropUserID bool
	// ExtensionGarbage replaces the extension map of the authenticator data with invalid CBOR.
	ExtensionGarbage bool
	// TokenRejected answers every pinUvAuthParam with PIN_AUTH_INVALID.
	TokenRejected bool
}

// Request records one command that the key received.
type Request struct {
	Kind      string // getInfo, makeCredential, getAssertion, u2f-register, u2f-authenticate, u2f-check
	RPID      string
	UP        bool
	Allow     [][]byte
	Touched   bool
	Cancelled bool
	// SubCommand, Protocol and Permissions are the fields of a clientPIN request.
	SubCommand  byte
	Protocol    uint
	Permissions byte
	// PINAuth is true when the request had a pinUvAuthParam, and HMACSecret when it had the hmac-secret input.
	PINAuth, HMACSecret bool
	// UV is true when the key verified the pinUvAuthParam.
	UV bool
	// RK is true when a makeCredential request asked for a discoverable credential.
	RK bool
}

// User is the user entity of a discoverable credential.
type User struct {
	ID                []byte
	Name, DisplayName string
}

// Credential is a key pair of the authenticator.
type Credential struct {
	ID     []byte
	RPID   string
	Alg    int
	Legacy bool
	// Resident is true for a discoverable credential. User is its user entity.
	Resident bool
	User     User
	// HMACSecret is true when the credential has the two hmac-secret secrets.
	HMACSecret bool
	secretUV   [32]byte
	secretNoUV [32]byte
	rpHash     [32]byte
	rsa        *rsa.PrivateKey
	ec         *ecdsa.PrivateKey
}

// Key is one authenticator. Handles from Open share its state.
type Key struct {
	cfg   Config
	mu    sync.Mutex
	creds []*Credential
	reqs  []Request
	// counters
	cancels, opens, closes, counter int
	pressed                         bool
	u2fTouchAt                      time.Time
	attest                          *ecdsa.PrivateKey
	pin                             pinState
	next                            [][]byte
}

// New returns a key.
func New(cfg Config) *Key {
	if len(cfg.Algorithms) == 0 {
		cfg.Algorithms = []int{RS256}
	}
	if cfg.KeepaliveInterval == 0 {
		cfg.KeepaliveInterval = 20 * time.Millisecond
	}
	if cfg.CredentialIDLen == 0 {
		cfg.CredentialIDLen = 32
	}
	if cfg.Name == "" {
		cfg.Name = "softauthn"
	}
	k := &Key{cfg: cfg}
	k.initPIN()
	return k
}

var (
	rsaMu   sync.Mutex
	rsaPool []*rsa.PrivateKey
	rsaNext int
)

// rsaKey shares a few 2048-bit keys between credentials: key generation is slow and uniqueness does not matter.
func rsaKey() *rsa.PrivateKey {
	rsaMu.Lock()
	defer rsaMu.Unlock()
	const poolSize = 3
	if len(rsaPool) < poolSize {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		rsaPool = append(rsaPool, k)
		return k
	}
	rsaNext = (rsaNext + 1) % poolSize
	return rsaPool[rsaNext]
}

func (k *Key) newCredential(rpID string, alg int, legacy bool) (*Credential, error) {
	c := &Credential{ID: make([]byte, k.cfg.CredentialIDLen), RPID: rpID, Alg: alg, Legacy: legacy, rpHash: sha256.Sum256([]byte(rpID))}
	if _, err := rand.Read(c.ID); err != nil {
		return nil, err
	}
	switch alg {
	case RS256:
		if k.cfg.U2FOnly || legacy {
			return nil, errors.New("softauthn: U2F credentials are ES256")
		}
		c.rsa = rsaKey()
	case ES256:
		var err error
		if c.ec, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("softauthn: unsupported algorithm %d", alg)
	}
	return c, nil
}

func (k *Key) add(c *Credential) {
	k.mu.Lock()
	k.creds = append(k.creds, c)
	k.mu.Unlock()
}

// AddCredential stores a new credential for rpID. Alg 0 selects the first configured algorithm.
func (k *Key) AddCredential(rpID string, alg int) *Credential {
	if alg == 0 {
		alg = k.cfg.Algorithms[0]
	}
	c, err := k.newCredential(rpID, alg, false)
	if err != nil {
		panic(err)
	}
	k.add(c)
	return c
}

// AddLegacyU2F stores an ES256 credential as a U2F registration for the application id appID.
func (k *Key) AddLegacyU2F(appID string) *Credential {
	c, err := k.newCredential(appID, ES256, true)
	if err != nil {
		panic(err)
	}
	k.add(c)
	return c
}

// Credentials returns the stored credentials.
func (k *Key) Credentials() []*Credential {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]*Credential(nil), k.creds...)
}

// Requests returns the commands received so far.
func (k *Key) Requests() []Request {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := make([]Request, len(k.reqs))
	copy(out, k.reqs)
	return out
}

// RequestsOf counts the requests of one kind.
func (k *Key) RequestsOf(kind string) int {
	n := 0
	for _, r := range k.Requests() {
		if r.Kind == kind {
			n++
		}
	}
	return n
}

// Cancels returns the number of CTAPHID_CANCEL messages received.
func (k *Key) Cancels() int { k.mu.Lock(); defer k.mu.Unlock(); return k.cancels }

// Opens returns the number of successful Open calls.
func (k *Key) Opens() int { k.mu.Lock(); defer k.mu.Unlock(); return k.opens }

// OpenHandles returns the number of handles that are not closed.
func (k *Key) OpenHandles() int { k.mu.Lock(); defer k.mu.Unlock(); return k.opens - k.closes }

// Press simulates a touch of the button.
func (k *Key) Press() { k.mu.Lock(); k.pressed = true; k.mu.Unlock() }

func (k *Key) takePress() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	p := k.pressed
	k.pressed = false
	return p
}

func (k *Key) record(r Request) int {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.reqs = append(k.reqs, r)
	return len(k.reqs) - 1
}

func (k *Key) update(i int, f func(*Request)) {
	k.mu.Lock()
	defer k.mu.Unlock()
	f(&k.reqs[i])
}

func (k *Key) nextCounter() uint32 {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.counter++
	return uint32(k.counter)
}

func (k *Key) find(rpID string, id []byte) *Credential {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, c := range k.creds {
		if c.rpHash == sha256.Sum256([]byte(rpID)) && string(c.ID) == string(id) {
			return c
		}
	}
	return nil
}

func (k *Key) findByApp(app [32]byte, id []byte) *Credential {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, c := range k.creds {
		if c.Alg == ES256 && c.rpHash == app && string(c.ID) == string(id) {
			return c
		}
	}
	return nil
}

// Sign signs msg (authenticatorData || clientDataHash).
func (c *Credential) Sign(msg []byte) ([]byte, error) {
	h := sha256.Sum256(msg)
	if c.rsa != nil {
		return rsa.SignPKCS1v15(rand.Reader, c.rsa, crypto.SHA256, h[:])
	}
	return ecdsa.SignASN1(rand.Reader, c.ec, h[:])
}

// Verify checks a signature over msg (authenticatorData || clientDataHash) with the public key.
func (c *Credential) Verify(msg, sig []byte) error {
	h := sha256.Sum256(msg)
	if c.rsa != nil {
		return rsa.VerifyPKCS1v15(&c.rsa.PublicKey, crypto.SHA256, h[:], sig)
	}
	if !ecdsa.VerifyASN1(&c.ec.PublicKey, h[:], sig) {
		return errors.New("softauthn: bad ES256 signature")
	}
	return nil
}

// COSEKey returns the CBOR COSE_Key of the public key.
func (c *Credential) COSEKey() []byte {
	var m any
	if c.rsa != nil {
		e := big.NewInt(int64(c.rsa.E)).Bytes()
		m = map[int]any{1: 3, 3: RS256, -1: c.rsa.N.Bytes(), -2: e}
	} else {
		b, _ := c.ec.PublicKey.Bytes()
		m = map[int]any{1: 2, 3: ES256, -1: 1, -2: b[1:33], -3: b[33:65]}
	}
	out, err := cbor.Marshal(m)
	if err != nil {
		panic(err)
	}
	return out
}

// VerifyFunc returns a signature check for the mock server. It accepts a signature that any credential
// of the given keys with that id verifies over authenticatorData || SHA-256(clientDataJSON).
func VerifyFunc(keys ...*Key) func(credentialID, authenticatorData, clientDataHash, signature []byte) error {
	return func(id, authData, cdh, sig []byte) error {
		msg := append(append([]byte(nil), authData...), cdh...)
		for _, k := range keys {
			for _, c := range k.Credentials() {
				if string(c.ID) == string(id) {
					return c.Verify(msg, sig)
				}
			}
		}
		return errors.New("softauthn: unknown credential")
	}
}
