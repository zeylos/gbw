package softauthn

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
)

// Permission bits of a pinUvAuthToken.
const (
	PermMakeCredential = 0x01
	PermGetAssertion   = 0x02
)

const (
	initialRetries     = 8
	maxConsecutiveFail = 3
)

type token struct {
	value []byte
	proto pinProto
	perms byte
	// rpID is empty until the first use of a token that was made without an rpId.
	rpID string
}

type pinState struct {
	hash        []byte
	retries     int
	consecutive int
	authBlocked bool
	ka          *ecdh.PrivateKey
	tok         *token
}

func (k *Key) initPIN() {
	k.pin.retries = initialRetries
	k.pin.ka = newKeyAgreementKey()
	if k.cfg.PIN != "" {
		k.pin.hash = pinHash(k.cfg.PIN)
	}
}

func newKeyAgreementKey() *ecdh.PrivateKey {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return priv
}

func pinHash(pin string) []byte {
	h := sha256.Sum256([]byte(pin))
	return h[:16]
}

// SetPIN sets or changes the PIN and resets the retry counter.
func (k *Key) SetPIN(pin string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.pin.hash = pinHash(pin)
	k.pin.retries, k.pin.consecutive, k.pin.authBlocked = initialRetries, 0, false
}

// PINRetries returns the retry counter.
func (k *Key) PINRetries() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.pin.retries
}

// PowerCycleRequired reports whether the key waits for a Reconnect.
func (k *Key) PowerCycleRequired() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.pin.authBlocked
}

// Reconnect simulates a power cycle: it clears the PIN_AUTH_BLOCKED state, the token and the key agreement key.
func (k *Key) Reconnect() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.pin.consecutive, k.pin.authBlocked, k.pin.tok = 0, false, nil
	k.pin.ka = newKeyAgreementKey()
	k.next = nil
}

func (k *Key) pinSet() bool { return k.pin.hash != nil }

func (k *Key) supportsProto(p pinProto) bool {
	if len(k.cfg.PINProtocols) == 0 {
		return p == 1
	}
	for _, v := range k.cfg.PINProtocols {
		if pinProto(v) == p {
			return true
		}
	}
	return false
}

// checkPIN applies the retry rules. It returns the CTAP status, which is StatusOK for a correct PIN.
func (k *Key) checkPIN(candidate []byte) byte {
	p := &k.pin
	if !k.pinSet() {
		return StatusPINNotSet
	}
	if p.retries == 0 {
		return StatusPINBlocked
	}
	if p.authBlocked {
		return StatusPINAuthBlocked
	}
	if subtle.ConstantTimeCompare(candidate, p.hash) == 1 {
		p.retries, p.consecutive = initialRetries, 0
		return StatusOK
	}
	p.retries--
	p.consecutive++
	p.ka = newKeyAgreementKey()
	switch {
	case p.retries == 0:
		return StatusPINBlocked
	case p.consecutive >= maxConsecutiveFail:
		p.authBlocked = true
		return StatusPINAuthBlocked
	}
	return StatusPINInvalid
}

func (k *Key) issueToken(proto pinProto, perms byte, rpID string) []byte {
	v := make([]byte, tokenLen)
	if _, err := rand.Read(v); err != nil {
		panic(err)
	}
	k.pin.tok = &token{value: v, proto: proto, perms: perms, rpID: rpID}
	return v
}

// verifyToken checks a pinUvAuthParam over msg. It returns false for every defect, because CTAP gives one status.
func (k *Key) verifyToken(proto pinProto, param, msg []byte, perm byte, rpID string) bool {
	t := k.pin.tok
	if t == nil || t.proto != proto || t.perms&perm == 0 {
		return false
	}
	if t.rpID != "" && t.rpID != rpID {
		return false
	}
	if !proto.verify(t.value, msg, param) {
		return false
	}
	if t.rpID == "" {
		t.rpID = rpID
	}
	return true
}

// consumeToken ends the token after a user-presence operation.
func (k *Key) consumeToken() { k.pin.tok = nil }
