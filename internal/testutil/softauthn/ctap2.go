package softauthn

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"

	"github.com/fxamacker/cbor/v2"
)

// CTAP2 status codes that the key uses.
const (
	StatusOK                = 0x00
	StatusInvalidCommand    = 0x01
	StatusInvalidParameter  = 0x02
	StatusInvalidLength     = 0x03
	StatusMissingParameter  = 0x14
	StatusLimitExceeded     = 0x15
	StatusRequestTooLarge   = 0x39
	StatusUnsupportedAlg    = 0x26
	StatusUnsupportedOption = 0x2B
	StatusKeepaliveCancel   = 0x2D
	StatusNoCredentials     = 0x2E
	StatusNotAllowed        = 0x30
	StatusPINInvalid        = 0x31
	StatusPINBlocked        = 0x32
	StatusPINAuthInvalid    = 0x33
	StatusPINAuthBlocked    = 0x34
	StatusPINNotSet         = 0x35
	StatusPINRequired       = 0x36
	StatusInvalidSubcommand = 0x3E
	StatusUnauthorizedPerm  = 0x40
	flagUP                  = 0x01
	flagUV                  = 0x04
	flagAT                  = 0x40
	flagED                  = 0x80
)

type credDesc struct {
	Type string `cbor:"type"`
	ID   []byte `cbor:"id"`
}

func status(code byte) []byte { return []byte{code} }

func ok(v any) []byte {
	b, err := cbor.Marshal(v)
	if err != nil {
		panic(err)
	}
	return append([]byte{StatusOK}, b...)
}

func (h *Handle) runCBOR(data []byte, cancel <-chan struct{}) []byte {
	if len(data) == 0 {
		return status(StatusInvalidLength)
	}
	switch data[0] {
	case 0x04:
		return h.getInfo()
	case 0x01:
		return h.makeCredential(data[1:], cancel)
	case 0x02:
		return h.getAssertion(data[1:], cancel)
	case 0x08:
		return h.getNextAssertion()
	case cmdClientPIN:
		return h.clientPIN(data[1:])
	}
	return status(StatusInvalidCommand)
}

func (h *Handle) getInfo() []byte {
	k := h.k
	k.record(Request{Kind: "getInfo"})
	f := k.cfg.Fault
	if f.GetInfoStatus != 0 {
		return status(f.GetInfoStatus)
	}
	if f.GetInfoMalformed {
		return append(status(StatusOK), 0xa2, 0x01)
	}
	k.mu.Lock()
	pinSet := k.pinSet()
	k.mu.Unlock()
	opts := map[string]bool{"rk": k.cfg.ResidentKey, "up": true, "plat": false}
	if k.cfg.ClientPin || pinSet {
		opts["clientPin"] = true
	} else if k.cfg.PINSupported {
		opts["clientPin"] = false
	}
	if k.cfg.AlwaysUv {
		opts["alwaysUv"] = true
	}
	if k.cfg.PinUvAuthToken {
		opts["pinUvAuthToken"] = true
	}
	versions := k.cfg.Versions
	if len(versions) == 0 {
		versions = []string{"U2F_V2", "FIDO_2_0"}
	}
	m := map[int]any{1: versions, 3: make([]byte, 16), 4: opts, 5: 1200}
	if k.cfg.HMACSecret {
		m[2] = []string{"hmac-secret"}
	}
	if len(k.cfg.PINProtocols) > 0 {
		m[6] = k.cfg.PINProtocols
	}
	if k.cfg.ForcePINChange {
		m[0x0C] = true
	}
	if k.cfg.MaxCredentialCountInList > 0 {
		m[7] = k.cfg.MaxCredentialCountInList
	}
	if k.cfg.MaxCredentialIDLength > 0 {
		m[8] = k.cfg.MaxCredentialIDLength
	}
	return ok(m)
}

func (h *Handle) authData(rpID string, flags byte, extra []byte) []byte {
	hash := sha256.Sum256([]byte(rpID))
	ad := append([]byte(nil), hash[:]...)
	ad = append(ad, flags)
	ad = binary.BigEndian.AppendUint32(ad, h.k.nextCounter())
	return append(ad, extra...)
}

// randBytes is used for key handles and attestation serials.
func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}
