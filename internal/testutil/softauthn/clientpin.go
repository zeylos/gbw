package softauthn

import (
	"github.com/fxamacker/cbor/v2"
)

// Subcommands of authenticatorClientPIN.
const (
	SubGetPINRetries     = 0x01
	SubGetKeyAgreement   = 0x02
	SubGetPINToken       = 0x05
	SubGetTokenWithPerms = 0x09
	cmdClientPIN         = 0x06
	supportedPermissions = PermMakeCredential | PermGetAssertion
	powerCycleStateKey   = 4
)

type clientPINReq struct {
	Protocol     uint            `cbor:"1,keyasint"`
	Sub          uint            `cbor:"2,keyasint"`
	KeyAgreement cbor.RawMessage `cbor:"3,keyasint,omitempty"`
	PINAuth      []byte          `cbor:"4,keyasint,omitempty"`
	NewPINEnc    []byte          `cbor:"5,keyasint,omitempty"`
	PINHashEnc   []byte          `cbor:"6,keyasint,omitempty"`
	Permissions  uint            `cbor:"9,keyasint,omitempty"`
	RPID         string          `cbor:"10,keyasint,omitempty"`
}

func (h *Handle) clientPIN(body []byte) []byte {
	k := h.k
	var req clientPINReq
	if err := cbor.Unmarshal(body, &req); err != nil {
		return status(StatusInvalidParameter)
	}
	k.record(Request{Kind: "clientPIN", SubCommand: byte(req.Sub), Protocol: req.Protocol, Permissions: byte(req.Permissions)})
	k.mu.Lock()
	defer k.mu.Unlock()
	k.next = nil
	switch req.Sub {
	case SubGetPINRetries:
		return k.getPINRetries()
	case SubGetKeyAgreement:
		return k.getKeyAgreement(req)
	case SubGetPINToken:
		return k.getToken(req, false)
	case SubGetTokenWithPerms:
		if !k.cfg.PinUvAuthToken {
			return status(StatusInvalidSubcommand)
		}
		return k.getToken(req, true)
	}
	return status(StatusInvalidSubcommand)
}

func (k *Key) getPINRetries() []byte {
	m := map[int]any{3: k.pin.retries}
	if k.pin.authBlocked || k.hasVersion("FIDO_2_1") {
		m[powerCycleStateKey] = k.pin.authBlocked
	}
	return ok(m)
}

func (k *Key) hasVersion(v string) bool {
	for _, x := range k.cfg.Versions {
		if x == v {
			return true
		}
	}
	return false
}

func (k *Key) getKeyAgreement(req clientPINReq) []byte {
	if !k.supportsProto(pinProto(req.Protocol)) {
		return status(StatusInvalidParameter)
	}
	pub := k.pin.ka.PublicKey()
	if k.cfg.Fault.WrongKeyAgreementKey {
		pub = newKeyAgreementKey().PublicKey()
	}
	return ok(map[int]cbor.RawMessage{1: marshalECDHKey(pub)})
}

func (k *Key) getToken(req clientPINReq, withPerms bool) []byte {
	proto := pinProto(req.Protocol)
	if !k.supportsProto(proto) {
		return status(StatusInvalidParameter)
	}
	if len(req.KeyAgreement) == 0 || len(req.PINHashEnc) == 0 {
		return status(StatusMissingParameter)
	}
	perms, rpID, st := byte(supportedPermissions), "", byte(StatusOK)
	if withPerms {
		if perms, rpID, st = tokenRequestPermissions(req); st != StatusOK {
			return status(st)
		}
	}
	peer, err := parseECDHKey(req.KeyAgreement)
	if err != nil {
		return status(StatusInvalidParameter)
	}
	shared, err := deriveShared(proto, k.pin.ka, peer)
	if err != nil {
		return status(StatusInvalidParameter)
	}
	hash, err := proto.decrypt(shared, req.PINHashEnc)
	if err != nil || len(hash) != 16 {
		return status(StatusInvalidParameter)
	}
	if st := k.checkPIN(hash); st != StatusOK {
		return status(st)
	}
	enc, err := proto.encrypt(shared, k.issueToken(proto, perms, rpID))
	if err != nil {
		return status(StatusInvalidParameter)
	}
	return ok(map[int][]byte{2: enc})
}

func tokenRequestPermissions(req clientPINReq) (perms byte, rpID string, st byte) {
	if req.Permissions == 0 {
		return 0, "", StatusInvalidParameter
	}
	if req.Permissions&^supportedPermissions != 0 {
		return 0, "", StatusUnauthorizedPerm
	}
	if req.RPID == "" {
		return 0, "", StatusMissingParameter
	}
	return byte(req.Permissions), req.RPID, StatusOK
}
