package softauthn

import (
	"encoding/binary"
	"io"

	"github.com/fxamacker/cbor/v2"
)

type makeCredentialReq struct {
	Hash []byte `cbor:"1,keyasint"`
	RP   struct {
		ID string `cbor:"id"`
	} `cbor:"2,keyasint"`
	User   userEntity `cbor:"3,keyasint"`
	Params []struct {
		Type string `cbor:"type"`
		Alg  int    `cbor:"alg"`
	} `cbor:"4,keyasint"`
	Exclude []credDesc      `cbor:"5,keyasint,omitempty"`
	Ext     cbor.RawMessage `cbor:"6,keyasint,omitempty"`
	Options map[string]bool `cbor:"7,keyasint,omitempty"`
	PinAuth []byte          `cbor:"8,keyasint,omitempty"`
	PinProt uint            `cbor:"9,keyasint,omitempty"`
}

func (k *Key) chooseAlgorithm(req *makeCredentialReq) int {
	for _, p := range req.Params {
		if p.Type != "public-key" {
			continue
		}
		for _, a := range k.cfg.Algorithms {
			if a == p.Alg && !k.cfg.U2FOnly {
				return a
			}
		}
	}
	return 0
}

// wantsHMACSecret reports whether the request asks for hmac-secret and the key supports it.
func (k *Key) wantsHMACSecret(ext cbor.RawMessage) bool {
	raw, asked := extensionInput(ext, hmacSecretName)
	var on bool
	return asked && k.cfg.HMACSecret && cbor.Unmarshal(raw, &on) == nil && on
}

func (h *Handle) makeCredential(body []byte, cancel <-chan struct{}) []byte {
	k := h.k
	var req makeCredentialReq
	if err := cbor.Unmarshal(body, &req); err != nil || len(req.Hash) != 32 || req.RP.ID == "" {
		return status(StatusInvalidParameter)
	}
	rk := req.Options["rk"]
	i := k.record(Request{Kind: "makeCredential", RPID: req.RP.ID, UP: true, PINAuth: len(req.PinAuth) > 0,
		Protocol: req.PinProt, RK: rk})
	if k.cfg.Fault.Status != 0 {
		return status(k.cfg.Fault.Status)
	}
	k.mu.Lock()
	k.next = nil
	pinSet := k.pinSet()
	k.mu.Unlock()
	alg := k.chooseAlgorithm(&req)
	if alg == 0 {
		return status(StatusUnsupportedAlg)
	}
	if rk && !k.cfg.ResidentKey {
		return status(StatusUnsupportedOption)
	}
	uv, st := k.userVerified(req.PinAuth, req.PinProt, req.Hash, PermMakeCredential, req.RP.ID)
	if st != StatusOK {
		return status(st)
	}
	if !uv && (k.cfg.AlwaysUv || pinSet) {
		return status(StatusPINRequired)
	}
	k.update(i, func(r *Request) { r.UV = uv })
	if err := h.waitTouch(cancel); err != nil {
		k.update(i, func(r *Request) { r.Cancelled = true })
		if err == io.EOF {
			return nil
		}
		return status(StatusKeepaliveCancel)
	}
	k.update(i, func(r *Request) { r.Touched = true })
	c, err := k.newCredential(req.RP.ID, alg, false)
	if err != nil {
		return status(StatusUnsupportedAlg)
	}
	flags := byte(flagUP | flagAT)
	if uv && !k.cfg.Fault.NoUVFlag {
		flags |= flagUV
	}
	if rk {
		c.Resident = true
		c.User = User{ID: req.User.ID, Name: req.User.Name, DisplayName: req.User.DisplayName}
	}
	var ext []byte
	if k.wantsHMACSecret(req.Ext) {
		c.initSecrets()
		ext, _ = cbor.Marshal(map[string]bool{hmacSecretName: true})
		flags |= flagED
	}
	k.add(c)
	k.mu.Lock()
	k.consumeToken()
	k.mu.Unlock()
	data := make([]byte, 16)
	data = binary.BigEndian.AppendUint16(data, uint16(len(c.ID)))
	data = append(data, c.ID...)
	data = append(data, c.COSEKey()...)
	data = append(data, ext...)
	ad := h.authData(req.RP.ID, flags, data)
	return ok(map[int]any{1: "none", 2: ad, 3: map[string]any{}})
}
