package softauthn

import (
	"cmp"
	"io"

	"github.com/fxamacker/cbor/v2"
)

type getAssertionReq struct {
	RPID    string          `cbor:"1,keyasint"`
	Hash    []byte          `cbor:"2,keyasint"`
	Allow   []credDesc      `cbor:"3,keyasint,omitempty"`
	Ext     cbor.RawMessage `cbor:"4,keyasint,omitempty"`
	Options map[string]bool `cbor:"5,keyasint,omitempty"`
	PinAuth []byte          `cbor:"6,keyasint,omitempty"`
	PinProt uint            `cbor:"7,keyasint,omitempty"`
}

type userEntity struct {
	ID          []byte `cbor:"id"`
	Name        string `cbor:"name,omitempty"`
	DisplayName string `cbor:"displayName,omitempty"`
}

// userVerified applies the pinUvAuthParam rules. A request without a parameter is not an error here.
func (k *Key) userVerified(param []byte, protocol uint, clientDataHash []byte, perm byte, rpID string) (bool, byte) {
	if len(param) == 0 {
		return false, StatusOK
	}
	if k.cfg.Fault.TokenRejected {
		return false, StatusPINAuthInvalid
	}
	if protocol == 0 {
		return false, StatusMissingParameter
	}
	proto := pinProto(protocol)
	if !k.supportsProto(proto) {
		return false, StatusInvalidParameter
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.pinSet() {
		return false, StatusPINNotSet
	}
	if !k.verifyToken(proto, param, clientDataHash, perm, rpID) {
		return false, StatusPINAuthInvalid
	}
	return true, StatusOK
}

// uvRequired is true when the key refuses an operation without user verification.
func (k *Key) uvRequired() bool { return k.cfg.AlwaysUv || k.cfg.Fault.PINRequired }

func (k *Key) eligibleCredentials(rpID string, allow [][]byte, uv bool) []*Credential {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []*Credential
	seen := map[*Credential]bool{}
	visible := func(c *Credential) bool {
		return !(k.cfg.Fault.CredProtectRefusal && c.Resident && !uv)
	}
	if len(allow) == 0 {
		for i := len(k.creds) - 1; i >= 0; i-- {
			if c := k.creds[i]; c.Resident && c.RPID == rpID && visible(c) {
				out = append(out, c)
			}
		}
		return out
	}
	for _, id := range allow {
		for _, c := range k.creds {
			if !seen[c] && c.RPID == rpID && string(c.ID) == string(id) && visible(c) {
				seen[c] = true
				out = append(out, c)
			}
		}
	}
	return out
}

func (h *Handle) getAssertion(body []byte, cancel <-chan struct{}) []byte {
	k := h.k
	var req getAssertionReq
	if err := cbor.Unmarshal(body, &req); err != nil || len(req.Hash) != 32 || req.RPID == "" {
		return status(StatusInvalidParameter)
	}
	up := true
	if v, set := req.Options["up"]; set {
		up = v
	}
	var allow [][]byte
	for _, d := range req.Allow {
		allow = append(allow, d.ID)
	}
	_, hmacAsked := extensionInput(req.Ext, hmacSecretName)
	i := k.record(Request{Kind: "getAssertion", RPID: req.RPID, UP: up, Allow: allow, PINAuth: len(req.PinAuth) > 0,
		Protocol: req.PinProt, HMACSecret: hmacAsked})
	f := k.cfg.Fault
	if f.Status != 0 {
		return status(f.Status)
	}
	if f.MalformedCBOR {
		return append(status(StatusOK), 0xa3, 0x01, 0xa2)
	}
	k.mu.Lock()
	k.next = nil
	k.mu.Unlock()
	uv, st := k.userVerified(req.PinAuth, req.PinProt, req.Hash, PermGetAssertion, req.RPID)
	if st != StatusOK {
		return status(st)
	}
	if k.uvRequired() && !uv {
		return status(StatusPINRequired)
	}
	k.update(i, func(r *Request) { r.UV = uv })
	if !up && k.cfg.RejectUPFalse {
		return status(StatusUnsupportedOption)
	}
	if n := k.cfg.MaxCredentialCountInList; n > 0 && len(allow) > n {
		return status(StatusLimitExceeded)
	}
	for _, id := range allow {
		if l := k.cfg.MaxCredentialIDLength; l > 0 && len(id) > l {
			return status(StatusLimitExceeded)
		}
		if l := k.cfg.HiddenMaxIDLength; l > 0 && len(id) > l {
			return status(cmp.Or(k.cfg.HiddenMaxIDStatus, StatusRequestTooLarge))
		}
	}
	job, st := k.prepareHMAC(req.Ext, up)
	if st != StatusOK {
		return status(st)
	}
	creds := k.eligibleCredentials(req.RPID, allow, uv)
	if len(creds) == 0 {
		return status(StatusNoCredentials)
	}
	flags := byte(0)
	if up {
		if err := h.waitTouch(cancel); err != nil {
			k.update(i, func(r *Request) { r.Cancelled = true })
			if err == io.EOF {
				return nil
			}
			return status(StatusKeepaliveCancel)
		}
		k.update(i, func(r *Request) { r.Touched = true })
		flags = flagUP
		k.mu.Lock()
		k.consumeToken()
		k.mu.Unlock()
	}
	if uv && !f.NoUVFlag {
		flags |= flagUV
	}
	if f.NoUPFlag {
		flags &^= flagUP
	}
	var resps [][]byte
	for n, c := range creds {
		count := 0
		if n == 0 && len(creds) > 1 {
			count = len(creds)
		}
		resp, err := h.assertionResponse(c, &req, flags, uv && !f.NoUVFlag, job, count, len(allow) == 0)
		if err != nil {
			return status(StatusInvalidParameter)
		}
		resps = append(resps, resp)
	}
	k.mu.Lock()
	k.next = resps[1:]
	k.mu.Unlock()
	return resps[0]
}

// assertionResponse builds one answer. The user entity goes only with discoverable credentials of an empty
// allow list, and its names only with UV.
func (h *Handle) assertionResponse(c *Credential, req *getAssertionReq, flags byte, uv bool, job *hmacJob, count int, emptyAllow bool) ([]byte, error) {
	k := h.k
	ext, err := k.assertionExtensions(job, c, uv)
	if err != nil {
		return nil, err
	}
	if ext != nil && !k.cfg.Fault.NoEDFlag {
		flags |= flagED
	}
	ad := h.authData(req.RPID, flags, ext)
	if k.cfg.Fault.BadRPIDHash {
		ad[0] ^= 0xff
	}
	sig, err := c.Sign(append(append([]byte(nil), ad...), req.Hash...))
	if err != nil {
		return nil, err
	}
	m := map[int]any{1: credDesc{Type: "public-key", ID: c.ID}, 2: ad, 3: sig}
	if c.Resident && emptyAllow && !k.cfg.Fault.DropUserID {
		u := userEntity{ID: c.User.ID}
		if uv {
			u.Name, u.DisplayName = c.User.Name, c.User.DisplayName
		}
		m[4] = u
	}
	if count > 0 {
		m[5] = count
	}
	return ok(m), nil
}

func (h *Handle) getNextAssertion() []byte {
	k := h.k
	k.record(Request{Kind: "getNextAssertion"})
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(k.next) == 0 {
		return status(StatusNotAllowed)
	}
	resp := k.next[0]
	k.next = k.next[1:]
	return resp
}
