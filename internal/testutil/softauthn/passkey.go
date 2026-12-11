package softauthn

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

// StatusError is a CTAP status other than success, as the client side helpers report it.
type StatusError struct{ Code byte }

func (e *StatusError) Error() string { return fmt.Sprintf("softauthn: CTAP status 0x%02x", e.Code) }

func statusError(resp []byte) error {
	if len(resp) == 0 {
		return errors.New("softauthn: empty answer")
	}
	return &StatusError{Code: resp[0]}
}

// PRFSalt maps a WebAuthn prf input to the salt that a browser sends to the hmac-secret extension.
func PRFSalt(input []byte) []byte {
	h := sha256.New()
	h.Write([]byte("WebAuthn PRF"))
	h.Write([]byte{0})
	h.Write(input)
	return h.Sum(nil)
}

type deviceInfo struct {
	protocols []int
	options   map[string]bool
}

func call(ctx context.Context, ch CBORer, cmd byte, req any) ([]byte, error) {
	payload := []byte{cmd}
	if req != nil {
		body, err := cbor.Marshal(req)
		if err != nil {
			return nil, err
		}
		payload = append(payload, body...)
	}
	resp, err := ch.CBOR(ctx, payload, nil)
	if err != nil {
		return nil, err
	}
	if len(resp) == 0 || resp[0] != StatusOK {
		return nil, statusError(resp)
	}
	return resp[1:], nil
}

func fetchInfo(ctx context.Context, ch CBORer) (deviceInfo, error) {
	raw, err := call(ctx, ch, 0x04, nil)
	if err != nil {
		return deviceInfo{}, err
	}
	var w struct {
		Options   map[string]bool `cbor:"4,keyasint"`
		Protocols []int           `cbor:"6,keyasint"`
	}
	if err := cbor.Unmarshal(raw, &w); err != nil {
		return deviceInfo{}, err
	}
	return deviceInfo{protocols: w.Protocols, options: w.Options}, nil
}

func choosePINProtocol(info deviceInfo, want int) pinProto {
	if want != 0 {
		return pinProto(want)
	}
	for _, p := range info.protocols {
		if pinProto(p).valid() {
			return pinProto(p)
		}
	}
	return 1
}

// pinSession is the platform side of a PIN protocol run.
type pinSession struct {
	ch     CBORer
	info   deviceInfo
	proto  pinProto
	priv   *ecdh.PrivateKey
	shared []byte
}

func newPINSession(ctx context.Context, ch CBORer, protocol int) (*pinSession, error) {
	info, err := fetchInfo(ctx, ch)
	if err != nil {
		return nil, err
	}
	s := &pinSession{ch: ch, info: info, proto: choosePINProtocol(info, protocol)}
	raw, err := call(ctx, ch, cmdClientPIN, clientPINReq{Protocol: uint(s.proto), Sub: SubGetKeyAgreement})
	if err != nil {
		return nil, err
	}
	var resp struct {
		Key cbor.RawMessage `cbor:"1,keyasint"`
	}
	if err := cbor.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	peer, err := parseECDHKey(resp.Key)
	if err != nil {
		return nil, err
	}
	if s.priv, err = ecdh.P256().GenerateKey(rand.Reader); err != nil {
		return nil, err
	}
	if s.shared, err = deriveShared(s.proto, s.priv, peer); err != nil {
		return nil, err
	}
	return s, nil
}

// token gets a pinUvAuthToken with the permission and rpId. A key without the option pinUvAuthToken gets
// subcommand 0x05 and no permissions, as a CTAP 2.0 key needs.
func (s *pinSession) token(ctx context.Context, pin string, perm byte, rpID string) ([]byte, error) {
	enc, err := s.proto.encrypt(s.shared, pinHash(pin))
	if err != nil {
		return nil, err
	}
	req := clientPINReq{Protocol: uint(s.proto), Sub: SubGetPINToken, KeyAgreement: marshalECDHKey(s.priv.PublicKey()), PINHashEnc: enc}
	if s.info.options["pinUvAuthToken"] {
		req.Sub, req.Permissions, req.RPID = SubGetTokenWithPerms, uint(perm), rpID
	}
	raw, err := call(ctx, s.ch, cmdClientPIN, req)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Token []byte `cbor:"2,keyasint"`
	}
	if err := cbor.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	return s.proto.decrypt(s.shared, resp.Token)
}

// RegisterPasskeyRequest is the input of RegisterPasskey. It models the creation of a discoverable credential with
// the prf extension, as a browser does it.
type RegisterPasskeyRequest struct {
	RPID, RPName string
	UserID       []byte
	UserName     string
	DisplayName  string
	Algs         []int
	// ClientDataJSON is the client data of the creation. Its hash goes to makeCredential.
	ClientDataJSON []byte
	// PIN is the PIN of the key. An empty PIN sends no pinUvAuthParam.
	PIN string
	// PINProtocol forces a PIN protocol. Zero takes the first protocol of getInfo.
	PINProtocol int
	// PRFInput is the WebAuthn prf input. RegisterPasskey asks for its output in a getAssertion after the creation.
	PRFInput []byte
}

// RegisterPasskeyResult is the output of RegisterPasskey.
type RegisterPasskeyResult struct {
	Attestation  []byte
	CredentialID []byte
	// PRFOutput is the 32 byte output for PRFInput. It is nil when the key did not return the hmac-secret output.
	PRFOutput []byte
}

// RegisterPasskey makes a discoverable credential with hmac-secret, and then reads the PRF output for the input.
func RegisterPasskey(ctx context.Context, ch CBORer, r RegisterPasskeyRequest) (RegisterPasskeyResult, error) {
	var res RegisterPasskeyResult
	var sess *pinSession
	var err error
	if r.PIN != "" {
		if sess, err = newPINSession(ctx, ch, r.PINProtocol); err != nil {
			return res, err
		}
	}
	var params []map[string]any
	for _, a := range r.Algs {
		params = append(params, map[string]any{"type": "public-key", "alg": a})
	}
	hash := sha256.Sum256(r.ClientDataJSON)
	req := map[int]any{
		1: hash[:],
		2: map[string]any{"id": r.RPID, "name": r.RPName},
		3: userEntity{ID: r.UserID, Name: r.UserName, DisplayName: r.DisplayName},
		4: params,
		6: map[string]bool{hmacSecretName: true},
		7: map[string]bool{"rk": true},
	}
	if sess != nil {
		tok, err := sess.token(ctx, r.PIN, PermMakeCredential, r.RPID)
		if err != nil {
			return res, err
		}
		req[8], req[9] = sess.proto.authenticate(tok, hash[:]), int(sess.proto)
	}
	raw, err := call(ctx, ch, 0x01, req)
	if err != nil {
		return res, err
	}
	if res.Attestation, res.CredentialID, err = parseAttestation(append([]byte{StatusOK}, raw...)); err != nil {
		return res, err
	}
	if r.PRFInput == nil {
		return res, nil
	}
	a, err := AssertPasskey(ctx, ch, PasskeyAssertionRequest{RPID: r.RPID, ClientDataJSON: []byte("prf-after-creation"),
		AllowList: [][]byte{res.CredentialID}, PIN: r.PIN, PINProtocol: r.PINProtocol, PRFInput: r.PRFInput})
	res.PRFOutput = a.PRFOutput
	return res, err
}

// PasskeyAssertionRequest is the input of AssertPasskey.
type PasskeyAssertionRequest struct {
	RPID           string
	ClientDataJSON []byte
	// AllowList is empty for a discoverable login.
	AllowList [][]byte
	// PIN is the PIN of the key. An empty PIN sends no pinUvAuthParam.
	PIN         string
	PINProtocol int
	// PRFInput asks for the hmac-secret output when it is not nil.
	PRFInput []byte
}

// PasskeyAssertion is the answer of AssertPasskey.
type PasskeyAssertion struct {
	CredentialID, AuthData, Signature []byte
	UserID                            []byte
	UserName                          string
	// Count is numberOfCredentials, zero when the key sent none.
	Count int
	UV    bool
	// PRFOutput is the 32 byte output for the first salt.
	PRFOutput []byte
}

type assertionAnswer struct {
	Cred  credDesc   `cbor:"1,keyasint"`
	Auth  []byte     `cbor:"2,keyasint"`
	Sig   []byte     `cbor:"3,keyasint"`
	User  userEntity `cbor:"4,keyasint,omitempty"`
	Count int        `cbor:"5,keyasint,omitempty"`
}

// AssertPasskey sends getAssertion with user presence, a PIN token and hmac-secret as a browser does it.
func AssertPasskey(ctx context.Context, ch CBORer, r PasskeyAssertionRequest) (PasskeyAssertion, error) {
	var out PasskeyAssertion
	var sess *pinSession
	var err error
	if r.PIN != "" || r.PRFInput != nil {
		if sess, err = newPINSession(ctx, ch, r.PINProtocol); err != nil {
			return out, err
		}
	}
	hash := sha256.Sum256(r.ClientDataJSON)
	req := map[int]any{1: r.RPID, 2: hash[:]}
	if len(r.AllowList) > 0 {
		var allow []credDesc
		for _, id := range r.AllowList {
			allow = append(allow, credDesc{Type: "public-key", ID: id})
		}
		req[3] = allow
	}
	if r.PRFInput != nil {
		ext, err := sess.hmacSecretInput(PRFSalt(r.PRFInput))
		if err != nil {
			return out, err
		}
		req[4] = map[string]any{hmacSecretName: ext}
	}
	if r.PIN != "" {
		tok, err := sess.token(ctx, r.PIN, PermGetAssertion, r.RPID)
		if err != nil {
			return out, err
		}
		req[6], req[7] = sess.proto.authenticate(tok, hash[:]), int(sess.proto)
	}
	raw, err := call(ctx, ch, 0x02, req)
	if err != nil {
		return out, err
	}
	return parseAssertion(raw, sess, r.PRFInput != nil)
}

func (s *pinSession) hmacSecretInput(salt []byte) (map[int]any, error) {
	enc, err := s.proto.encrypt(s.shared, salt)
	if err != nil {
		return nil, err
	}
	m := map[int]any{1: cbor.RawMessage(marshalECDHKey(s.priv.PublicKey())), 2: enc, 3: s.proto.authenticate(s.shared, enc)}
	if s.proto != 1 {
		m[4] = int(s.proto)
	}
	return m, nil
}

func parseAssertion(raw []byte, sess *pinSession, wantPRF bool) (PasskeyAssertion, error) {
	var a assertionAnswer
	var out PasskeyAssertion
	if err := cbor.Unmarshal(raw, &a); err != nil {
		return out, err
	}
	if len(a.Auth) < 37 {
		return out, errors.New("softauthn: short authenticator data")
	}
	out = PasskeyAssertion{CredentialID: a.Cred.ID, AuthData: a.Auth, Signature: a.Sig, UserID: a.User.ID,
		UserName: a.User.Name, Count: a.Count, UV: a.Auth[32]&flagUV != 0}
	if !wantPRF {
		return out, nil
	}
	if a.Auth[32]&flagED == 0 {
		return out, errors.New("softauthn: no extension data in the answer")
	}
	var ext map[string][]byte
	if err := cbor.Unmarshal(a.Auth[37:], &ext); err != nil {
		return out, err
	}
	plain, err := sess.proto.decrypt(sess.shared, ext[hmacSecretName])
	if err != nil {
		return out, err
	}
	if len(plain) != 32 {
		return out, fmt.Errorf("softauthn: hmac-secret output of %d bytes", len(plain))
	}
	out.PRFOutput = plain
	return out, nil
}

// NextPasskeyAssertion sends getNextAssertion and parses the answer without extensions.
func NextPasskeyAssertion(ctx context.Context, ch CBORer) (PasskeyAssertion, error) {
	raw, err := call(ctx, ch, 0x08, nil)
	if err != nil {
		return PasskeyAssertion{}, err
	}
	return parseAssertion(raw, nil, false)
}
