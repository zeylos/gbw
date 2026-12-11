package softauthn

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"

	"github.com/fxamacker/cbor/v2"
)

const hmacSecretName = "hmac-secret"

type hmacSecretInput struct {
	KeyAgreement cbor.RawMessage `cbor:"1,keyasint"`
	SaltEnc      []byte          `cbor:"2,keyasint"`
	SaltAuth     []byte          `cbor:"3,keyasint"`
	Protocol     uint            `cbor:"4,keyasint,omitempty"`
}

// hmacJob holds the verified salts of one getAssertion request.
type hmacJob struct {
	proto  pinProto
	shared []byte
	salts  [][]byte
}

func (c *Credential) initSecrets() {
	if _, err := rand.Read(c.secretUV[:]); err != nil {
		panic(err)
	}
	if _, err := rand.Read(c.secretNoUV[:]); err != nil {
		panic(err)
	}
	c.HMACSecret = true
}

// Secrets returns the two hmac-secret secrets of the credential: with UV and without UV.
func (c *Credential) Secrets() (withUV, withoutUV []byte) {
	return append([]byte(nil), c.secretUV[:]...), append([]byte(nil), c.secretNoUV[:]...)
}

// HMACOutput returns the 32 byte hmac-secret output that the key gives for a salt of 32 bytes.
func (c *Credential) HMACOutput(uv bool, salt []byte) []byte {
	secret := c.secretNoUV[:]
	if uv {
		secret = c.secretUV[:]
	}
	m := hmac.New(sha256.New, secret)
	m.Write(salt)
	return m.Sum(nil)
}

func extensionInput(ext cbor.RawMessage, name string) (cbor.RawMessage, bool) {
	if len(ext) == 0 {
		return nil, false
	}
	var m map[string]cbor.RawMessage
	if err := cbor.Unmarshal(ext, &m); err != nil {
		return nil, false
	}
	v, found := m[name]
	return v, found
}

// prepareHMAC checks the hmac-secret input. It returns a nil job when the request has none or the key ignores it.
func (k *Key) prepareHMAC(ext cbor.RawMessage, up bool) (*hmacJob, byte) {
	raw, asked := extensionInput(ext, hmacSecretName)
	if !asked || !k.cfg.HMACSecret {
		return nil, StatusOK
	}
	if !up {
		return nil, StatusUnsupportedOption
	}
	var in hmacSecretInput
	if err := cbor.Unmarshal(raw, &in); err != nil {
		return nil, StatusInvalidParameter
	}
	if len(in.KeyAgreement) == 0 || len(in.SaltEnc) == 0 || len(in.SaltAuth) == 0 {
		return nil, StatusMissingParameter
	}
	proto := pinProto(in.Protocol)
	if in.Protocol == 0 {
		proto = 1
	}
	if !k.supportsProto(proto) {
		return nil, StatusInvalidParameter
	}
	peer, err := parseECDHKey(in.KeyAgreement)
	if err != nil {
		return nil, StatusInvalidParameter
	}
	k.mu.Lock()
	shared, err := deriveShared(proto, k.pin.ka, peer)
	k.mu.Unlock()
	if err != nil {
		return nil, StatusInvalidParameter
	}
	if !proto.verify(shared, in.SaltEnc, in.SaltAuth) {
		return nil, StatusPINAuthInvalid
	}
	plain, err := proto.decrypt(shared, in.SaltEnc)
	if err != nil || (len(plain) != 32 && len(plain) != 64) {
		return nil, StatusInvalidParameter
	}
	job := &hmacJob{proto: proto, shared: shared}
	for off := 0; off < len(plain); off += 32 {
		job.salts = append(job.salts, plain[off:off+32])
	}
	return job, StatusOK
}

func (k *Key) hmacOutput(job *hmacJob, c *Credential, uv bool) ([]byte, error) {
	var out []byte
	for _, salt := range job.salts {
		out = append(out, c.HMACOutput(uv, salt)...)
	}
	if k.cfg.Fault.HMACOutputWrongLength {
		out = append(out, make([]byte, 16)...)
	}
	return job.proto.encrypt(job.shared, out)
}

// assertionExtensions returns the CBOR extension map of an assertion, or nil when there is none.
func (k *Key) assertionExtensions(job *hmacJob, c *Credential, uv bool) ([]byte, error) {
	if job == nil || !c.HMACSecret {
		return nil, nil
	}
	if k.cfg.Fault.ExtensionGarbage {
		return []byte{0xa1, 0x6b, 'h', 'm', 'a', 'c'}, nil
	}
	enc, err := k.hmacOutput(job, c, uv)
	if err != nil {
		return nil, err
	}
	return cbor.Marshal(map[string][]byte{hmacSecretName: enc})
}
