package softauthn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"time"
)

// U2F status words.
const (
	swOK               = 0x9000
	swConditionsNotMet = 0x6985
	swWrongData        = 0x6A80
	swWrongLength      = 0x6700
	swInsNotSupported  = 0x6D00
)

func sw(data []byte, code uint16) []byte {
	return binary.BigEndian.AppendUint16(append([]byte(nil), data...), code)
}

func parseAPDU(apdu []byte) (ins, p1 byte, data []byte, ok bool) {
	if len(apdu) < 4 {
		return 0, 0, nil, false
	}
	ins, p1 = apdu[1], apdu[2]
	body := apdu[4:]
	switch {
	case len(body) == 0:
		return ins, p1, nil, true
	case body[0] == 0 && len(body) >= 3:
		n := int(body[1])<<8 | int(body[2])
		if len(body) < 3+n {
			return 0, 0, nil, false
		}
		return ins, p1, body[3 : 3+n], true
	case body[0] != 0:
		n := int(body[0])
		if len(body) < 1+n {
			return 0, 0, nil, false
		}
		return ins, p1, body[1 : 1+n], true
	}
	return ins, p1, nil, true
}

// u2fTouched implements the polling touch of U2F: the key answers "conditions not met" until the touch.
func (k *Key) u2fTouched() bool {
	if k.takePress() {
		return true
	}
	if k.cfg.NeverTouch {
		return false
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.u2fTouchAt.IsZero() {
		k.u2fTouchAt = time.Now().Add(k.cfg.TouchDelay)
	}
	if time.Now().Before(k.u2fTouchAt) {
		return false
	}
	k.u2fTouchAt = time.Time{}
	return true
}

func (h *Handle) runMsg(apdu []byte) []byte {
	ins, p1, data, ok := parseAPDU(apdu)
	if !ok {
		return sw(nil, swWrongLength)
	}
	switch ins {
	case 0x03:
		return sw([]byte("U2F_V2"), swOK)
	case 0x01:
		return h.u2fRegister(data)
	case 0x02:
		return h.u2fAuthenticate(p1, data)
	}
	return sw(nil, swInsNotSupported)
}

func (h *Handle) u2fAuthenticate(p1 byte, data []byte) []byte {
	k := h.k
	if len(data) < 65 || len(data) != 65+int(data[64]) {
		return sw(nil, swWrongLength)
	}
	challenge := data[:32]
	var app [32]byte
	copy(app[:], data[32:64])
	kh := data[65:]
	kind := "u2f-authenticate"
	if p1 == 0x07 {
		kind = "u2f-check"
	}
	c := k.findByApp(app, kh)
	i := k.record(Request{Kind: kind, Allow: [][]byte{kh}})
	if c == nil {
		return sw(nil, swWrongData)
	}
	if p1 == 0x07 {
		return sw(nil, swConditionsNotMet)
	}
	up := byte(0)
	if p1 == 0x03 {
		if !k.u2fTouched() {
			return sw(nil, swConditionsNotMet)
		}
		up = flagUP
		k.update(i, func(r *Request) { r.Touched = true })
	}
	ctr := k.nextCounter()
	msg := append(append(append([]byte(nil), app[:]...), up), binary.BigEndian.AppendUint32(nil, ctr)...)
	msg = append(msg, challenge...)
	// The signed bytes are applicationHash || flags || counter || challenge, as in WebAuthn authData || clientDataHash.
	sig, err := c.Sign(msg)
	if err != nil {
		return sw(nil, swWrongData)
	}
	return sw(append(append([]byte{up}, binary.BigEndian.AppendUint32(nil, ctr)...), sig...), swOK)
}

func (h *Handle) u2fRegister(data []byte) []byte {
	k := h.k
	if len(data) != 64 {
		return sw(nil, swWrongLength)
	}
	i := k.record(Request{Kind: "u2f-register", UP: true})
	if !k.u2fTouched() {
		return sw(nil, swConditionsNotMet)
	}
	k.update(i, func(r *Request) { r.Touched = true })
	challenge, app := data[:32], data[32:64]
	c, err := k.newCredential("", ES256, true)
	if err != nil {
		return sw(nil, swWrongData)
	}
	copy(c.rpHash[:], app)
	k.add(c)
	pub, _ := c.ec.PublicKey.Bytes()
	att := k.attestationKey()
	cert := k.attestationCert(att)
	tbs := append([]byte{0}, app...)
	tbs = append(tbs, challenge...)
	tbs = append(tbs, c.ID...)
	tbs = append(tbs, pub...)
	hh := sha256.Sum256(tbs)
	sig, _ := ecdsa.SignASN1(rand.Reader, att, hh[:])
	out := append([]byte{0x05}, pub...)
	out = append(out, byte(len(c.ID)))
	out = append(out, c.ID...)
	out = append(out, cert...)
	out = append(out, sig...)
	return sw(out, swOK)
}

func (k *Key) attestationKey() *ecdsa.PrivateKey {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.attest == nil {
		var err error
		if k.attest, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			panic(err)
		}
	}
	return k.attest
}

func (k *Key) attestationCert(key *ecdsa.PrivateKey) []byte {
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "softauthn"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	return der
}
