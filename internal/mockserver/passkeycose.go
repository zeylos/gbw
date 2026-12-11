package mockserver

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"math/big"

	"github.com/fxamacker/cbor/v2"
)

const (
	algES256 = -7
	algRS256 = -257
)

func verifyCOSESignature(cose, msg, sig []byte) error {
	var m map[int]cbor.RawMessage
	if err := cbor.Unmarshal(cose, &m); err != nil {
		return fmt.Errorf("COSE key: %w", err)
	}
	var alg int
	if err := cbor.Unmarshal(m[3], &alg); err != nil {
		return errors.New("COSE key has no algorithm")
	}
	sum := sha256.Sum256(msg)
	switch alg {
	case algES256:
		var x, y []byte
		if cbor.Unmarshal(m[-2], &x) != nil || cbor.Unmarshal(m[-3], &y) != nil || len(x) != 32 || len(y) != 32 {
			return errors.New("bad ES256 COSE key")
		}
		pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		if !ecdsa.VerifyASN1(pub, sum[:], sig) {
			return errors.New("bad ES256 signature")
		}
		return nil
	case algRS256:
		var n, e []byte
		if cbor.Unmarshal(m[-1], &n) != nil || cbor.Unmarshal(m[-2], &e) != nil {
			return errors.New("bad RS256 COSE key")
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig)
	}
	return fmt.Errorf("COSE algorithm %d is not supported", alg)
}

func (p *Passkey) verifySignature(authData, clientDataHash, sig []byte) error {
	if p.verify != nil {
		return p.verify(p.credID, authData, clientDataHash, sig)
	}
	return verifyCOSESignature(p.cose, append(append([]byte(nil), authData...), clientDataHash...), sig)
}

func equalBytes(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }
