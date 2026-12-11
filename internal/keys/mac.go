package keys

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"

	"github.com/zeylos/gbw/internal/locked"
)

const dbMACInfo = "gbw db mac v1"

// MAC returns HMAC-SHA256 of data. The key is HKDF-Expand(SHA-256) of the
// user MAC key with the info string "gbw db mac v1". The key never leaves
// the vault. It gives ErrLocked after Destroy.
func (v *Vault) MAC(data []byte) ([]byte, error) {
	if v == nil {
		return nil, ErrLocked
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.destroyed {
		return nil, ErrLocked
	}
	var sum []byte
	err := v.user.With(func(_, mac []byte) error {
		dk, err := hkdf.Expand(sha256.New, mac, dbMACInfo, sha256.Size)
		if err != nil {
			return err
		}
		defer locked.Wipe(dk)
		h := hmac.New(sha256.New, []byte(dk))
		h.Write(data)
		sum = h.Sum(nil)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return sum, nil
}
