package ctap

import (
	"errors"
	"sync"

	"github.com/fxamacker/cbor/v2"
)

const (
	maxMapPairs    = 128
	maxArrayLength = 128
	maxNesting     = 8
)

var (
	encOnce sync.Once
	encMode cbor.EncMode
	decMode cbor.DecMode
	modeErr error
)

func modes() (cbor.EncMode, cbor.DecMode, error) {
	encOnce.Do(func() {
		encMode, modeErr = cbor.CTAP2EncOptions().EncMode()
		if modeErr != nil {
			return
		}
		decMode, modeErr = cbor.DecOptions{
			DupMapKey:        cbor.DupMapKeyEnforcedAPF,
			IndefLength:      cbor.IndefLengthForbidden,
			TagsMd:           cbor.TagsForbidden,
			MaxNestedLevels:  maxNesting,
			MaxArrayElements: maxArrayLength,
			MaxMapPairs:      maxMapPairs,
			UTF8:             cbor.UTF8RejectInvalid,
		}.DecMode()
	})
	return encMode, decMode, modeErr
}

// decodeStrict decodes one CBOR item and refuses trailing bytes.
func decodeStrict(data []byte, v any) error {
	_, dm, err := modes()
	if err != nil {
		return err
	}
	if err := dm.Unmarshal(data, v); err != nil {
		var extra *cbor.ExtraneousDataError
		if errors.As(err, &extra) {
			return malformed("trailing bytes after the CBOR item")
		}
		return malformed("CBOR: %v", err)
	}
	return nil
}
