package softauthn

import (
	"fmt"
	"sync"

	"github.com/zeylos/gbw/internal/ctaphid"
)

// Enumerator lists software keys as FIDO devices. It implements ctaphid.Enumerator.
type Enumerator struct {
	mu   sync.Mutex
	keys []*Key
	// Err makes Devices fail.
	Err error
}

// NewEnumerator returns an enumerator for keys.
func NewEnumerator(keys ...*Key) *Enumerator { return &Enumerator{keys: keys} }

// Add plugs in a key.
func (e *Enumerator) Add(k *Key) { e.mu.Lock(); e.keys = append(e.keys, k); e.mu.Unlock() }

// Devices returns one DeviceInfo for each key.
func (e *Enumerator) Devices() ([]ctaphid.DeviceInfo, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.Err != nil {
		return nil, e.Err
	}
	out := make([]ctaphid.DeviceInfo, 0, len(e.keys))
	for i, k := range e.keys {
		out = append(out, ctaphid.DeviceInfo{
			Path: fmt.Sprintf("/dev/hidraw%d", i), Name: k.cfg.Name, VendorID: 0x1209, ProductID: 0x0001,
			Open: func() (ctaphid.Device, error) {
				h, err := k.Open()
				if err != nil {
					return nil, err
				}
				return h, nil
			},
		})
	}
	return out, nil
}

var _ ctaphid.Device = (*Handle)(nil)
var _ ctaphid.Enumerator = (*Enumerator)(nil)
