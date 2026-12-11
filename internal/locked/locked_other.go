//go:build !linux && !darwin

package locked

func alloc(int) (region, data []byte, locked bool, err error) {
	return nil, nil, false, ErrUnsupported
}

func free([]byte, []byte, bool) {}

// HardenProcess is not supported on this platform.
func HardenProcess() error { return ErrUnsupported }
