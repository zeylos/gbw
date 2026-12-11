package notifications

import "time"

// SetHandshakeTimeout changes the handshake timeout for a test and returns the old value.
func SetHandshakeTimeout(d time.Duration) time.Duration {
	old := handshakeTimeout
	handshakeTimeout = d
	return old
}
