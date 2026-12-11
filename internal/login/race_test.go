//go:build race

package login_test

import "time"

// The race detector slows the sync of 40k ciphers by about 10 times.
const sync40kLimit = 120 * time.Second
