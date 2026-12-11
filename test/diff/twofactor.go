package diff

import (
	"sync"
	"time"

	"github.com/zeylos/gbw/internal/testutil/seed"
)

// TwoFactorClock hands out authenticator codes that Vaultwarden accepts for one account.
//
// The server accepts a code only when its time step is newer than the last accepted step, and it allows
// one step of clock drift on each side. So each use of the factor needs a new step. Next uses the current
// step, or the next step when the current one is used up, and it waits when even the next step is used up.
type TwoFactorClock struct {
	secret string
	now    func() time.Time
	sleep  func(time.Duration)

	mu   sync.Mutex
	last int64
}

func NewTwoFactorClock(tf *seed.TwoFactor) *TwoFactorClock {
	return &TwoFactorClock{secret: tf.Secret, last: tf.LastStep, now: time.Now, sleep: time.Sleep}
}

// Next returns a code for an unused time step and marks the step as used.
func (c *TwoFactorClock) Next() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		now := c.now()
		cur := seed.TOTPStep(now)
		step := cur
		switch {
		case c.last == cur:
			step = cur + 1
		case c.last > cur:
			// Wait until the used step starts: then the step after it is inside the drift window.
			c.sleep(time.Unix(c.last*30, 0).Sub(now) + time.Second)
			continue
		}
		code, err := seed.TOTPCode(c.secret, step)
		if err != nil {
			return "", err
		}
		c.last = step
		return code, nil
	}
}
