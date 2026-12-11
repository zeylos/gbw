// Package webauthn relays a WebAuthn assertion request from the server to a USB security key.
// It sends the server challenge to the key and returns the answer. It does not verify the signature:
// the server does that. The PIN protocol and its key agreement are in internal/ctap. This package asks for the
// PIN only for passkey mode and for a key that demands user verification.
package webauthn

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"sync"
	"time"

	"github.com/zeylos/gbw/internal/api"
	"github.com/zeylos/gbw/internal/ctap"
	"github.com/zeylos/gbw/internal/ctaphid"
	"github.com/zeylos/gbw/internal/twofactor"
	"github.com/zeylos/gbw/internal/u2f"
)

// Errors of the relay. A key that needs a PIN gives twofactor.ErrUserVerificationRequired.
var (
	ErrNoCredentials = errors.New("no connected security key is registered for this account")
	ErrTimeout       = errors.New("timed out while it waited for the security key")
)

const (
	minTimeout   = 10 * time.Second
	maxTimeout   = 120 * time.Second
	maxDevices   = 16
	defaultPoll  = 200 * time.Millisecond
	keepaliveUP  = 2
	maxKeyHandle = 255
	// quickTimeout is the limit for a command that needs no touch. A key that does not answer in this time
	// leaves the job; the other keys go on.
	quickTimeout = 3 * time.Second
)

// ErrDeviceSilent means a key did not answer a command that needs no touch.
var ErrDeviceSilent = errors.New("the security key did not answer in time")

// Clock makes the timeout of a request. Tests replace it to avoid a wait of 10 seconds.
type Clock interface {
	WithTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc)
}

type realClock struct{}

func (realClock) WithTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, d)
}

// Options configure an Asserter. Every field is optional.
type Options struct {
	Enumerator ctaphid.Enumerator
	Logf       func(format string, args ...any)
	// Poll is the repeat time of a U2F authenticate request that waits for the touch.
	Poll  time.Duration
	Clock Clock
	// QuickTimeout limits the commands that need no touch. The default is 3 s.
	QuickTimeout time.Duration
}

// Asserter implements twofactor.Asserter with CTAPHID devices.
type Asserter struct {
	enum    ctaphid.Enumerator
	logf    func(string, ...any)
	poll    time.Duration
	clock   Clock
	quick   time.Duration
	enumErr sync.Once
}

var _ twofactor.Asserter = (*Asserter)(nil)

// New returns an Asserter.
func New(o Options) *Asserter {
	a := &Asserter{enum: o.Enumerator, logf: o.Logf, poll: o.Poll, clock: o.Clock, quick: o.QuickTimeout}
	if a.quick <= 0 {
		a.quick = quickTimeout
	}
	if a.enum == nil {
		a.enum = ctaphid.SystemEnumerator()
	}
	if a.logf == nil {
		a.logf = func(string, ...any) {}
	}
	if a.poll <= 0 {
		a.poll = defaultPoll
	}
	if a.clock == nil {
		a.clock = realClock{}
	}
	return a
}

// Present reports whether at least one FIDO device is connected.
func (a *Asserter) Present() bool {
	devs, err := a.enum.Devices()
	if err != nil {
		a.enumErr.Do(func() { a.logf("webauthn: cannot list security keys: %v", err) })
		return false
	}
	return len(devs) > 0
}

type outcome struct {
	as   twofactor.Assertion
	err  error
	path string
}

// Assert asks every connected key. The first key that the user touches wins.
func (a *Asserter) Assert(ctx context.Context, req twofactor.WebAuthnRequest, clientDataJSON []byte) (twofactor.Assertion, error) {
	if len(clientDataJSON) == 0 {
		return twofactor.Assertion{}, errors.New("webauthn: empty client data")
	}
	devs, err := a.enum.Devices()
	if err != nil {
		return twofactor.Assertion{}, fmt.Errorf("cannot list security keys: %w", err)
	}
	if len(devs) == 0 {
		return twofactor.Assertion{}, twofactor.ErrNoSecurityKey
	}
	if len(devs) > maxDevices {
		devs = devs[:maxDevices]
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = twofactor.DefaultTimeout
	}
	timeout = min(max(timeout, minTimeout), maxTimeout)
	tctx, stop := a.clock.WithTimeout(ctx, timeout)
	defer stop()
	wctx, cancel := context.WithCancel(tctx)
	defer cancel()

	job := job{a: a, req: req, hash: sha256.Sum256(clientDataJSON)}
	results := make(chan outcome, len(devs))
	for _, d := range devs {
		go func() { results <- job.run(wctx, d) }()
	}
	var (
		win  *outcome
		fail []outcome
	)
	for range devs {
		r := <-results
		switch {
		case r.err == nil && win == nil:
			win = &r
			cancel()
		case r.err != nil:
			fail = append(fail, r)
		}
	}
	if win != nil {
		win.as.ClientDataJSON = clientDataJSON
		return win.as, nil
	}
	if err := ctx.Err(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return twofactor.Assertion{}, fmt.Errorf("%w: %w", ErrTimeout, err)
		}
		return twofactor.Assertion{}, err
	}
	if tctx.Err() != nil {
		return twofactor.Assertion{}, ErrTimeout
	}
	return twofactor.Assertion{}, summarise(fail)
}

func isPermission(err error) bool {
	var p *ctaphid.ErrPermission
	return errors.As(err, &p) || errors.Is(err, fs.ErrPermission)
}

// summarise picks the most useful error. A key that needs a PIN comes first, because the login then
// uses the next method. Without any usable key, a permission error tells the user what to do.
func summarise(fail []outcome) error {
	var perms, others []string
	var demands []*twofactor.KeyDemandsUVError
	noCred, uv, timedOut, otherFailure := false, false, false, false
	for _, f := range fail {
		var demand *twofactor.KeyDemandsUVError
		switch {
		case errors.As(f.err, &demand):
			uv = true
			demands = append(demands, demand)
		case errors.Is(f.err, twofactor.ErrUserVerificationRequired), errors.Is(f.err, ctap.ErrUserVerificationRequired):
			uv, otherFailure = true, true
		case errors.Is(f.err, ctap.ErrActionTimeout):
			timedOut = true
		case errors.Is(f.err, ErrNoCredentials):
			noCred = true
		case isPermission(f.err):
			perms, otherFailure = append(perms, f.path), true
		default:
			otherFailure = true
			others = append(others, fmt.Sprintf("%s: %s", f.path, api.SanitizeMessage(f.err.Error())))
		}
	}
	switch {
	case uv && len(demands) == 1 && !otherFailure && len(others) == 0 && !timedOut:
		return demands[0]
	case uv:
		return fmt.Errorf("a security key needs a PIN, and gbw cannot ask for it in this case: %w", twofactor.ErrUserVerificationRequired)
	case timedOut:
		return ErrTimeout
	case noCred:
		return ErrNoCredentials
	case len(perms) > 0 && len(others) == 0:
		return permissionError(perms)
	case len(others) > 0:
		return fmt.Errorf("security key error: %s", strings.Join(others, "; "))
	}
	return ErrNoCredentials
}

func permissionError(paths []string) error {
	return fmt.Errorf("cannot open the security key %s: permission denied; install a udev rule for FIDO devices "+
		"or add your user to the plugdev group, then plug the key in again", strings.Join(paths, ", "))
}

type job struct {
	a    *Asserter
	req  twofactor.WebAuthnRequest
	hash [32]byte
}

func (j job) run(ctx context.Context, info ctaphid.DeviceInfo) outcome {
	out := outcome{path: info.Path}
	dev, err := info.Open()
	if err != nil {
		j.a.logf("webauthn: cannot open %s: %v", info.Path, err)
		var p *ctaphid.ErrPermission
		if errors.As(err, &p) && p.Path != "" {
			out.path = p.Path
		}
		out.err = err
		return out
	}
	ch, err := ctaphid.Open(ctx, dev)
	if err != nil {
		_ = dev.Close()
		out.err = err
		return out
	}
	defer ch.Close()
	switch {
	case ch.SupportsCBOR():
		out.as, out.err = j.fido2(ctx, ch)
	case ch.SupportsMsg():
		out.as, out.err = j.u2f(ctx, ch)
	default:
		out.err = errors.New("the device supports neither CTAP2 nor U2F")
	}
	var demand *twofactor.KeyDemandsUVError
	if errors.As(out.err, &demand) {
		demand.Device = deviceLabel(info)
	}
	if out.err != nil {
		j.a.logf("webauthn: %s: %v", info.Path, out.err)
	}
	return out
}

// quick runs f with the short deadline. A key that misses it gives ErrDeviceSilent.
func quick[T any](ctx context.Context, j job, f func(ctx context.Context) (T, error)) (T, error) {
	qctx, stop := context.WithTimeout(ctx, j.a.quick)
	defer stop()
	v, err := f(qctx)
	if err != nil && ctx.Err() == nil && qctx.Err() != nil {
		var zero T
		return zero, ErrDeviceSilent
	}
	return v, err
}

func (j job) rpIDs() []string {
	ids := []string{j.req.RPID}
	if j.req.AppID != "" {
		ids = append(ids, j.req.AppID)
	}
	return ids
}

// checkAuthData rejects authenticator data that a broken or hostile key made.
func checkAuthData(ad []byte, rpID string) error {
	if len(ad) < 37 {
		return errors.New("the key sent authenticator data that is too short")
	}
	want := sha256.Sum256([]byte(rpID))
	if !bytes.Equal(ad[:32], want[:]) {
		return errors.New("the key signed for another relying party")
	}
	if ad[32]&0x01 == 0 {
		return errors.New("the key did not report user presence")
	}
	return nil
}

func (j job) fido2(ctx context.Context, ch *ctaphid.Channel) (twofactor.Assertion, error) {
	info, err := quick(ctx, j, func(c context.Context) (ctap.Info, error) { return ctap.GetInfo(c, ch) })
	if err != nil {
		return twofactor.Assertion{}, err
	}
	hasFIDO2 := false
	for _, v := range info.Versions {
		hasFIDO2 = hasFIDO2 || strings.HasPrefix(v, "FIDO_2")
	}
	if !hasFIDO2 && ch.SupportsMsg() {
		return j.u2f(ctx, ch)
	}
	if info.AlwaysUV() {
		return twofactor.Assertion{}, &twofactor.KeyDemandsUVError{}
	}
	if info.Options["clientPin"] && j.req.UserVerification == "required" {
		return twofactor.Assertion{}, twofactor.ErrUserVerificationRequired
	}
	for i, rpID := range j.rpIDs() {
		as, err := j.attempt(ctx, ch, info, rpID, i == 1)
		if errors.Is(err, ctap.ErrNoCredentials) {
			continue
		}
		return as, err
	}
	return twofactor.Assertion{}, ErrNoCredentials
}

// skippable reports an error that means this request does not fit the device: the next batch can still work.
func skippable(err error) bool {
	var he *ctaphid.Error
	return errors.Is(err, ctap.ErrRequestTooLarge) || errors.Is(err, ctap.ErrRequestRejected) || errors.Is(err, ctap.ErrUnsupportedOption) ||
		errors.As(err, &he) && (he.Code == ctaphid.CodeInvalidLen || he.Code == ctaphid.CodeInvalidPar)
}

// attempt looks for a known credential with an up=false request, then asks for the touch. A key that rejects
// up=false gets real requests instead: it answers NO_CREDENTIALS before it waits for the touch.
func (j job) attempt(ctx context.Context, ch *ctaphid.Channel, info ctap.Info, rpID string, appID bool) (twofactor.Assertion, error) {
	preflight := true
	for _, batch := range ctap.SplitAllowList(info, j.req.AllowCredentials) {
		as, done, err := j.probe(ctx, ch, rpID, batch, appID, &preflight)
		if done {
			return as, err
		}
	}
	return twofactor.Assertion{}, ctap.ErrNoCredentials
}

// probe asks one batch. done is false when the batch gave no credential. A batch that the key cannot take is
// asked again one credential at a time, so that one bad id does not hide the others.
func (j job) probe(ctx context.Context, ch *ctaphid.Channel, rpID string, batch [][]byte, appID bool, preflight *bool) (as twofactor.Assertion, done bool, err error) {
	retrySingly := func() (twofactor.Assertion, bool, error) {
		if len(batch) < 2 {
			return twofactor.Assertion{}, false, nil
		}
		for _, id := range batch {
			if as, done, err := j.probe(ctx, ch, rpID, [][]byte{id}, appID, preflight); done {
				return as, true, err
			}
		}
		return twofactor.Assertion{}, false, nil
	}
	if *preflight {
		a, err := quick(ctx, j, func(c context.Context) (ctap.Assertion, error) {
			return ctap.GetAssertion(c, ch, ctap.AssertionRequest{RPID: rpID, ClientDataHash: j.hash, AllowList: batch}, nil)
		})
		switch {
		case err == nil:
			as, err := j.touch(ctx, ch, rpID, a.CredentialID, appID)
			return as, true, err
		case errors.Is(err, ctap.ErrNoCredentials):
			return twofactor.Assertion{}, false, nil
		case errors.Is(err, ctap.ErrUnsupportedOption):
			*preflight = false
		case skippable(err):
			return retrySingly()
		default:
			return twofactor.Assertion{}, true, err
		}
	}
	as, err = j.getAssertion(ctx, ch, rpID, batch, appID)
	switch {
	case err == nil:
		return as, true, nil
	case errors.Is(err, ctap.ErrNoCredentials):
		return twofactor.Assertion{}, false, nil
	case skippable(err):
		return retrySingly()
	}
	return twofactor.Assertion{}, true, err
}

func (j job) touch(ctx context.Context, ch *ctaphid.Channel, rpID string, id []byte, appID bool) (twofactor.Assertion, error) {
	return j.getAssertion(ctx, ch, rpID, [][]byte{id}, appID)
}

func (j job) getAssertion(ctx context.Context, ch *ctaphid.Channel, rpID string, allow [][]byte, appID bool) (twofactor.Assertion, error) {
	logged := false
	a, err := ctap.GetAssertion(ctx, ch, ctap.AssertionRequest{RPID: rpID, ClientDataHash: j.hash, AllowList: allow, UserPresence: true},
		func(s byte) {
			if s == keepaliveUP && !logged {
				logged = true
				j.a.logf("webauthn: %s waits for a touch", ch.Path())
			}
		})
	if err != nil {
		return twofactor.Assertion{}, err
	}
	if err := checkAuthData(a.AuthData, rpID); err != nil {
		return twofactor.Assertion{}, err
	}
	if len(a.Signature) == 0 || len(a.CredentialID) == 0 {
		return twofactor.Assertion{}, errors.New("the key sent an incomplete assertion")
	}
	return twofactor.Assertion{CredentialID: a.CredentialID, AuthenticatorData: a.AuthData, Signature: a.Signature, UsedAppID: appID}, nil
}

type u2fMatch struct {
	app   [32]byte
	rpID  string
	id    []byte
	appID bool
}

func (j job) u2f(ctx context.Context, ch *ctaphid.Channel) (twofactor.Assertion, error) {
	m, err := j.u2fFind(ctx, ch)
	if err != nil {
		return twofactor.Assertion{}, err
	}
	up, counter, sig, err := u2f.Authenticate(ctx, ch, u2f.AuthenticateRequest{ApplicationHash: m.app, ChallengeHash: j.hash, KeyHandle: m.id}, j.a.poll)
	if err != nil {
		return twofactor.Assertion{}, err
	}
	if up&0x01 == 0 {
		return twofactor.Assertion{}, errors.New("the key did not report user presence")
	}
	ad := append(append([]byte(nil), m.app[:]...), 0x01, byte(counter>>24), byte(counter>>16), byte(counter>>8), byte(counter))
	return twofactor.Assertion{CredentialID: m.id, AuthenticatorData: ad, Signature: sig, UsedAppID: m.appID}, nil
}

func (j job) u2fFind(ctx context.Context, ch *ctaphid.Channel) (u2fMatch, error) {
	for i, rpID := range j.rpIDs() {
		app := sha256.Sum256([]byte(rpID))
		for _, id := range j.req.AllowCredentials {
			if len(id) == 0 || len(id) > maxKeyHandle {
				continue
			}
			known, err := quick(ctx, j, func(c context.Context) (bool, error) {
				return u2f.CheckOnly(c, ch, u2f.AuthenticateRequest{ApplicationHash: app, ChallengeHash: j.hash, KeyHandle: id})
			})
			var swe *u2f.StatusWordError
			if errors.As(err, &swe) {
				j.a.logf("webauthn: %s: check-only status word 0x%04x", ch.Path(), swe.SW)
				continue
			}
			if err != nil {
				return u2fMatch{}, err
			}
			if known {
				return u2fMatch{app: app, rpID: rpID, id: id, appID: i == 1}, nil
			}
		}
	}
	return u2fMatch{}, ErrNoCredentials
}
