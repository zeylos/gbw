package webauthn

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/zeylos/gbw/internal/ctap"
	"github.com/zeylos/gbw/internal/ctaphid"
	"github.com/zeylos/gbw/internal/locked"
	"github.com/zeylos/gbw/internal/passkey"
	"github.com/zeylos/gbw/internal/sanitize"
	"github.com/zeylos/gbw/internal/twofactor"
)

// Errors of the PIN flows. Each text is for the user.
var (
	ErrPINNotSet         = errors.New("a security key has no PIN: set a PIN on the security key first")
	ErrNoCapableKey      = errors.New("no connected security key can do this: it needs FIDO2, a PIN, hmac-secret and discoverable credentials")
	ErrSeveralKeys       = errors.New("connect only one security key")
	ErrNoPasskeyKey      = errors.New("no connected security key is known to hold the passkey: connect only the security key of the passkey")
	ErrPINBlocked        = errors.New("the PIN of the security key is blocked: the key must be reset, and a reset deletes its passkeys")
	ErrPowerCycle        = errors.New("the security key needs a new connection: remove it and insert it again")
	ErrPINChangeRequired = errors.New("the security key demands a PIN change: change the PIN of the key first")
	ErrPINCancelled      = errors.New("the PIN dialogue was cancelled")
	ErrNoUI              = errors.New("no PIN dialogue is available")
	ErrNotVerified       = errors.New("the security key did not verify the PIN")
	ErrNoPRFOutput       = errors.New("the security key gave no PRF output: the passkey has no vault encryption on this key")
	ErrBadAnswer         = errors.New("the security key gave an invalid answer")
	ErrNoUserHandle      = errors.New("the security key gave no user handle for the passkey")
	ErrNoMatchingPasskey = errors.New("no passkey on the security key belongs to the account email")
	ErrBadRequest        = errors.New("invalid passkey request")
)

// WrongPINError means that the key refused the PIN. Retries is the number of attempts that remain.
// PowerCycle is true when the key also needs a new connection before the next attempt.
// It matches ctap.ErrPINInvalid under errors.Is.
type WrongPINError struct {
	Retries    uint
	PowerCycle bool
}

func (e *WrongPINError) Error() string {
	switch {
	case e.PowerCycle:
		return "wrong PIN: remove the security key and insert it again before the next attempt"
	case e.Retries == 1:
		return "wrong PIN, 1 attempt remains"
	}
	return fmt.Sprintf("wrong PIN, %d attempts remain", e.Retries)
}

func (e *WrongPINError) Is(target error) bool { return target == ctap.ErrPINInvalid }

// PINRequest is the content of the PIN dialogue. Warn is true when 3 attempts or fewer remain.
type PINRequest struct {
	RPID, Device string
	Retries      uint
	Warn         bool
	MinLength    uint
}

// TouchRequest is the content of the touch message.
type TouchRequest struct{ RPID, Device string }

// UI is the interaction with the user. PIN returns a locked buffer that the callee destroys. An error, a nil buffer
// or an empty buffer means that the user cancelled, and nothing goes to the key. Touch returns a function that
// closes the message. gbw never calls Touch while the PIN dialogue is open.
type UI struct {
	PIN   func(ctx context.Context, r PINRequest) (*locked.Buffer, error)
	Touch func(ctx context.Context, r TouchRequest) (dismiss func())
}

const (
	warnRetries    = 3
	maxLabelName   = 40
	maxWalk        = 64
	maxRPIDBytes   = 255
	maxUserIDBytes = 64
)

// UIAsserter binds a UI to an Asserter. It implements twofactor.Asserter, twofactor.UVAsserter and passkey.PRFAsserter.
type UIAsserter struct {
	*Asserter
	UI UI
}

var (
	_ twofactor.UVAsserter = (*UIAsserter)(nil)
	_ twofactor.Asserter   = (*UIAsserter)(nil)
	_ passkey.PRFAsserter  = (*UIAsserter)(nil)
)

// WithUI returns an Asserter that uses ui for the PIN and the touch message.
func WithUI(a *Asserter, ui UI) *UIAsserter { return &UIAsserter{Asserter: a, UI: ui} }

func (u *UIAsserter) AssertPRF(ctx context.Context, req passkey.PRFRequest) (passkey.PRFResult, error) {
	return u.Asserter.AssertPRF(ctx, req, u.UI)
}

func (u *UIAsserter) AssertUV(ctx context.Context, req twofactor.WebAuthnRequest, clientDataJSON []byte) (twofactor.Assertion, error) {
	return u.Asserter.AssertUV(ctx, req, clientDataJSON, u.UI)
}

func deviceLabel(info ctaphid.DeviceInfo) string {
	name := sanitize.Message(info.Name)
	if utf8.RuneCountInString(name) > maxLabelName {
		name = string([]rune(name)[:maxLabelName]) + "..."
	}
	if name == "" {
		name = "security key"
	}
	return fmt.Sprintf("%s (%04x:%04x)", name, info.VendorID, info.ProductID)
}

// pinKey is an open FIDO2 key.
type pinKey struct {
	label string
	path  string
	ch    *ctaphid.Channel
	info  ctap.Info
	// holds is the result of the probe: 1 yes, -1 no, 0 not known.
	holds int
	cred  []byte
	rpID  string
}

func (k *pinKey) close() { _ = k.ch.Close() }

type pinPlan struct {
	rpID   string
	rpIDs  []string
	hash   [32]byte
	allow  [][]byte
	login  bool
	email  string
	salt   *[32]byte
	needRK bool
}

// AssertPRF unlocks or logs in with a security key. It asks one PIN dialogue, makes one token request, and needs
// one touch. It makes no second attempt.
func (a *Asserter) AssertPRF(ctx context.Context, req passkey.PRFRequest, ui UI) (passkey.PRFResult, error) {
	if req.RPID == "" || len(req.RPID) > maxRPIDBytes {
		return passkey.PRFResult{}, fmt.Errorf("%w: rpId", ErrBadRequest)
	}
	if req.Login != (len(req.AllowCredentials) == 0) {
		return passkey.PRFResult{}, fmt.Errorf("%w: a login needs an empty allow list, an unlock needs credential ids", ErrBadRequest)
	}
	salt := req.Salt
	plan := pinPlan{rpID: req.RPID, rpIDs: []string{req.RPID}, hash: req.ClientDataHash, allow: req.AllowCredentials,
		login: req.Login, email: req.Email, salt: &salt, needRK: req.Login}
	res, err := a.run(ctx, plan, req.Timeout, ui)
	if err != nil {
		return passkey.PRFResult{}, err
	}
	return passkey.PRFResult{CredentialID: res.id, AuthenticatorData: res.authData, Signature: res.sig, UserHandle: res.userID, PRF: res.prf}, nil
}

// AssertUV gives a WebAuthn assertion with PIN verification and no PRF, for a key that demands user verification.
func (a *Asserter) AssertUV(ctx context.Context, req twofactor.WebAuthnRequest, clientDataJSON []byte, ui UI) (twofactor.Assertion, error) {
	if len(clientDataJSON) == 0 {
		return twofactor.Assertion{}, errors.New("webauthn: empty client data")
	}
	if req.RPID == "" || len(req.RPID) > maxRPIDBytes || len(req.AllowCredentials) == 0 {
		return twofactor.Assertion{}, fmt.Errorf("%w: rpId or allow list", ErrBadRequest)
	}
	rpIDs := []string{req.RPID}
	if req.AppID != "" {
		rpIDs = append(rpIDs, req.AppID)
	}
	plan := pinPlan{rpID: req.RPID, rpIDs: rpIDs, hash: sha256.Sum256(clientDataJSON), allow: req.AllowCredentials}
	res, err := a.run(ctx, plan, req.Timeout, ui)
	if err != nil {
		return twofactor.Assertion{}, err
	}
	return twofactor.Assertion{CredentialID: res.id, AuthenticatorData: res.authData, Signature: res.sig,
		ClientDataJSON: clientDataJSON, UsedAppID: res.rpID != req.RPID}, nil
}

type pinResult struct {
	id, authData, sig, userID []byte
	rpID                      string
	prf                       *locked.Buffer
}

func (a *Asserter) run(ctx context.Context, plan pinPlan, timeout time.Duration, ui UI) (pinResult, error) {
	if ui.PIN == nil {
		return pinResult{}, ErrNoUI
	}
	if timeout <= 0 {
		timeout = twofactor.DefaultTimeout
	}
	timeout = min(max(timeout, minTimeout), maxTimeout)
	tctx, stop := a.clock.WithTimeout(ctx, timeout)
	defer stop()
	res, err := a.runChosen(tctx, plan, ui)
	if err != nil {
		return pinResult{}, a.contextError(ctx, tctx, err)
	}
	return res, nil
}

func (a *Asserter) contextError(parent, tctx context.Context, err error) error {
	if perr := parent.Err(); perr != nil {
		if errors.Is(perr, context.DeadlineExceeded) {
			return fmt.Errorf("%w: %w", ErrTimeout, perr)
		}
		return perr
	}
	if tctx.Err() != nil {
		return ErrTimeout
	}
	if errors.Is(err, ctap.ErrActionTimeout) {
		return ErrTimeout
	}
	return err
}

func (a *Asserter) runChosen(ctx context.Context, plan pinPlan, ui UI) (pinResult, error) {
	keys, err := a.openKeys(ctx, plan)
	if err != nil {
		return pinResult{}, err
	}
	chosen, err := a.choose(ctx, plan, keys)
	for _, k := range keys {
		if k != chosen {
			k.close()
		}
	}
	if err != nil {
		return pinResult{}, err
	}
	defer chosen.close()
	return a.assertWithPIN(ctx, plan, chosen, ui)
}

func parallel(n int, f func(i int)) {
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() { defer wg.Done(); f(i) }()
	}
	wg.Wait()
}

type classified struct {
	key    *pinKey
	noPIN  bool
	failed bool
	perm   string
}

// openKeys opens every connected key and returns the candidates. The caller closes them.
func (a *Asserter) openKeys(ctx context.Context, plan pinPlan) ([]*pinKey, error) {
	devs, err := a.enum.Devices()
	if err != nil {
		return nil, fmt.Errorf("cannot list security keys: %w", err)
	}
	if len(devs) == 0 {
		return nil, twofactor.ErrNoSecurityKey
	}
	devs = devs[:min(len(devs), maxDevices)]
	out := make([]classified, len(devs))
	parallel(len(devs), func(i int) { out[i] = a.classify(ctx, plan, devs[i]) })
	var keys []*pinKey
	var perms []string
	noPIN := false
	for _, c := range out {
		switch {
		case c.key != nil:
			keys = append(keys, c.key)
		case c.noPIN:
			noPIN = true
		case c.perm != "":
			perms = append(perms, c.perm)
		}
	}
	switch {
	case len(keys) > 0:
		return keys, nil
	case noPIN:
		return nil, ErrPINNotSet
	case len(perms) > 0 && len(perms) == len(devs):
		return nil, permissionError(perms)
	}
	return nil, ErrNoCapableKey
}

func (a *Asserter) classify(ctx context.Context, plan pinPlan, d ctaphid.DeviceInfo) (c classified) {
	dev, err := d.Open()
	if err != nil {
		a.logf("webauthn: cannot open %s: %v", d.Path, err)
		var p *ctaphid.ErrPermission
		if errors.As(err, &p) || isPermission(err) {
			c.perm = d.Path
			if p != nil && p.Path != "" {
				c.perm = p.Path
			}
		}
		return c
	}
	ch, err := ctaphid.Open(ctx, dev)
	if err != nil {
		_ = dev.Close()
		return c
	}
	keep := false
	defer func() {
		if !keep {
			_ = ch.Close()
		}
	}()
	if !ch.SupportsCBOR() {
		return c
	}
	info, err := quick(ctx, job{a: a}, func(qc context.Context) (ctap.Info, error) { return ctap.GetInfo(qc, ch) })
	if err != nil {
		a.logf("webauthn: %s: getInfo: %v", d.Path, err)
		return c
	}
	fido2 := false
	for _, v := range info.Versions {
		fido2 = fido2 || strings.HasPrefix(v, "FIDO_2")
	}
	switch {
	case !fido2 || !info.ClientPINSupported():
		return c
	case !info.ClientPINSet():
		c.noPIN = true
		return c
	case plan.salt != nil && !info.HasHMACSecret(), plan.needRK && !info.ResidentKeys():
		return c
	}
	keep = true
	c.key = &pinKey{label: deviceLabel(d), path: d.Path, ch: ch, info: info}
	return c
}

// choose picks the key. A login needs exactly one candidate. An unlock probes the candidates with the stored
// credential ids, with no token and no touch.
func (a *Asserter) choose(ctx context.Context, plan pinPlan, keys []*pinKey) (*pinKey, error) {
	if plan.login {
		if len(keys) != 1 {
			return nil, ErrSeveralKeys
		}
		return keys[0], nil
	}
	if len(keys) > 1 || len(plan.rpIDs) > 1 {
		parallel(len(keys), func(i int) { a.probeKey(ctx, plan, keys[i]) })
	} else {
		keys[0].rpID = plan.rpIDs[0]
	}
	var yes, unknown []*pinKey
	for _, k := range keys {
		switch k.holds {
		case 1:
			yes = append(yes, k)
		case 0:
			unknown = append(unknown, k)
		}
	}
	switch {
	case len(yes) == 1:
		return yes[0], nil
	case len(yes) > 1:
		return nil, ErrSeveralKeys
	case len(keys) == 1:
		return keys[0], nil
	case len(unknown) == 1:
		return unknown[0], nil
	}
	return nil, ErrNoPasskeyKey
}

func (a *Asserter) probeKey(ctx context.Context, plan pinPlan, k *pinKey) {
	k.rpID = plan.rpIDs[0]
	state := -1
	for _, rpID := range plan.rpIDs {
		st, id := a.holds(ctx, k, plan, rpID)
		if st == 1 {
			k.holds, k.cred, k.rpID = 1, id, rpID
			return
		}
		if st == 0 {
			state = 0
		}
	}
	k.holds = state
}

// holds asks with up=false and no token. It gives 1 when the key has one of the credentials, -1 when it
// has none, and 0 when it cannot tell (a key that needs UV, or rejects up=false, or does not answer).
func (a *Asserter) holds(ctx context.Context, k *pinKey, plan pinPlan, rpID string) (int, []byte) {
	result := -1
	var probe func(batch [][]byte) (int, []byte)
	probe = func(batch [][]byte) (int, []byte) {
		as, err := quick(ctx, job{a: a}, func(qc context.Context) (ctap.Assertion, error) {
			return ctap.GetAssertion(qc, k.ch, ctap.AssertionRequest{RPID: rpID, ClientDataHash: plan.hash, AllowList: batch}, nil)
		})
		switch {
		case err == nil:
			return 1, as.CredentialID
		case errors.Is(err, ctap.ErrNoCredentials):
			return -1, nil
		case skippable(err) && len(batch) > 1:
			res := -1
			for _, id := range batch {
				st, cred := probe([][]byte{id})
				if st == 1 {
					return 1, cred
				}
				if st == 0 {
					res = 0
				}
			}
			return res, nil
		}
		return 0, nil
	}
	for _, batch := range ctap.SplitAllowList(k.info, plan.allow) {
		st, id := probe(batch)
		if st == 1 {
			return 1, id
		}
		if st == 0 {
			result = 0
		}
	}
	return result, nil
}

func (a *Asserter) assertWithPIN(ctx context.Context, plan pinPlan, k *pinKey, ui UI) (res pinResult, err error) {
	rpID := plan.rpID
	if k.rpID != "" {
		rpID = k.rpID
	}
	if k.info.ForcePINChange {
		return res, ErrPINChangeRequired
	}
	proto, err := ctap.SelectPINProtocol(k.info)
	if err != nil {
		return res, err
	}
	retries, err := quick(ctx, job{a: a}, func(qc context.Context) (ctap.Retries, error) { return ctap.GetPINRetries(qc, k.ch, proto) })
	if err != nil {
		return res, fmt.Errorf("cannot read the PIN attempts of the security key: %w", err)
	}
	switch {
	case retries.Count == 0:
		return res, ErrPINBlocked
	case retries.PowerCycle:
		return res, ErrPowerCycle
	}
	pin, err := ui.PIN(ctx, PINRequest{RPID: rpID, Device: k.label, Retries: retries.Count,
		Warn: retries.Count <= warnRetries, MinLength: k.info.MinPINLength})
	defer pin.Destroy()
	if err != nil {
		return res, err
	}
	if pin.Len() == 0 {
		return res, ErrPINCancelled
	}
	if err := ctap.ValidatePINMin(pin, k.info.MinPINLength); err != nil {
		return res, err
	}
	session, err := ctap.NewSession(ctx, k.ch, proto)
	if err != nil {
		return res, fmt.Errorf("the security key refused the key agreement: %w", err)
	}
	defer session.Destroy()
	token, err := session.PINToken(ctx, k.ch, pin, ctap.TokenRequest{RPID: rpID, Permissions: k.info.PinUvAuthTokenSupported()})
	pin.Destroy()
	if err != nil {
		return res, a.tokenError(ctx, k, proto, retries, err)
	}
	defer token.Destroy()

	areq := ctap.AssertionRequest{RPID: rpID, ClientDataHash: plan.hash, AllowList: plan.allow, UserPresence: true, Token: token}
	if k.cred != nil {
		areq.AllowList = [][]byte{k.cred}
	}
	if plan.salt != nil {
		areq.HMACSecret = &ctap.HMACSecretInput{Session: session, Salt: *plan.salt}
	}
	dismiss := func() {}
	if ui.Touch != nil {
		if d := ui.Touch(ctx, TouchRequest{RPID: rpID, Device: k.label}); d != nil {
			var once sync.Once
			dismiss = func() { once.Do(d) }
		}
	}
	defer dismiss()
	first, err := ctap.GetAssertion(ctx, k.ch, areq, func(s byte) {
		if s == keepaliveUP {
			a.logf("webauthn: %s waits for a touch", k.path)
		}
	})
	if err != nil {
		return res, a.assertionError(err)
	}
	dismiss()
	chosen, err := a.selectAssertion(ctx, plan, k, first)
	if err != nil {
		return res, err
	}
	return a.verify(plan, session, rpID, chosen)
}

func (a *Asserter) tokenError(ctx context.Context, k *pinKey, proto ctap.PINProtocol, before ctap.Retries, err error) error {
	switch {
	case errors.Is(err, ctap.ErrPINInvalid):
		w := &WrongPINError{Retries: before.Count - 1}
		if r, rerr := quick(ctx, job{a: a}, func(qc context.Context) (ctap.Retries, error) { return ctap.GetPINRetries(qc, k.ch, proto) }); rerr == nil {
			w.Retries, w.PowerCycle = r.Count, r.PowerCycle
		}
		return w
	case errors.Is(err, ctap.ErrPINAuthBlocked):
		return &WrongPINError{Retries: before.Count - 1, PowerCycle: true}
	case errors.Is(err, ctap.ErrPINBlocked):
		return ErrPINBlocked
	case errors.Is(err, ctap.ErrPINNotSet):
		return ErrPINNotSet
	case errors.Is(err, ctap.ErrPINPolicyViolation):
		return fmt.Errorf("the security key refused the PIN because of its PIN policy: %w", err)
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	}
	return fmt.Errorf("the security key did not give a PIN token: %w", err)
}

func (a *Asserter) assertionError(err error) error {
	switch {
	case errors.Is(err, ctap.ErrPINAuthInvalid), errors.Is(err, ctap.ErrPINRequired), errors.Is(err, ctap.ErrPINTokenExpired),
		errors.Is(err, ctap.ErrUnauthorizedPermission):
		return fmt.Errorf("the security key rejected the PIN token: %w", err)
	case errors.Is(err, ctap.ErrNoCredentials):
		return fmt.Errorf("%w: the security key has no matching passkey", ErrNoCredentials)
	case errors.Is(err, ctap.ErrMalformedResponse):
		return fmt.Errorf("%w: %w", ErrBadAnswer, err)
	}
	return err
}

// selectAssertion returns the assertion to use. A login with several passkeys of one site walks the list with
// getNextAssertion and takes the one whose user name is the account email, without regard to case.
func (a *Asserter) selectAssertion(ctx context.Context, plan pinPlan, k *pinKey, first ctap.Assertion) (ctap.Assertion, error) {
	if !plan.login {
		return first, nil
	}
	matches := func(as ctap.Assertion) bool { return plan.email != "" && strings.EqualFold(as.UserName, plan.email) }
	if first.Credentials <= 1 {
		if first.UserName == "" || plan.email == "" || matches(first) {
			return first, nil
		}
		return ctap.Assertion{}, ErrNoMatchingPasskey
	}
	if matches(first) {
		return first, nil
	}
	for range min(first.Credentials, maxWalk) - 1 {
		next, err := ctap.GetNextAssertion(ctx, k.ch)
		if err != nil {
			return ctap.Assertion{}, a.assertionError(err)
		}
		if matches(next) {
			return next, nil
		}
	}
	if first.Credentials > maxWalk {
		return ctap.Assertion{}, fmt.Errorf("%w: the key has %d passkeys for this site; gbw read %d", ErrNoMatchingPasskey, first.Credentials, maxWalk)
	}
	return ctap.Assertion{}, ErrNoMatchingPasskey
}

func (a *Asserter) verify(plan pinPlan, session *ctap.Session, rpID string, as ctap.Assertion) (pinResult, error) {
	ad := as.AuthData
	if len(ad) < 37 {
		return pinResult{}, fmt.Errorf("%w: authenticator data is too short", ErrBadAnswer)
	}
	want := sha256.Sum256([]byte(rpID))
	switch {
	case !bytes.Equal(ad[:32], want[:]):
		return pinResult{}, fmt.Errorf("%w: the key signed for another relying party", ErrBadAnswer)
	case ad[32]&ctap.FlagUP == 0:
		return pinResult{}, fmt.Errorf("%w: the key did not report user presence", ErrBadAnswer)
	case ad[32]&ctap.FlagUV == 0:
		return pinResult{}, ErrNotVerified
	case len(as.Signature) == 0 || len(as.CredentialID) == 0:
		return pinResult{}, fmt.Errorf("%w: incomplete assertion", ErrBadAnswer)
	case plan.login && (len(as.UserID) == 0 || len(as.UserID) > maxUserIDBytes):
		return pinResult{}, ErrNoUserHandle
	case plan.salt != nil && ad[32]&ctap.FlagED == 0:
		return pinResult{}, ErrNoPRFOutput
	}
	res := pinResult{id: as.CredentialID, authData: ad, sig: as.Signature, userID: as.UserID, rpID: rpID}
	if plan.salt == nil {
		return res, nil
	}
	out, err := session.HMACSecretOutput(ad)
	switch {
	case errors.Is(err, ctap.ErrNoHMACSecretOutput):
		return pinResult{}, ErrNoPRFOutput
	case err != nil:
		return pinResult{}, fmt.Errorf("%w: %w", ErrBadAnswer, err)
	case out.Len() != 32:
		out.Destroy()
		return pinResult{}, fmt.Errorf("%w: the PRF output has %d bytes", ErrBadAnswer, out.Len())
	}
	res.prf = out
	return res, nil
}
