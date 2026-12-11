package agent

import (
	"context"
	"errors"

	"github.com/zeylos/gbw/internal/ipc"
)

// Handle implements ipc.Handler. A request that does not set the lock timer in rbw does not set it here. Only login,
// register, and unlock change the environment that LastEnvironment returns.
func (a *Agent) Handle(ctx context.Context, c *ipc.Conn, req ipc.Request) ipc.Response {
	gateErr := a.sessionGate()
	cl := client{tty: req.TTY, env: req.Env}
	switch req.Action.Type {
	case ipc.ActionLogin, ipc.ActionUnlock:
		cl.ssoURL = func(url string) error {
			err := c.Notify(ipc.SSOURLResponse(url))
			// A connection that the server did not make has no client; only in-process callers have one.
			if errors.Is(err, ipc.ErrNotifyNoPeer) {
				return nil
			}
			if err != nil {
				a.logf("sso: the URL did not reach the client")
			}
			return err
		}
	}
	act := req.Action
	fail := func(err error) ipc.Response { return ipc.ErrorResponse(errText(err)) }
	switch act.Type {
	case ipc.ActionLogin, ipc.ActionRegister, ipc.ActionUnlock, ipc.ActionDecrypt, ipc.ActionEncrypt:
		if gateErr != nil {
			return fail(gateErr)
		}
	}
	switch act.Type {
	case ipc.ActionVersion:
		return ipc.Response{Type: ipc.RespVersion, Version: a.o.Version}
	case ipc.ActionStatus:
		s := a.status()
		r := ipc.Response{Type: ipc.RespStatus}
		r.Status.Profile, r.Status.Locked, r.Status.LoggedIn, r.Status.LastSync = a.o.Profile, s.locked, s.loggedIn, s.lastSync
		r.Status.Untrusted, r.Status.Offline, r.Status.Unverified = s.untrusted, s.offline, s.unverified
		return r
	case ipc.ActionCheckLock:
		if !a.unlocked() {
			return ipc.ErrorResponse(textLocked)
		}
		return ipc.Ack()
	case ipc.ActionLock:
		a.lock()
		return ipc.Ack()
	case ipc.ActionQuit:
		a.quit()
		return ipc.Ack()
	case ipc.ActionClipboardClear:
		a.clearClipboard()
		return ipc.Ack()
	case ipc.ActionSync:
		if err := a.runSync(ctx); err != nil {
			return fail(err)
		}
		return ipc.Ack()
	case ipc.ActionLogin:
		a.rememberEnv(req)
		if err := a.doLogin(ctx, cl); err != nil {
			return fail(err)
		}
	case ipc.ActionRegister:
		a.rememberEnv(req)
		if err := a.doRegister(ctx, cl); err != nil {
			return fail(err)
		}
	case ipc.ActionUnlock:
		a.rememberEnv(req)
		if err := a.doUnlock(ctx, cl); err != nil {
			return fail(err)
		}
	case ipc.ActionClipboardStore:
		if err := a.doClipboardStore(ctx, req.Env, act.Text); err != nil {
			return fail(err)
		}
	case ipc.ActionDecrypt:
		pt, err := a.doDecrypt(ctx, c, cl, act)
		if err != nil {
			return fail(err)
		}
		a.setTimeout()
		return ipc.DecryptResponse(pt)
	case ipc.ActionEncrypt:
		cs, err := a.doEncrypt(act.Plaintext, act.OrgID, act.EntryID)
		if err != nil {
			return fail(err)
		}
		a.setTimeout()
		return ipc.Response{Type: ipc.RespEncrypt, Cipherstring: cs}
	default:
		return ipc.ErrorResponse("unknown action")
	}
	a.setTimeout()
	return ipc.Ack()
}
