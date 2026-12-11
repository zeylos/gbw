package agent

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"

	"github.com/zeylos/gbw/internal/api"
	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/locked"
	"github.com/zeylos/gbw/internal/login"
	"github.com/zeylos/gbw/internal/pinentry"
	"github.com/zeylos/gbw/internal/twofactor"
)

// client is the terminal and the environment of the request that started a flow.
type client struct {
	tty string
	env map[string]string
	// ssoURL shows the SSO URL to the process that made the request. It is nil when no such process waits.
	ssoURL func(url string) error
}

// getPin runs one pinentry dialogue. Every text passes the sanitiser: it can hold server text or config text.
func (a *Agent) getPin(ctx context.Context, cl client, cfg config.Config, prompt, desc, errLine string, grab bool) (*locked.Buffer, error) {
	return a.getPinDesc(ctx, cl, cfg, prompt, api.SanitizeMessage(desc), errLine, grab)
}

// getPinDesc sends desc as it is. The caller must have cleaned each part: the Assuan layer escapes the line breaks.
func (a *Agent) getPinDesc(ctx context.Context, cl client, cfg config.Config, prompt, desc, errLine string, grab bool) (*locked.Buffer, error) {
	ctx, cancel := context.WithTimeout(ctx, promptTimeout)
	defer cancel()
	a.notePinentry(cfg.Pinentry)
	return a.o.NewPinentry(cfg.Pinentry).GetPin(ctx, pinentry.Request{
		Prompt: api.SanitizeMessage(prompt),
		Desc:   desc,
		Error:  api.SanitizeMessage(errLine),
		Grab:   grab,
		TTY:    cl.tty,
		Env:    cl.env,
	})
}

// passwordLoop asks for the master password up to three times, as rbw does. try gets the password and returns
// either a message for a wrong password (the loop goes on), or a final error. An empty answer counts as a wrong
// password with the message emptyMsg. After the third wrong password the error is "<finalCtx>: <message>".
func (a *Agent) passwordLoop(ctx context.Context, cl client, cfg config.Config, desc, finalCtx, emptyMsg string,
	try func(pw *locked.Buffer) (retry string, err error)) error {
	return a.passwordLoopDesc(ctx, cl, cfg, api.SanitizeMessage(desc), finalCtx, emptyMsg, try, nil)
}

// passwordLoopDesc is passwordLoop with a ready desc. onFail runs after each empty or wrong answer. Its error ends the loop, but the last attempt keeps the usual error text.
func (a *Agent) passwordLoopDesc(ctx context.Context, cl client, cfg config.Config, desc, finalCtx, emptyMsg string,
	try func(pw *locked.Buffer) (retry string, err error), onFail func() error) error {
	var msg string
	for i := 1; i <= maxAttempts; i++ {
		errLine := ""
		if i > 1 {
			errLine = login.SanitizePrompt(fmt.Sprintf("%s (attempt %d/%d)", msg, i, maxAttempts))
		}
		pin, err := a.getPinDesc(ctx, cl, cfg, "Master Password", desc, errLine, true)
		var retry string
		switch {
		case errors.Is(err, pinentry.ErrEmpty):
			retry = emptyMsg
		case err != nil:
			return pinError("failed to read password from pinentry", err)
		default:
			retry, err = try(pin)
			pin.Destroy()
			if err != nil {
				return err
			}
		}
		if retry == "" {
			return nil
		}
		if onFail != nil {
			if err := onFail(); err != nil && i < maxAttempts {
				return err
			}
		}
		msg = retry
	}
	return wrap(finalCtx, errors.New(msg))
}

// prompter implements login.Prompter on top of pinentry.
type prompter struct {
	a   *Agent
	cl  client
	cfg config.Config
}

func (p *prompter) TwoFactorCode(ctx context.Context, provider api.TwoFactorProvider, header, message, lastError string) ([]byte, error) {
	pin, err := p.a.getPin(ctx, p.cl, p.cfg, header, message+p.a.suffix(p.cfg), lastError, provider != api.Email)
	if errors.Is(err, pinentry.ErrEmpty) {
		return []byte{}, nil
	}
	if err != nil {
		return nil, pinError("failed to read code from pinentry", err)
	}
	defer pin.Destroy()
	var code []byte
	_ = pin.With(func(b []byte) error {
		code = append([]byte(nil), b...)
		return nil
	})
	return code, nil
}

func (p *prompter) TouchPrompt(ctx context.Context, rpID string) (func(), <-chan struct{}, error) {
	pr := twofactor.PromptFor(api.WebAuthn, rpID)
	p.a.notePinentry(p.cfg.Pinentry)
	return p.a.o.NewPinentry(p.cfg.Pinentry).ShowMessage(ctx, pinentry.Request{
		Prompt: api.SanitizeMessage(pr.Header),
		Desc:   api.SanitizeMessage(pr.Message + p.a.suffix(p.cfg)),
		// OK keeps the wait for the key; Cancel skips to the next method.
		OKText:     "Keep waiting",
		CancelText: "Use another method",
		TTY:        p.cl.tty,
		Env:        p.cl.env,
	})
}

func (p *prompter) Warn(msg string) { p.a.logf("%s", msg) }

func (a *Agent) deps(c login.API, cfg config.Config, cl client) (login.Deps, error) {
	id, err := a.deviceIDValue()
	if err != nil {
		return login.Deps{}, wrap("failed to read the device id", err)
	}
	return login.Deps{API: c, Config: cfg, DeviceID: id, Prompter: &prompter{a: a, cl: cl, cfg: cfg}, Asserter: a.twofactorAsserter(cfg, cl),
		SSO: a.o.SSO, OnSSOURL: cl.ssoURL, Logf: a.logf}, nil
}

// notePinentry logs the resolved absolute path of the pinentry program once. The PATH is the one of the process
// that started the agent, and a later change of it must be visible in the log.
func (a *Agent) notePinentry(program string) {
	if program == "" {
		return
	}
	p, err := exec.LookPath(program)
	if err != nil {
		return
	}
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	a.pathMu.Lock()
	seen := a.pathSeen[p]
	if a.pathSeen == nil {
		a.pathSeen = map[string]bool{}
	}
	a.pathSeen[p] = true
	a.pathMu.Unlock()
	if !seen {
		a.logf("pinentry program: %s", p)
	}
}
