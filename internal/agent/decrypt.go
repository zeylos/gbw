package agent

import (
	"context"
	"errors"
	"unicode/utf8"

	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/keys"
	"github.com/zeylos/gbw/internal/locked"
	"github.com/zeylos/gbw/internal/login"
	"github.com/zeylos/gbw/internal/pinentry"
)

var (
	errKeyRole = errors.New("failed to decrypt encrypted secret: the agent does not return item keys")
	errUnknown = errors.New("failed to decrypt encrypted secret: the agent does not know this value")
	errHint    = errors.New("failed to decrypt encrypted secret: the request does not match the entry")
)

// doDecrypt serves the decrypt action. The entry key and the organization id of the request are hints that must
// agree with the index. The caller owns the plaintext.
func (a *Agent) doDecrypt(ctx context.Context, c *ipc.Conn, cl client, act ipc.Action) ([]byte, error) {
	pt, _, err := a.decryptCS(ctx, c, cl, decryptReq{
		cs: act.Cipherstring, entryKey: act.EntryKey, orgID: act.OrgID, entryID: act.EntryID, noPrompt: act.NoPrompt,
	})
	return pt, err
}

// decryptReq asks decryptCS for one cipherstring. The hints only narrow the choice among the places that the index
// lists. With locked set, the result is a locked buffer and not a byte slice.
type decryptReq struct {
	cs, entryKey, orgID, entryID string
	noPrompt, locked             bool
}

// decryptCS is the only place that decides whether a connection can read a cipherstring. It resolves the text
// through the index. An unverified index proves nothing, so it serves no decrypt. Else the protection covers every
// place where the text appears, offline mode included: a hint cannot select a weaker one. Item keys are never
// returned. The caller owns the result.
func (a *Agent) decryptCS(ctx context.Context, c *ipc.Conn, cl client, q decryptReq) ([]byte, *locked.Buffer, error) {
	a.mu.Lock()
	v, ix, epoch := a.vault, a.idx, a.epoch
	a.mu.Unlock()
	if v == nil || ix == nil {
		return nil, nil, errors.New(textNoDecryptKeys)
	}
	if ix.state == cacheUnverified {
		return nil, nil, errors.New(textUnverified)
	}
	cs := q.cs
	all := ix.lookup(cs)
	if len(all) == 0 {
		if q.entryKey == "" && a.own.has(cs) {
			pt, err := a.finishDecrypt(v, cs, nil, q.orgID)
			return pt, nil, err
		}
		return nil, nil, errUnknown
	}
	for _, r := range all {
		if r.role == roleKey {
			return nil, nil, errKeyRole
		}
	}
	refs := eligible(all, q)
	if len(refs) == 0 {
		return nil, nil, errHint
	}
	var need []*entryInfo
	seen := map[string]bool{}
	for _, r := range all {
		if ix.needsReprompt(r) && !seen[r.entry.id] {
			seen[r.entry.id] = true
			need = append(need, r.entry)
		}
	}
	if len(need) > 0 {
		if err := a.reprompt(ctx, c, cl, need, epoch, q.noPrompt); err != nil {
			return nil, nil, err
		}
	}
	if a.currentEpoch() != epoch {
		return nil, nil, errors.New(textNoDecryptKeys)
	}
	var last error
	for _, r := range refs {
		var key *string
		org := ""
		if r.entry != nil && r.role != roleFolder {
			org = r.entry.orgID
			if r.entry.key != "" {
				k := r.entry.key
				key = &k
			}
		}
		if q.locked {
			buf, err := v.DecryptLocked(cs, key, org)
			if err != nil {
				last = err
				continue
			}
			return nil, buf, nil
		}
		pt, err := v.Decrypt(cs, key, org)
		if err != nil {
			last = err
			continue
		}
		pt, err = checkedPlaintext(pt)
		return pt, nil, err
	}
	return nil, nil, decryptError(last)
}

func (a *Agent) finishDecrypt(v *keys.Vault, cs string, key *string, org string) ([]byte, error) {
	pt, err := v.Decrypt(cs, key, org)
	if err != nil {
		return nil, decryptError(err)
	}
	return checkedPlaintext(pt)
}

func checkedPlaintext(pt []byte) ([]byte, error) {
	if !utf8.Valid(pt) {
		locked.Wipe(pt)
		return nil, wrap("failed to parse decrypted secret", errors.New("invalid UTF-8"))
	}
	return pt, nil
}

// eligible keeps the refs that agree with the hints of the request. An entry id hint narrows the choice when
// some ref has that entry.
func eligible(refs []ref, act decryptReq) []ref {
	out := make([]ref, 0, len(refs))
	for _, r := range refs {
		key, org := "", ""
		if r.entry != nil && r.role != roleFolder {
			key, org = r.entry.key, r.entry.orgID
		}
		if act.entryKey != "" && act.entryKey != key {
			continue
		}
		if act.orgID != "" && act.orgID != org {
			continue
		}
		out = append(out, r)
	}
	if act.entryID != "" {
		var hinted []ref
		for _, r := range out {
			if r.entry != nil && r.entry.id == act.entryID {
				hinted = append(hinted, r)
			}
		}
		if len(hinted) > 0 {
			return hinted
		}
	}
	return out
}

func approvalsOf(c *ipc.Conn) *approvals {
	if v, ok := c.Value(approvalsKey{}).(*approvals); ok {
		return v
	}
	ap := &approvals{}
	c.SetValue(approvalsKey{}, ap)
	return ap
}

// reprompt asks for the master password for the entries in need and records the approval for this connection.
// The approval, or the refusal, holds for this lock epoch only. The global back-off refuses a new dialogue after
// repeated cancels or wrong passwords.
func (a *Agent) reprompt(ctx context.Context, c *ipc.Conn, cl client, need []*entryInfo, epoch uint64, noPrompt bool) error {
	ap := approvalsOf(c)
	key := a.vaultPasskey()
	a.guard.key.Store(key)
	var pending []*entryInfo
	for _, e := range need {
		ok, denied := ap.check(epoch, e.id)
		if denied != "" {
			return errors.New(denied)
		}
		if !ok {
			pending = append(pending, e)
		}
	}
	if len(pending) == 0 {
		return nil
	}
	if noPrompt {
		if key {
			return errors.New(ipc.RepromptRequiredKeyText)
		}
		return errors.New(ipc.RepromptRequiredText)
	}
	if err := a.guard.check(); err != nil {
		return err
	}
	err := a.flowRun(ctx, func(ctx context.Context, e uint64) error {
		if e != epoch {
			return errors.New(textLockedDuring)
		}
		if err := a.guard.check(); err != nil {
			return err
		}
		cfg, err := a.opConfig()
		if err != nil {
			return err
		}
		a.mu.Lock()
		snap, v := a.snap, a.vault
		a.mu.Unlock()
		if snap == nil {
			return errors.New(textNoDecryptKeys)
		}
		if snap.Passkey() != (cfg.UnlockMethod() == config.UnlockPasskey) {
			return &logoutError{login.ErrUnlockModeMismatch}
		}
		if snap.Passkey() {
			lead := repromptHead(entryNames(v, pending), requesterText(c.PeerPID, c.PeerCmd)) + "Accessing this entry requires your security key and its PIN"
			return a.repromptPasskey(ctx, cl, cfg, snap, v, lead)
		}
		desc := a.repromptDesc(cfg, entryNames(v, pending), requesterText(c.PeerPID, c.PeerCmd))
		return a.passwordLoopDesc(ctx, cl, cfg, desc, textUnlockContext, textWrongPassword, func(pw *locked.Buffer) (string, error) {
			v, err := login.Unlock(snap, cfg, *cfg.Email, pw)
			switch {
			case err == nil:
				v.Destroy()
				return "", nil
			case errors.Is(err, keys.ErrIncorrectPassword):
				return textWrongPassword, nil
			}
			return "", wrap(textUnlockContext, err)
		}, a.guard.fail)
	})
	var be *backoffError
	if err != nil {
		if errors.As(err, &be) {
			return err
		}
		if ctx.Err() == nil && errors.Is(err, pinentry.ErrCancelled) {
			_ = a.guard.fail()
		}
		if ctx.Err() == nil && !errors.Is(err, context.Canceled) && err.Error() != textLockedDuring {
			ap.deny(epoch, errText(err), ids(pending))
		}
		return a.withLogout(err)
	}
	a.guard.succeed()
	if a.currentEpoch() != epoch {
		return errors.New(textNoDecryptKeys)
	}
	ap.approve(epoch, ids(pending))
	return nil
}

func ids(es []*entryInfo) []string {
	out := make([]string, len(es))
	for i, e := range es {
		out[i] = e.id
	}
	return out
}

// entryNames returns the cleaned names for the dialogue text. The name role is free, so no approval is needed. An
// entry whose name does not decrypt shows its id.
func entryNames(v *keys.Vault, es []*entryInfo) []string {
	out := make([]string, 0, len(es))
	for _, e := range es {
		name := ""
		if v != nil && e.name != "" {
			key, org := entryKey(e)
			if pt, err := v.Decrypt(e.name, key, org); err == nil {
				name = cleanField(string(pt), maxNameRunes)
				locked.Wipe(pt)
			}
		}
		if name == "" {
			name = cleanField(e.id, maxNameRunes)
		}
		out = append(out, name)
	}
	return out
}
