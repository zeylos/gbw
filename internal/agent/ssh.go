package agent

import (
	"context"
	"errors"

	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/keys"
	"github.com/zeylos/gbw/internal/locked"
	"github.com/zeylos/gbw/internal/pinentry"
	"github.com/zeylos/gbw/internal/sshagent"
	"golang.org/x/crypto/ssh"
)

// sshBackend gives the SSH agent socket access to the vault. A prompt that it causes uses the environment of the
// last login, register, or unlock request, because an SSH client has none that the agent can use.
type sshBackend struct{ a *Agent }

var _ sshagent.Backend = sshBackend{}

func (b sshBackend) Touch() { b.a.setTimeout() }

func (b sshBackend) Logf(format string, args ...any) { b.a.logf(format, args...) }

func (a *Agent) sshClient() client {
	tty, env := a.LastEnvironment()
	return client{tty: tty, env: env}
}

// sshState unlocks when needed and returns the vault, the index and the epoch. An unverified cache gives an error.
func (a *Agent) sshState(ctx context.Context, c *ipc.Conn) (v *keys.Vault, ix *index, epoch uint64, cl client, err error) {
	cl = a.sshClient()
	if err = a.sessionGate(); err != nil {
		return nil, nil, 0, cl, err
	}
	if !a.unlocked() {
		if t, ok := a.logoutTimeout(); ok && t > 0 {
			if err = a.doLogin(ctx, cl); err != nil {
				return nil, nil, 0, cl, err
			}
		}
		if err = a.doUnlock(ctx, cl); err != nil {
			return nil, nil, 0, cl, err
		}
	}
	a.mu.Lock()
	vault, ix, epoch := a.vault, a.idx, a.epoch
	a.mu.Unlock()
	if vault == nil || ix == nil {
		return nil, nil, 0, cl, errors.New(textNoDecryptKeys)
	}
	if ix.state == cacheUnverified {
		return nil, nil, 0, cl, errors.New(textUnverified)
	}
	return vault, ix, epoch, cl, nil
}

func entryKey(e *entryInfo) (key *string, org string) {
	if e.key != "" {
		k := e.key
		key = &k
	}
	return key, e.orgID
}

// sshSkipOnce logs a skipped entry once for each entry and reason, so that each SSH connection does not repeat it.
func (a *Agent) sshSkipOnce(id, why string) {
	a.pathMu.Lock()
	k := "ssh-skip:" + id + ":" + why
	seen := a.pathSeen[k]
	if a.pathSeen == nil {
		a.pathSeen = map[string]bool{}
	}
	a.pathSeen[k] = true
	a.pathMu.Unlock()
	if !seen {
		a.logf("ssh: entry %s skipped: %s", id, why)
	}
}

// Keys lists the SSH keys of the vault. An entry whose public key does not decrypt or parse is skipped with a log
// line, where rbw fails the whole list.
func (b sshBackend) Keys(ctx context.Context, c *ipc.Conn) ([]sshagent.Key, error) {
	a := b.a
	v, ix, epoch, _, err := a.sshState(ctx, c)
	if err != nil {
		return nil, err
	}
	var out []sshagent.Key
	for _, r := range ix.ssh {
		key, org := entryKey(r.entry)
		pt, err := v.Decrypt(r.pub, key, org)
		if err != nil {
			if a.currentEpoch() != epoch {
				return nil, errors.New(textNoDecryptKeys)
			}
			a.sshSkipOnce(r.entry.id, "the public key does not decrypt")
			continue
		}
		pub, _, _, _, perr := ssh.ParseAuthorizedKey(pt)
		locked.Wipe(pt)
		if perr != nil {
			a.sshSkipOnce(r.entry.id, "the public key does not parse")
			continue
		}
		name := ""
		if nb, err := v.Decrypt(r.name, key, org); err == nil {
			name = string(nb)
			locked.Wipe(nb)
		}
		out = append(out, sshagent.Key{EntryID: r.entry.id, Name: name, PublicKey: pub})
	}
	if a.currentEpoch() != epoch {
		return nil, errors.New(textNoDecryptKeys)
	}
	return out, nil
}

// PrivateKey returns the private key text of an entry. It uses the same helper as the decrypt action, so every
// place that holds the cipherstring decides the protection, not only the selected entry.
func (b sshBackend) PrivateKey(ctx context.Context, c *ipc.Conn, entryID string) (*locked.Buffer, error) {
	a := b.a
	_, ix, _, cl, err := a.sshState(ctx, c)
	if err != nil {
		return nil, err
	}
	var ref *sshRef
	for i := range ix.ssh {
		if ix.ssh[i].entry.id == entryID {
			ref = &ix.ssh[i]
			break
		}
	}
	if ref == nil || ref.pr == "" {
		return nil, errors.New("Matching entry has no private key")
	}
	_, buf, err := a.decryptCS(ctx, c, cl, decryptReq{cs: ref.pr, entryID: entryID, locked: true})
	return buf, err
}

// AllowWeakRSA reads the config for each request, so a change needs no restart. A config error keeps the strict limit.
func (b sshBackend) AllowWeakRSA() bool {
	cfg, err := b.a.loadConfig()
	return err == nil && cfg.AllowWeakSSHRSA
}

var _ sshagent.RSAPolicy = sshBackend{}
var _ sshagent.SignConfirmer = sshBackend{}

// ConfirmSign asks the user before a signature when the profile has ssh_confirm. The server calls it before the
// read of the private key, so a refusal decrypts nothing and starts no reprompt dialogue.
func (b sshBackend) ConfirmSign(ctx context.Context, keyName, fingerprint string, peer sshagent.PeerInfo) (bool, error) {
	a := b.a
	cfg, err := a.loadConfig()
	if err != nil {
		return false, err
	}
	if !cfg.SSHConfirm {
		return true, nil
	}
	select {
	case a.confirmSem <- struct{}{}:
		defer func() { <-a.confirmSem }()
	case <-ctx.Done():
		return false, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(ctx, promptTimeout)
	defer cancel()
	cl := a.sshClient()
	a.notePinentry(cfg.Pinentry)
	return a.o.NewPinentry(cfg.Pinentry).Confirm(ctx, pinentry.Request{
		Prompt:     "Confirm SSH signature",
		Desc:       a.signConfirmDesc(cfg, keyName, fingerprint, requesterText(peer.PID, peer.Cmd)),
		OKText:     "Sign",
		CancelText: "Refuse",
		TTY:        cl.tty,
		Env:        cl.env,
	})
}

func (a *Agent) signConfirmDesc(cfg config.Config, keyName, fingerprint, requester string) string {
	s := "A program asks for an SSH signature"
	if a.o.Profile != defaultProfile {
		s += " for '" + a.profileLabel() + "' (" + hostLabel(cfg) + ")"
	}
	s += "\n\nKey:         " + cleanField(keyName, maxNameRunes) + "\nFingerprint: " + cleanField(fingerprint, maxNameRunes)
	if requester != "" {
		s += "\nRequester:   " + requester
	}
	return s
}
