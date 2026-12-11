package cli

import (
	"errors"
	"fmt"

	"github.com/zeylos/gbw/internal/agentproc"
	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/sanitize"
	"github.com/zeylos/gbw/internal/version"
)

// ErrAgentNotRunning is the result of `unlocked` when no agent listens.
var ErrAgentNotRunning = errors.New("agent not running")

// ErrRepromptRequired means that a decrypt with NoPrompt needs the master password for the entry.
var ErrRepromptRequired = errors.New(ipc.RepromptRequiredText)

type repromptKeyError struct{}

func (repromptKeyError) Error() string { return ipc.RepromptRequiredKeyText }

// Is makes the passkey text match ErrRepromptRequired, so each caller of the password text also handles it.
func (repromptKeyError) Is(target error) bool { return target == ErrRepromptRequired }

// ErrRepromptKeyRequired is ErrRepromptRequired for a profile in passkey mode.
var ErrRepromptKeyRequired error = repromptKeyError{}

// Agent is the client of the agent of one profile. All requests of one command use one connection,
// because the agent keeps the reprompt approvals for each connection.
type Agent struct {
	s *Session
	c *ipc.Client
}

// EnsureAgent is ensure_agent of rbw: it checks the config, then starts the agent when none runs.
func (s *Session) EnsureAgent() (*Agent, error) {
	if _, err := s.CheckConfig(); err != nil {
		return nil, err
	}
	return s.ensureRunning()
}

func (s *Session) ensureAgentProcess() error {
	return agentproc.Ensure(s.Ctx, agentproc.EnsureOptions{Profile: s.Profile, Paths: s.Paths, Version: version.String(), Stderr: s.Err})
}

func (s *Session) ensureRunning() (*Agent, error) {
	if err := s.ensureAgentProcess(); err != nil {
		var ee *agentproc.ExitError
		if errors.As(err, &ee) {
			return nil, fmt.Errorf("failed to run gbw-agent: %w", err)
		}
		return nil, err
	}
	return &Agent{s: s}, nil
}

// DialAgent connects to a running agent and never starts one. It returns ErrAgentNotRunning when none runs.
func (s *Session) DialAgent() (*Agent, error) {
	a := &Agent{s: s}
	if err := a.connect(); err != nil {
		if errors.Is(err, ipc.ErrNotRunning) {
			return nil, ErrAgentNotRunning
		}
		return nil, err
	}
	return a, nil
}

func (a *Agent) connect() error {
	if a.c != nil {
		return nil
	}
	c, err := ipc.Dial(a.s.Paths.Socket())
	if err != nil {
		return err
	}
	c.OnSSOURL = a.s.printSSOURL
	a.c = c
	return nil
}

// Close ends the connection.
func (a *Agent) Close() {
	if a.c != nil {
		a.c.Wipe()
		_ = a.c.Close()
		a.c = nil
	}
}

// printSSOURL always shows the SSO URL on stderr: the agent also tries to open a browser, but that can fail.
func (s *Session) printSSOURL(url string) {
	fmt.Fprintf(s.Err, "Open this URL in a web browser to continue the SSO login:\n%s\n", sanitize.Row(url))
}

func (a *Agent) do(act ipc.Action) (ipc.Response, error) {
	if err := a.connect(); err != nil {
		return ipc.Response{}, fmt.Errorf("failed to connect to gbw-agent (this often means that the agent failed to start; check %s for agent logs): %w",
			a.s.Paths.AgentStderr(), err)
	}
	resp, err := a.c.Do(ipc.NewRequest(act))
	if err != nil {
		a.Close()
		return resp, fmt.Errorf("failed to read message from agent: %w", err)
	}
	return resp, nil
}

func (a *Agent) simple(act ipc.Action) error {
	resp, err := a.do(act)
	if err != nil {
		return err
	}
	if err := resp.Err(); err != nil {
		return err
	}
	if resp.Type != ipc.RespAck {
		return fmt.Errorf("unexpected message: %s", resp.Type)
	}
	return nil
}

// Register asks the agent to register the device with an API key.
func (a *Agent) Register() error { return a.simple(ipc.Action{Type: ipc.ActionRegister}) }

// Login asks the agent to log in.
func (a *Agent) Login() error { return a.simple(ipc.Action{Type: ipc.ActionLogin}) }

// Unlock asks the agent to unlock the vault.
func (a *Agent) Unlock() error { return a.simple(ipc.Action{Type: ipc.ActionUnlock}) }

// Sync asks the agent to sync the db.
func (a *Agent) Sync() error { return a.simple(ipc.Action{Type: ipc.ActionSync}) }

// Lock asks the agent to lock the vault.
func (a *Agent) Lock() error { return a.simple(ipc.Action{Type: ipc.ActionLock}) }

// CheckLock returns an error with the agent text ("agent is locked") when the vault is locked.
func (a *Agent) CheckLock() error { return a.simple(ipc.Action{Type: ipc.ActionCheckLock}) }

// ClipboardStore sends text to the clipboard manager of the agent.
func (a *Agent) ClipboardStore(text string) error {
	return a.simple(ipc.Action{Type: ipc.ActionClipboardStore, Text: text})
}

// DecryptOptions are the optional parts of a decrypt request.
type DecryptOptions struct {
	EntryKey string
	OrgID    string
	// EntryID is a hint for the agent. The agent never lowers its protection because of it.
	EntryID string
	// NoPrompt makes the agent fail with ErrRepromptRequired instead of asking for the master password.
	// Use it for reads that only search, for example `gbw search`.
	NoPrompt bool
}

// Decrypt decrypts one cipherstring. Errors read `failed to decrypt: <agent text>` as in rbw. With
// NoPrompt, errors.Is(err, ErrRepromptRequired) tells that the entry needs the master password.
func (a *Agent) Decrypt(cipherstring string, o DecryptOptions) (string, error) {
	resp, err := a.do(ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: cipherstring,
		EntryKey: o.EntryKey, OrgID: o.OrgID, EntryID: o.EntryID, NoPrompt: o.NoPrompt})
	if err != nil {
		return "", err
	}
	if rerr := resp.Err(); rerr != nil {
		switch resp.Error {
		case ipc.RepromptRequiredText:
			return "", fmt.Errorf("failed to decrypt: %w", ErrRepromptRequired)
		case ipc.RepromptRequiredKeyText:
			return "", fmt.Errorf("failed to decrypt: %w", ErrRepromptKeyRequired)
		}
		return "", fmt.Errorf("failed to decrypt: %s", resp.Error)
	}
	if resp.Type != ipc.RespDecrypt {
		return "", fmt.Errorf("unexpected message: %s", resp.Type)
	}
	return resp.Plaintext, nil
}

// DecryptField is decrypt_field of rbw: a failure is a WARN log line and an empty result. A reprompt that the
// user cancels or fails therefore prints `WARN: failed to decrypt <name>: failed to decrypt: <reason>` and goes on.
// The bool is false when the field is empty or could not be decrypted.
func (a *Agent) DecryptField(name, cipherstring string, o DecryptOptions) (string, bool) {
	if cipherstring == "" {
		return "", false
	}
	pt, err := a.Decrypt(cipherstring, o)
	if err != nil {
		a.s.Log.Warn("failed to decrypt %s: %v", name, err)
		return "", false
	}
	return pt, true
}

// Encrypt encrypts a plaintext with the user key, or with the key of the organization.
func (a *Agent) Encrypt(plaintext, orgID string) (string, error) {
	resp, err := a.do(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: plaintext, OrgID: orgID})
	if err != nil {
		return "", err
	}
	if resp.Err() != nil {
		return "", fmt.Errorf("failed to encrypt: %s", resp.Error)
	}
	if resp.Type != ipc.RespEncrypt {
		return "", fmt.Errorf("unexpected message: %s", resp.Type)
	}
	return resp.Cipherstring, nil
}

// Version returns the version string of the agent.
func (a *Agent) Version() (string, error) {
	resp, err := a.do(ipc.Action{Type: ipc.ActionVersion})
	if err != nil {
		return "", err
	}
	if resp.Err() != nil {
		return "", fmt.Errorf("failed to get version: %s", resp.Error)
	}
	if resp.Type != ipc.RespVersion {
		return "", fmt.Errorf("unexpected message: %s", resp.Type)
	}
	return resp.Version, nil
}

// Status returns the state of the agent.
func (a *Agent) Status() (ipc.StatusInfo, error) {
	resp, err := a.do(ipc.Action{Type: ipc.ActionStatus})
	if err != nil {
		return ipc.StatusInfo{}, err
	}
	if rerr := resp.Err(); rerr != nil {
		return ipc.StatusInfo{}, rerr
	}
	return resp.Status, nil
}

// StopAgent is quit of rbw: it stops the agent and succeeds when none runs.
func (s *Session) StopAgent() error { return agentproc.Stop(s.Ctx, s.Paths) }

// restartOldAgent is for `unlocked`, which must not start an agent. An agent of another version, or one that
// answers badly, goes through agentproc.Ensure, the only place that restarts an agent and prints the notice.
func (s *Session) restartOldAgent() error {
	a, err := s.DialAgent()
	if err != nil {
		return err
	}
	v, verr := a.Version()
	a.Close()
	if verr == nil && v == version.String() {
		return nil
	}
	return s.ensureAgentProcess()
}
