// Package sshagent serves the SSH agent protocol for the SSH keys of the vault. It follows rbw: it answers the
// identity list and the sign request, and refuses every other request.
package sshagent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"math/big"
	"strings"
	"sync"

	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/locked"
	"github.com/zeylos/gbw/internal/sanitize"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// Key is one SSH key of the vault.
type Key struct {
	EntryID   string
	Name      string
	PublicKey ssh.PublicKey
}

// Backend gives the server access to the vault. A Conn is one SSH agent connection: the backend can keep the
// approvals of the connection in it.
type Backend interface {
	// Keys returns the SSH keys of the vault. It unlocks the vault first when it is locked.
	Keys(ctx context.Context, conn *ipc.Conn) ([]Key, error)
	// PrivateKey returns the OpenSSH private key text of one entry. The caller destroys the buffer.
	PrivateKey(ctx context.Context, conn *ipc.Conn, entryID string) (*locked.Buffer, error)
	// Touch resets the lock timer and the logout deadline. The server calls it after the keys are available.
	Touch()
	Logf(format string, args ...any)
}

// Minimum RSA key sizes in bits. Below MinRSABitsWeak no key is accepted.
const (
	MinRSABits     = 3072
	MinRSABitsWeak = 2048
)

// PeerInfo describes the process on the other end of an SSH agent connection.
type PeerInfo struct {
	PID, UID int
	// Cmd is the command line of the peer, read when the connection was accepted.
	Cmd string
}

// RSAPolicy is an optional interface of Backend. The server calls AllowWeakRSA for each request, so a change of
// the config needs no restart. When it returns true, RSA keys of 2048 bits and more are accepted.
type RSAPolicy interface {
	AllowWeakRSA() bool
}

// SignConfirmer is an optional interface of Backend. When the backend has it, the server calls ConfirmSign before
// each signature and before the read of the private key. The key name has no control characters. An error or a
// false result refuses the signature.
type SignConfirmer interface {
	ConfirmSign(ctx context.Context, keyName, fingerprint string, peer PeerInfo) (bool, error)
}

// Errors of the agent protocol. The text goes to the log only: the wire has no error text.
var (
	ErrUnsupported   = errors.New("ssh agent: request not supported")
	ErrNoKey         = errors.New("no matching private key found")
	ErrKeyMismatch   = errors.New("the private key of the entry does not match its public key")
	ErrPassphrase    = errors.New("the private key is protected by a passphrase")
	ErrUnsupportedKT = errors.New("unsupported key type")
	ErrWeakRSA       = errors.New("the RSA key is too small")
	ErrNotConfirmed  = errors.New("the signature was not confirmed")
	ErrSHA1Refused   = errors.New("an ssh-rsa signature with SHA-1 is refused; the client must ask for rsa-sha2-256 or rsa-sha2-512")
)

// session is the agent of one connection.
type session struct {
	s    *Server
	conn *ipc.Conn
	// ctx ends with the connection.
	ctx context.Context
	// watch starts the disconnect watch for one request.
	watch func(context.CancelFunc) func()
}

var _ agent.ExtendedAgent = (*session)(nil)

func (a *session) request() (context.Context, func()) {
	ctx, cancel := context.WithCancel(a.ctx)
	stop := a.watch(cancel)
	return ctx, func() { stop(); cancel() }
}

func (a *session) List() (keys []*agent.Key, err error) {
	defer func() { err = clean(err) }()
	ctx, done := a.request()
	defer done()
	ks, err := a.s.b.Keys(ctx, a.conn)
	if err != nil {
		return nil, err
	}
	a.s.b.Touch()
	out := make([]*agent.Key, 0, len(ks))
	for _, k := range ks {
		if !a.s.rsaAllowed(k) {
			continue
		}
		a.s.warnEd25519(k)
		out = append(out, &agent.Key{Format: k.PublicKey.Type(), Blob: k.PublicKey.Marshal()})
	}
	return out, nil
}

func (a *session) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

// SignWithFlags signs as rbw does: SHA-512 wins over SHA-256 when both flags are set. A request for an RSA key
// without one of these flags asks for the SHA-1 signature: gbw refuses it, and rbw fails too (its encoding is wrong).
func (a *session) SignWithFlags(pub ssh.PublicKey, data []byte, flags agent.SignatureFlags) (sig *ssh.Signature, err error) {
	defer func() { err = clean(err) }()
	ctx, done := a.request()
	defer done()
	ks, err := a.s.b.Keys(ctx, a.conn)
	if err != nil {
		return nil, err
	}
	a.s.b.Touch()
	want := pub.Marshal()
	var found *Key
	for i := range ks {
		if string(ks[i].PublicKey.Marshal()) == string(want) {
			found = &ks[i]
			break
		}
	}
	if found == nil {
		return nil, ErrNoKey
	}
	if !a.s.rsaAllowed(*found) {
		return nil, ErrWeakRSA
	}
	a.s.warnEd25519(*found)
	if found.PublicKey.Type() == ssh.KeyAlgoRSA && flags&(agent.SignatureFlagRsaSha256|agent.SignatureFlagRsaSha512) == 0 {
		name := strings.ReplaceAll(sanitize.Message(found.Name), `"`, "'")
		a.s.b.Logf("ssh: refused an ssh-rsa (SHA-1) signature for key \"%s\": the client must ask for rsa-sha2-256 or rsa-sha2-512", name)
		return nil, ErrSHA1Refused
	}
	if c, ok := a.s.b.(SignConfirmer); ok {
		name := sanitize.Message(found.Name)
		peer := PeerInfo{PID: a.conn.PeerPID, UID: a.conn.PeerUID, Cmd: a.conn.PeerCmd}
		okc, cerr := c.ConfirmSign(ctx, name, ssh.FingerprintSHA256(found.PublicKey), peer)
		if cerr != nil || !okc {
			a.s.b.Logf("ssh: signature for key \"%s\" not confirmed (peer pid %d)", strings.ReplaceAll(name, `"`, "'"), peer.PID)
			return nil, ErrNotConfirmed
		}
	}
	buf, err := a.s.b.PrivateKey(ctx, a.conn, found.EntryID)
	if err != nil {
		return nil, err
	}
	defer buf.Destroy()
	return signWith(buf, found.PublicKey, data, flags)
}

// clean removes control characters from an error text: the agent library writes it to the process log.
func clean(err error) error {
	if err == nil {
		return nil
	}
	return errors.New(sanitize.Message(err.Error()))
}

func (a *session) Add(agent.AddedKey) error       { return ErrUnsupported }
func (a *session) Remove(ssh.PublicKey) error     { return ErrUnsupported }
func (a *session) RemoveAll() error               { return ErrUnsupported }
func (a *session) Lock([]byte) error              { return ErrUnsupported }
func (a *session) Unlock([]byte) error            { return ErrUnsupported }
func (a *session) Signers() ([]ssh.Signer, error) { return nil, ErrUnsupported }
func (a *session) Extension(string, []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}

// signWith parses the private key, signs, and wipes what it can. The parsed key lives for this call only.
func signWith(buf *locked.Buffer, want ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	var raw any
	err := buf.With(func(p []byte) error {
		var perr error
		raw, perr = ssh.ParseRawPrivateKey(p)
		return perr
	})
	if err != nil {
		var pm *ssh.PassphraseMissingError
		if errors.As(err, &pm) {
			return nil, ErrPassphrase
		}
		return nil, errors.New("the private key does not parse")
	}
	var algo string
	var signKey any
	switch k := raw.(type) {
	case *ed25519.PrivateKey:
		defer clear(*k)
		signKey = *k
	case ed25519.PrivateKey:
		defer clear(k)
		signKey = k
	case *rsa.PrivateKey:
		defer wipeRSA(k)
		signKey = k
		switch {
		case flags&agent.SignatureFlagRsaSha512 != 0:
			algo = ssh.KeyAlgoRSASHA512
		case flags&agent.SignatureFlagRsaSha256 != 0:
			algo = ssh.KeyAlgoRSASHA256
		default:
			return nil, ErrSHA1Refused
		}
	default:
		return nil, ErrUnsupportedKT
	}
	signer, err := ssh.NewSignerFromKey(signKey)
	if err != nil {
		return nil, errors.New("the private key is not usable")
	}
	if string(signer.PublicKey().Marshal()) != string(want.Marshal()) {
		return nil, ErrKeyMismatch
	}
	if algo == "" {
		return signer.Sign(rand.Reader, data)
	}
	as, ok := signer.(ssh.AlgorithmSigner)
	if !ok {
		return nil, ErrUnsupportedKT
	}
	return as.SignWithAlgorithm(rand.Reader, data, algo)
}

// wipeRSA zeroes the big integer words of the key. The crypto/rsa package keeps a private copy that this cannot reach.
func wipeRSA(k *rsa.PrivateKey) {
	for _, n := range append([]*big.Int{k.D, k.Precomputed.Dp, k.Precomputed.Dq, k.Precomputed.Qinv}, k.Primes...) {
		if n != nil {
			clear(n.Bits())
		}
	}
}

// Server holds the state that all connections share.
type Server struct {
	b Backend

	warned sync.Map
}

// warnEd25519 writes one log line for each Ed25519 entry while the server runs.
func (s *Server) warnEd25519(k Key) {
	if k.PublicKey.Type() != ssh.KeyAlgoED25519 {
		return
	}
	if _, loaded := s.warned.LoadOrStore(k.EntryID, struct{}{}); loaded {
		return
	}
	name := strings.ReplaceAll(sanitize.Message(k.Name), `"`, "'")
	s.b.Logf("ssh: key \"%s\" uses Ed25519, an elliptic curve algorithm that the NSA advisory of December 2026 flags; plan a change to another key type", name)
}

func rsaBits(k ssh.PublicKey) (int, bool) {
	if k.Type() != ssh.KeyAlgoRSA {
		return 0, false
	}
	ck, ok := k.(ssh.CryptoPublicKey)
	if !ok {
		return 0, false
	}
	rk, ok := ck.CryptoPublicKey().(*rsa.PublicKey)
	if !ok {
		return 0, false
	}
	return rk.N.BitLen(), true
}

// rsaAllowed applies the RSA size policy and writes one log line for each refused entry while the server runs.
func (s *Server) rsaAllowed(k Key) bool {
	bits, isRSA := rsaBits(k.PublicKey)
	if !isRSA {
		return true
	}
	limit := MinRSABits
	if p, ok := s.b.(RSAPolicy); ok && p.AllowWeakRSA() {
		limit = MinRSABitsWeak
	}
	if bits >= limit {
		return true
	}
	if _, loaded := s.warned.LoadOrStore("rsa:"+k.EntryID, struct{}{}); !loaded {
		name := strings.ReplaceAll(sanitize.Message(k.Name), `"`, "'")
		hint := ""
		if limit == MinRSABits && bits >= MinRSABitsWeak {
			hint = "; the config key allow_weak_ssh_rsa accepts keys of 2048 bits and more"
		}
		s.b.Logf("ssh: key \"%s\" is an RSA key of %d bits: the minimum is %d bits, the key is refused%s", name, bits, limit, hint)
	}
	return false
}
