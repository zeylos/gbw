package sshagent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/locked"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// privateDir returns a short private directory: socket paths have a length limit.
func privateDir(t testing.TB) string {
	t.Helper()
	d, err := os.MkdirTemp("", "sa")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

type testKey struct {
	id, name string
	pub      ssh.PublicKey
	pem      []byte
	priv     any
}

func newEd25519(t testing.TB, id, name string) testKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return makeKey(t, id, name, pub, priv)
}

func newRSA(t testing.TB, id, name string, bits int) testKey {
	t.Helper()
	rsaCache.mu.Lock()
	defer rsaCache.mu.Unlock()
	k, ok := rsaCache.keys[bits]
	if !ok {
		var err error
		if k, err = rsa.GenerateKey(rand.Reader, bits); err != nil {
			t.Fatal(err)
		}
		rsaCache.keys[bits] = k
	}
	return makeKey(t, id, name, &k.PublicKey, k)
}

// rsaCache holds one key for each size: the generation of 3072 and 4096 bit keys is slow.
var rsaCache = struct {
	mu   sync.Mutex
	keys map[int]*rsa.PrivateKey
}{keys: map[int]*rsa.PrivateKey{}}

func makeKey(t testing.TB, id, name string, pub, priv any) testKey {
	t.Helper()
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	return testKey{id: id, name: name, pub: sp, pem: pemBytes(blk), priv: priv}
}

// fakeBackend is an in-memory vault.
type fakeBackend struct {
	mu       sync.Mutex
	keys     []Key
	pems     map[string][]byte
	logs     []string
	touches  int
	keysErr  error
	pkErr    error
	weakRSA  bool
	pkCalls  int
	keyCalls int
}

func newFake(ks ...testKey) *fakeBackend {
	f := &fakeBackend{pems: map[string][]byte{}}
	for _, k := range ks {
		f.keys = append(f.keys, Key{EntryID: k.id, Name: k.name, PublicKey: k.pub})
		f.pems[k.id] = k.pem
	}
	return f
}

func (f *fakeBackend) Keys(ctx context.Context, c *ipc.Conn) ([]Key, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keyCalls++
	if f.keysErr != nil {
		return nil, f.keysErr
	}
	return append([]Key(nil), f.keys...), nil
}

func (f *fakeBackend) PrivateKey(ctx context.Context, c *ipc.Conn, id string) (*locked.Buffer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pkCalls++
	if f.pkErr != nil {
		return nil, f.pkErr
	}
	p, ok := f.pems[id]
	if !ok {
		return nil, fmt.Errorf("Matching entry has no private key")
	}
	return locked.FromBytes(append([]byte(nil), p...))
}

func (f *fakeBackend) Touch() {
	f.mu.Lock()
	f.touches++
	f.mu.Unlock()
}

func (f *fakeBackend) Logf(format string, args ...any) {
	f.mu.Lock()
	f.logs = append(f.logs, fmt.Sprintf(format, args...))
	f.mu.Unlock()
}

func (f *fakeBackend) logText() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.logs, "\n")
}

// startServer runs a listener and returns its socket path.
func startServer(t testing.TB, b Backend, tweak func(*Listener)) (string, *Listener) {
	t.Helper()
	path := filepath.Join(privateDir(t), "s")
	l, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	if tweak != nil {
		tweak(l)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); l.Serve(ctx, b) }()
	t.Cleanup(func() { cancel(); <-done })
	return path, l
}

func dialClient(t testing.TB, path string) (agent.ExtendedAgent, net.Conn) {
	t.Helper()
	c, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return agent.NewClient(c), c
}

var errTest = fmt.Errorf("backend failed")

func (f *fakeBackend) AllowWeakRSA() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.weakRSA
}

func (f *fakeBackend) setWeakRSA(v bool) {
	f.mu.Lock()
	f.weakRSA = v
	f.mu.Unlock()
}

// confirmBackend adds a sign confirmation hook to fakeBackend.
type confirmBackend struct {
	*fakeBackend
	answer bool
	err    error
	calls  int
	// pkCallsAtConfirm is the number of private key reads at the time of the last call.
	pkCallsAtConfirm int
	name, print      string
	peer             PeerInfo
}

func (c *confirmBackend) ConfirmSign(ctx context.Context, keyName, fingerprint string, peer PeerInfo) (bool, error) {
	c.fakeBackend.mu.Lock()
	defer c.fakeBackend.mu.Unlock()
	c.calls++
	c.pkCallsAtConfirm = c.pkCalls
	c.name, c.print, c.peer = keyName, fingerprint, peer
	return c.answer, c.err
}
