package sshagent

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/zeylos/gbw/internal/ipc"
	"golang.org/x/crypto/ssh/agent"
)

// Limits of the server.
const (
	MaxConns      = 64
	MaxMessage    = 256 << 10
	DefaultIdle   = 10 * time.Minute
	DefaultFrame  = 30 * time.Second
	writeTimeout  = 10 * time.Second
	acceptBackoff = 50 * time.Millisecond
)

var errTooLarge = errors.New("ssh agent: message too large")

// Listener is a listening SSH agent socket.
type Listener struct {
	// Idle bounds the wait for the next request. Frame bounds the time to read the rest of a message.
	Idle, Frame time.Duration
	MaxConns    int

	bound *ipc.Bound
	mu    sync.Mutex
	conns map[net.Conn]struct{}
	shut  bool
}

// Listen binds the socket with the hardening of the main agent socket.
func Listen(path string) (*Listener, error) {
	b, err := ipc.Bind(path)
	if err != nil {
		return nil, err
	}
	return &Listener{Idle: DefaultIdle, Frame: DefaultFrame, MaxConns: MaxConns, bound: b, conns: map[net.Conn]struct{}{}}, nil
}

// Path returns the socket path.
func (l *Listener) Path() string { return l.bound.Path() }

// Close stops the listener, closes all connections, and removes the socket file.
func (l *Listener) Close() error {
	l.mu.Lock()
	l.shut = true
	for c := range l.conns {
		c.Close()
	}
	l.mu.Unlock()
	return l.bound.Close()
}

func (l *Listener) track(c net.Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.shut {
		return false
	}
	l.conns[c] = struct{}{}
	return true
}

func (l *Listener) untrack(c net.Conn) {
	l.mu.Lock()
	delete(l.conns, c)
	l.mu.Unlock()
}

// Serve accepts connections until ctx ends. It returns nil after a clean stop and removes the socket file.
func (l *Listener) Serve(ctx context.Context, b Backend) error {
	s := &Server{b: b}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { <-ctx.Done(); l.Close() }()
	sem := make(chan struct{}, l.MaxConns)
	var wg sync.WaitGroup
	defer func() { l.Close(); wg.Wait() }()
	for {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return nil
		}
		uc, err := l.bound.Listener.AcceptUnix()
		if err != nil {
			<-sem
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			b.Logf("ssh: accept: %v", err)
			select {
			case <-time.After(acceptBackoff):
			case <-ctx.Done():
				return nil
			}
			continue
		}
		if !l.track(uc) {
			uc.Close()
			<-sem
			return nil
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			defer l.untrack(uc)
			defer uc.Close()
			l.serveConn(ctx, s, uc)
		}()
	}
}

func (l *Listener) serveConn(ctx context.Context, s *Server, uc *net.UnixConn) {
	pid, uid, err := ipc.PeerCred(uc)
	if err != nil {
		s.b.Logf("ssh: peer credentials unavailable, connection refused")
		return
	}
	if uid != os.Geteuid() {
		s.b.Logf("ssh: connection from uid %d refused", uid)
		return
	}
	defer func() {
		if r := recover(); r != nil {
			s.b.Logf("ssh: handler panic (%T)", r)
		}
	}()
	sess := &session{
		s: s, conn: &ipc.Conn{PeerPID: pid, PeerUID: uid, PeerCmd: ipc.PeerCommand(pid)}, ctx: ctx,
		watch: func(cancel context.CancelFunc) func() { return ipc.WatchPeer(uc, cancel) },
	}
	_ = agent.ServeAgent(sess, &framedConn{c: uc, idle: l.Idle, frame: l.Frame})
}

// framedConn limits message sizes and sets read and write deadlines for agent.ServeAgent. ServeAgent allocates the
// size that a length prefix announces before it reads the body, so the wrapper turns a too large prefix into a zero
// length, which ServeAgent rejects without an allocation.
type framedConn struct {
	c           *net.UnixConn
	idle, frame time.Duration

	remain int
}

func (f *framedConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if f.remain == 0 {
		if len(p) < 4 {
			return 0, errors.New("ssh agent: unexpected read size")
		}
		f.c.SetReadDeadline(time.Now().Add(f.idle))
		if _, err := io.ReadFull(f.c, p[:1]); err != nil {
			return 0, err
		}
		f.c.SetReadDeadline(time.Now().Add(f.frame))
		if _, err := io.ReadFull(f.c, p[1:4]); err != nil {
			return 0, err
		}
		size := binary.BigEndian.Uint32(p[:4])
		if size > MaxMessage {
			clear(p[:4])
			return 4, nil
		}
		f.remain = int(size)
		return 4, nil
	}
	f.c.SetReadDeadline(time.Now().Add(f.frame))
	if len(p) > f.remain {
		p = p[:f.remain]
	}
	n, err := f.c.Read(p)
	f.remain -= n
	return n, err
}

func (f *framedConn) Write(p []byte) (int, error) {
	f.c.SetWriteDeadline(time.Now().Add(writeTimeout))
	return f.c.Write(p)
}
