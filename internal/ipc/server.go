package ipc

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Errors of Listen and Dial.
var (
	ErrAlreadyRunning = errors.New("another agent already listens on the socket")
	ErrNotRunning     = errors.New("agent is not running")
	ErrNotSocket      = errors.New("path exists and is not a socket")
	ErrUntrustedPeer  = errors.New("socket peer has a different user id")
)

// Server limits.
const (
	MaxConns         = 64
	firstByteTimeout = 10 * time.Second
	lineTimeout      = 10 * time.Second
	idleTimeout      = 60 * time.Second
	writeTimeout     = 10 * time.Second
	hangupPoll       = 50
)

// Handler handles one request. The context ends when the client
// disconnects or the server stops.
type Handler interface {
	Handle(ctx context.Context, c *Conn, req Request) Response
}

// HandlerFunc turns a function into a Handler.
type HandlerFunc func(ctx context.Context, c *Conn, req Request) Response

// Handle calls f.
func (f HandlerFunc) Handle(ctx context.Context, c *Conn, req Request) Response {
	return f(ctx, c, req)
}

// Conn is one accepted connection. Requests of a connection run in order.
type Conn struct {
	PeerPID int
	PeerUID int
	// PeerCmd is the command line of the peer, read when the connection was accepted. It is a hint only.
	PeerCmd string

	mu   sync.Mutex
	vals map[any]any

	// send writes an interim response. It is nil for a connection that the server did not make.
	send    func(Response) bool
	interim int
}

// Errors of Notify.
var (
	ErrNotifyFinal   = errors.New("ipc: a final response type cannot be an interim frame")
	ErrNotifyNoPeer  = errors.New("ipc: the connection has no client to notify")
	ErrNotifyTooMany = errors.New("ipc: too many interim frames in one request")
	ErrNotifyInvalid = errors.New("ipc: the interim frame is not valid")
	ErrNotifyWrite   = errors.New("ipc: the interim frame did not reach the client")
)

// Notify sends an interim response to the client before the final response of the current request. A request has
// at most MaxInterimFrames of them. The frame must pass the same checks as the client makes, so that the client
// never replaces it with an error.
func (c *Conn) Notify(r Response) error {
	switch {
	case !r.Interim():
		return ErrNotifyFinal
	case c.send == nil:
		return ErrNotifyNoPeer
	}
	if b, err := EncodeResponse(r); err != nil {
		return fmt.Errorf("%w: %w", ErrNotifyInvalid, err)
	} else if _, err := DecodeResponse(b); err != nil {
		return fmt.Errorf("%w: %w", ErrNotifyInvalid, err)
	}
	c.mu.Lock()
	c.interim++
	over := c.interim > MaxInterimFrames
	c.mu.Unlock()
	if over {
		return ErrNotifyTooMany
	}
	if !c.send(r) {
		return ErrNotifyWrite
	}
	return nil
}

// Value returns the value that SetValue stored for key, or nil.
func (c *Conn) Value(key any) any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.vals[key]
}

// SetValue stores a value for the life of the connection.
func (c *Conn) SetValue(key, val any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.vals == nil {
		c.vals = map[any]any{}
	}
	c.vals[key] = val
}

type timeouts struct {
	firstByte, line, idle, write time.Duration
}

// Listener is a listening agent socket.
type Listener struct {
	// Logf receives log lines. It never receives request content.
	Logf func(format string, args ...any)

	ln       *net.UnixListener
	path     string
	dev, ino uint64
	tm       timeouts
	maxConns int

	mu        sync.Mutex
	conns     map[net.Conn]struct{}
	closeOnce sync.Once
	done      chan struct{}
}

// umaskMu serialises the umask change. Another goroutine that creates a file
// in the window gets a stricter mode, never a looser one.
var umaskMu sync.Mutex

func maxSocketPath() int {
	if runtime.GOOS == "linux" {
		return 108
	}
	return 104
}

// Listen creates the agent socket at path. The parent directory must be a
// private directory (mode 0700, own user, no symlink). Listen removes an
// existing path only when it is a stale socket. The socket has mode 0600
// from the moment bind creates it, because bind runs under umask 0177.
func Listen(path string) (*Listener, error) {
	b, err := Bind(path)
	if err != nil {
		return nil, err
	}
	return &Listener{
		Logf: log.Printf, ln: b.Listener, path: path, dev: b.dev, ino: b.ino,
		tm:       timeouts{firstByteTimeout, lineTimeout, idleTimeout, writeTimeout},
		maxConns: MaxConns, conns: map[net.Conn]struct{}{}, done: make(chan struct{}),
	}, nil
}

func removeStale(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("ipc: %w", err)
	}
	if fi.Mode().Type() != fs.ModeSocket {
		return fmt.Errorf("%w: %s", ErrNotSocket, path)
	}
	c, err := net.DialTimeout("unix", path, time.Second)
	if err == nil {
		c.Close()
		return ErrAlreadyRunning
	}
	if !errors.Is(err, syscall.ECONNREFUSED) && !errors.Is(err, syscall.ENOENT) {
		return fmt.Errorf("ipc: cannot probe existing socket: %w", err)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("ipc: remove stale socket: %w", err)
	}
	return nil
}

// Path returns the socket path.
func (l *Listener) Path() string { return l.path }

// Close stops the listener, closes all connections, and removes the socket
// file when it is still the one that Listen created.
func (l *Listener) Close() error {
	var err error
	l.closeOnce.Do(func() {
		close(l.done)
		err = l.ln.Close()
		l.mu.Lock()
		for c := range l.conns {
			c.Close()
		}
		l.mu.Unlock()
		var st unix.Stat_t
		if unix.Lstat(l.path, &st) == nil && uint64(st.Dev) == l.dev && uint64(st.Ino) == l.ino {
			os.Remove(l.path)
		}
	})
	return err
}

func (l *Listener) closed() bool {
	select {
	case <-l.done:
		return true
	default:
		return false
	}
}

func (l *Listener) track(c net.Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed() {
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

// Serve accepts connections until ctx ends or Close runs. It returns nil
// after a clean stop. It removes the socket file before it returns.
func (l *Listener) Serve(ctx context.Context, h Handler) error {
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-sctx.Done():
			l.Close()
		case <-l.done:
		}
	}()
	sem := make(chan struct{}, l.maxConns)
	var wg sync.WaitGroup
	defer func() { l.Close(); wg.Wait() }()
	for {
		select {
		case sem <- struct{}{}:
		case <-l.done:
			return nil
		}
		uc, err := l.ln.AcceptUnix()
		if err != nil {
			<-sem
			if l.closed() || errors.Is(err, net.ErrClosed) {
				return nil
			}
			l.Logf("ipc: accept: %v", err)
			select {
			case <-time.After(50 * time.Millisecond):
			case <-l.done:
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
			l.serveConn(sctx, uc, h)
		}()
	}
}

func (l *Listener) serveConn(ctx context.Context, uc *net.UnixConn, h Handler) {
	rc, err := uc.SyscallConn()
	if err != nil {
		return
	}
	var pid, uid int
	var cerr error
	if err := rc.Control(func(fd uintptr) { pid, uid, cerr = peerCred(int(fd)) }); err != nil || cerr != nil {
		l.Logf("ipc: peer credentials unavailable, connection refused")
		return
	}
	if uid != os.Geteuid() {
		l.Logf("ipc: connection from uid %d refused", uid)
		return
	}
	c := &Conn{PeerPID: pid, PeerUID: uid, PeerCmd: PeerCommand(pid)}
	c.send = func(r Response) bool { return l.write(uc, r) }
	lr := newLineReader(uc)
	defer lr.wipe()
	wait := l.tm.firstByte
	for {
		uc.SetReadDeadline(time.Now().Add(wait))
		wait = l.tm.idle
		if lr.waitByte() != nil {
			return
		}
		uc.SetReadDeadline(time.Now().Add(l.tm.line))
		line, err := lr.readLine(MaxRequestLine)
		if errors.Is(err, errLineTooLong) {
			l.write(uc, ErrorResponse("request too large"))
			return
		}
		if err != nil {
			return
		}
		req, derr := DecodeRequest(line)
		clear(line)
		if derr != nil {
			l.write(uc, ErrorResponse(derr.Error()))
			return
		}
		uc.SetReadDeadline(time.Time{})
		c.mu.Lock()
		c.interim = 0
		c.mu.Unlock()
		resp := l.dispatch(ctx, uc, rc, c, h, req)
		if !l.write(uc, resp) {
			return
		}
	}
}

func (l *Listener) dispatch(ctx context.Context, uc *net.UnixConn, rc syscall.RawConn, c *Conn, h Handler, req Request) (resp Response) {
	hctx, cancel := context.WithCancel(ctx)
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			gone := false
			if err := rc.Control(func(fd uintptr) { gone = peerGone(int(fd), hangupPoll) }); err != nil || gone {
				cancel()
				return
			}
		}
	}()
	defer func() {
		close(stop)
		cancel()
		if r := recover(); r != nil {
			l.Logf("ipc: handler panic (%T)", r)
			resp = ErrorResponse("internal error")
		}
	}()
	resp = h.Handle(hctx, c, req)
	return resp
}

func (l *Listener) write(uc *net.UnixConn, resp Response) bool {
	if resp.Type == "" {
		resp = ErrorResponse("internal error")
	}
	defer clear(resp.PlaintextBytes)
	b, err := EncodeResponse(resp)
	if err == nil && len(b) > MaxResponseLine {
		clear(b)
		b, err = EncodeResponse(ErrorResponse("response too large"))
	}
	if err != nil {
		return false
	}
	b = append(b, '\n')
	defer clear(b)
	uc.SetWriteDeadline(time.Now().Add(l.tm.write))
	_, err = uc.Write(b)
	return err == nil
}
