package ipc

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"
)

// ErrNoResponse means that the server closed the connection without a response.
var ErrNoResponse = errors.New("agent closed the connection without a response")

// Client is one connection to the agent. It is not safe for concurrent use.
type Client struct {
	// OnSSOURL receives the SSO URL of an interim response. A client without it drops the URL.
	OnSSOURL func(url string)

	conn *net.UnixConn
	lr   *lineReader
}

// Dial connects to the agent socket. It returns ErrNotRunning when no agent
// listens, and ErrUntrustedPeer when the peer has another user id.
func Dial(path string) (*Client, error) {
	conn, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED) {
			return nil, fmt.Errorf("%w: %v", ErrNotRunning, err)
		}
		return nil, fmt.Errorf("ipc: dial: %w", err)
	}
	uc := conn.(*net.UnixConn)
	rc, err := uc.SyscallConn()
	if err != nil {
		uc.Close()
		return nil, fmt.Errorf("ipc: %w", err)
	}
	var uid int
	var cerr error
	if err := rc.Control(func(fd uintptr) { _, uid, cerr = peerCred(int(fd)) }); err != nil {
		uc.Close()
		return nil, fmt.Errorf("ipc: %w", err)
	}
	if cerr != nil {
		uc.Close()
		return nil, fmt.Errorf("ipc: peer credentials: %w", cerr)
	}
	if uid != os.Geteuid() {
		uc.Close()
		return nil, ErrUntrustedPeer
	}
	return &Client{conn: uc, lr: newLineReader(uc)}, nil
}

// Do sends one request and waits for the final response. Interim responses before it go to the callbacks. It sets no deadline,
// because the agent can wait for a prompt. Close from another goroutine
// to abort. A response of type error is returned as a normal Response.
func (c *Client) Do(req Request) (Response, error) {
	b, err := EncodeRequest(req)
	if err != nil {
		return Response{}, err
	}
	if len(b) > MaxRequestLine {
		clear(b)
		return Response{}, errors.New("ipc: request too large")
	}
	b = append(b, '\n')
	_, err = c.conn.Write(b)
	clear(b)
	if err != nil {
		return Response{}, fmt.Errorf("ipc: write: %w", err)
	}
	for interim := 0; ; interim++ {
		line, err := c.lr.readLine(MaxResponseLine)
		if err != nil {
			if errors.Is(err, errLineTooLong) {
				return Response{}, errors.New("ipc: response too large")
			}
			if errors.Is(err, net.ErrClosed) {
				return Response{}, err
			}
			return Response{}, fmt.Errorf("%w: %v", ErrNoResponse, err)
		}
		resp, err := DecodeResponse(line)
		clear(line)
		if err != nil || !resp.Interim() {
			return resp, err
		}
		if interim >= MaxInterimFrames {
			return Response{}, errors.New("ipc: too many interim responses")
		}
		if c.OnSSOURL != nil && resp.Type == RespSSOURL {
			c.OnSSOURL(resp.URL)
		}
	}
}

// Wipe zeroes the read buffer. Do already zeroes every byte that it
// consumed. The decoded strings stay in the Go heap until garbage
// collection, and the runtime can have copied them: the wipe is best effort.
func (c *Client) Wipe() { c.lr.wipe() }

// Close closes the connection.
func (c *Client) Close() error { return c.conn.Close() }
