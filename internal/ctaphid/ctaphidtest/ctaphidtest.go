// Package ctaphidtest has in-memory CTAPHID devices for tests. It does not import ctaphid: it frames
// packets on its own, so a test checks the real framing code against an independent encoder.
package ctaphidtest

import (
	"context"
	"encoding/binary"
	"io"
	"sync"
)

const reportSize = 64

// Frame encodes a message as CTAPHID reports. It does not check the length limit.
func Frame(cid uint32, cmd byte, data []byte) [][]byte {
	p := make([]byte, reportSize)
	binary.BigEndian.PutUint32(p, cid)
	p[4] = cmd | 0x80
	binary.BigEndian.PutUint16(p[5:], uint16(len(data)))
	n := copy(p[7:], data)
	out := [][]byte{p}
	for seq := byte(0); n < len(data); seq++ {
		q := make([]byte, reportSize)
		binary.BigEndian.PutUint32(q, cid)
		q[4] = seq
		n += copy(q[5:], data[n:])
		out = append(out, q)
	}
	return out
}

type queue struct {
	mu     sync.Mutex
	items  [][]byte
	notify chan struct{}
	// Exhausted is returned by ReadReport when no report is queued. Nil means block until ctx ends.
	Exhausted error
	closed    bool
}

func (q *queue) init() {
	if q.notify == nil {
		q.notify = make(chan struct{}, 1)
	}
}

func (q *queue) push(r ...[]byte) {
	q.mu.Lock()
	q.init()
	for _, x := range r {
		q.items = append(q.items, append([]byte(nil), x...))
	}
	q.mu.Unlock()
	select {
	case q.notify <- struct{}{}:
	default:
	}
}

func (q *queue) read(ctx context.Context) ([]byte, error) {
	for {
		q.mu.Lock()
		q.init()
		if q.closed {
			q.mu.Unlock()
			return nil, io.ErrClosedPipe
		}
		if len(q.items) > 0 {
			r := q.items[0]
			q.items = q.items[1:]
			q.mu.Unlock()
			return r, nil
		}
		ex := q.Exhausted
		q.mu.Unlock()
		if ex != nil {
			return nil, ex
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-q.notify:
		}
	}
}

// Script is a device that returns scripted reports and records written reports.
type Script struct {
	in      queue
	mu      sync.Mutex
	written [][]byte
	// WriteErr is returned by WriteReport when set.
	WriteErr error
}

// NewScript returns a device that answers reads with reports in order. After the last report it
// blocks until ctx ends, or returns exhausted when this is not nil.
func NewScript(exhausted error, reports ...[]byte) *Script {
	s := &Script{}
	s.in.Exhausted = exhausted
	s.in.push(reports...)
	return s
}

// Push queues more reports.
func (s *Script) Push(r ...[]byte) { s.in.push(r...) }

// Written returns the reports that the host wrote.
func (s *Script) Written() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]byte(nil), s.written...)
}

func (s *Script) WriteReport(p []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.WriteErr != nil {
		return s.WriteErr
	}
	s.written = append(s.written, append([]byte(nil), p...))
	return nil
}

func (s *Script) ReadReport(ctx context.Context) ([]byte, error) { return s.in.read(ctx) }
func (s *Script) Close() error {
	s.in.mu.Lock()
	s.in.closed = true
	s.in.mu.Unlock()
	return nil
}
func (s *Script) Path() string { return "/dev/script" }

// Handler receives each complete message from the host on a channel.
type Handler func(a *Authenticator, cid uint32, cmd byte, payload []byte)

// Authenticator is a protocol-level fake: it reassembles host messages, answers INIT itself, and
// passes every other command to Handler. Handler runs inside WriteReport.
type Authenticator struct {
	in queue
	// Caps is the capability byte of the INIT response.
	Caps byte
	// Handler gets MSG, CBOR and other commands. CANCEL goes to OnCancel.
	Handler  Handler
	OnCancel func(a *Authenticator, cid uint32)

	mu      sync.Mutex
	nextCID uint32
	pend    map[uint32]*partial
	// Messages lists every complete message received: cid, command, payload.
	Messages []Message
}

// Message is one complete host message.
type Message struct {
	CID     uint32
	Cmd     byte
	Payload []byte
}

type partial struct {
	cmd  byte
	want int
	data []byte
	seq  byte
}

// NewAuthenticator returns a fake with CBOR capability and no handler.
func NewAuthenticator(caps byte) *Authenticator {
	return &Authenticator{Caps: caps, nextCID: 0x01000001, pend: map[uint32]*partial{}}
}

// Reply queues a message for the host.
func (a *Authenticator) Reply(cid uint32, cmd byte, data []byte) { a.in.push(Frame(cid, cmd, data)...) }

// Raw queues raw reports for the host.
func (a *Authenticator) Raw(r ...[]byte) { a.in.push(r...) }

// Keepalive queues a KEEPALIVE packet.
func (a *Authenticator) Keepalive(cid uint32, status byte) { a.Reply(cid, 0x3B, []byte{status}) }

// Error queues an ERROR packet.
func (a *Authenticator) Error(cid uint32, code byte) { a.Reply(cid, 0x3F, []byte{code}) }

// Received returns a copy of the complete host messages so far.
func (a *Authenticator) Received() []Message {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]Message(nil), a.Messages...)
}

func (a *Authenticator) WriteReport(p []byte) error {
	if len(p) != reportSize {
		return io.ErrShortWrite
	}
	cid := binary.BigEndian.Uint32(p)
	a.mu.Lock()
	var done *Message
	if p[4]&0x80 != 0 {
		pt := &partial{cmd: p[4] & 0x7F, want: int(binary.BigEndian.Uint16(p[5:]))}
		pt.data = append(pt.data, p[7:7+min(57, pt.want)]...)
		a.pend[cid] = pt
	} else if pt := a.pend[cid]; pt != nil && p[4] == pt.seq {
		pt.seq++
		pt.data = append(pt.data, p[5:5+min(59, pt.want-len(pt.data))]...)
	} else {
		a.mu.Unlock()
		return nil
	}
	if pt := a.pend[cid]; len(pt.data) >= pt.want {
		done = &Message{CID: cid, Cmd: pt.cmd, Payload: pt.data}
		delete(a.pend, cid)
		a.Messages = append(a.Messages, *done)
	}
	a.mu.Unlock()
	if done == nil {
		return nil
	}
	switch {
	case done.Cmd == 0x06 && cid == 0xFFFFFFFF && len(done.Payload) == 8:
		a.mu.Lock()
		newCID := a.nextCID
		a.nextCID++
		a.mu.Unlock()
		resp := append([]byte(nil), done.Payload...)
		resp = binary.BigEndian.AppendUint32(resp, newCID)
		resp = append(resp, 2, 5, 1, 0, a.Caps)
		a.Reply(cid, 0x06, resp)
	case done.Cmd == 0x11:
		if a.OnCancel != nil {
			a.OnCancel(a, cid)
		}
	case a.Handler != nil:
		a.Handler(a, cid, done.Cmd, done.Payload)
	}
	return nil
}

func (a *Authenticator) ReadReport(ctx context.Context) ([]byte, error) { return a.in.read(ctx) }
func (a *Authenticator) Close() error                                   { return nil }
func (a *Authenticator) Path() string                                   { return "/dev/fake" }
