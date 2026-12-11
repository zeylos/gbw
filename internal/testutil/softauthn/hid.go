package softauthn

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// CTAPHID constants.
const (
	cmdPing      = 0x01
	cmdMsg       = 0x03
	cmdInit      = 0x06
	cmdCBOR      = 0x10
	cmdCancel    = 0x11
	cmdKeepalive = 0x3B
	cmdError     = 0x3F

	reportSize = 64
	broadcast  = 0xffffffff

	errInvalidCmd = 0x01
	errInvalidLen = 0x03
	errInvalidSeq = 0x04
	errBusy       = 0x06
	errBadChannel = 0x0B
)

var errCancelled = errors.New("cancelled")

type assembly struct {
	cmd  byte
	want int
	data []byte
	seq  byte
}

// Handle is one open HID endpoint of a Key. It implements ctaphid.Device.
type Handle struct {
	k       *Key
	out     chan []byte
	closed  chan struct{}
	once    sync.Once
	wg      sync.WaitGroup
	mu      sync.Mutex
	asm     map[uint32]*assembly
	cids    map[uint32]bool
	nextCID uint32
	busy    bool
	busyCID uint32
	cancel  chan struct{}
}

// Open returns a new handle.
func (k *Key) Open() (*Handle, error) {
	if k.cfg.OpenError != nil {
		return nil, k.cfg.OpenError
	}
	k.mu.Lock()
	k.opens++
	k.mu.Unlock()
	return &Handle{k: k, out: make(chan []byte, 512), closed: make(chan struct{}), asm: map[uint32]*assembly{},
		cids: map[uint32]bool{}, nextCID: 0x10000000}, nil
}

// Path returns the fake device path.
func (h *Handle) Path() string { return "/dev/softauthn/" + h.k.cfg.Name }

// Close stops all work of the handle.
func (h *Handle) Close() error {
	first := false
	h.once.Do(func() {
		first = true
		close(h.closed)
	})
	h.wg.Wait()
	if first {
		h.k.mu.Lock()
		h.k.closes++
		h.k.mu.Unlock()
	}
	return nil
}

// ReadReport returns the next report of the key.
func (h *Handle) ReadReport(ctx context.Context) ([]byte, error) {
	select {
	case p := <-h.out:
		return p, nil
	case <-h.closed:
		return nil, io.EOF
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// WriteReport accepts one HID report of 64 bytes, with or without a leading report id 0.
func (h *Handle) WriteReport(p []byte) error {
	select {
	case <-h.closed:
		return io.ErrClosedPipe
	default:
	}
	if len(p) == reportSize+1 && p[0] == 0 {
		p = p[1:]
	}
	if len(p) != reportSize {
		return fmt.Errorf("softauthn: report of %d bytes", len(p))
	}
	cid := binary.BigEndian.Uint32(p[:4])
	h.mu.Lock()
	defer h.mu.Unlock()
	if p[4]&0x80 != 0 {
		cmd := p[4] & 0x7f
		n := int(p[5])<<8 | int(p[6])
		if cmd == cmdCancel {
			h.cancelOp(cid)
			return nil
		}
		a := &assembly{cmd: cmd, want: n, seq: 0xff}
		a.data = append(a.data, p[7:min(len(p), 7+n)]...)
		h.asm[cid] = a
	} else {
		a := h.asm[cid]
		if a == nil {
			return nil
		}
		if p[4] != a.seq+1 {
			delete(h.asm, cid)
			h.errorLocked(cid, errInvalidSeq)
			return nil
		}
		a.seq = p[4]
		rest := a.want - len(a.data)
		a.data = append(a.data, p[5:min(len(p), 5+rest)]...)
	}
	a := h.asm[cid]
	if len(a.data) < a.want {
		return nil
	}
	delete(h.asm, cid)
	h.dispatchLocked(cid, a.cmd, a.data)
	return nil
}

func (h *Handle) cancelOp(cid uint32) {
	h.k.mu.Lock()
	h.k.cancels++
	h.k.mu.Unlock()
	if h.busy && h.busyCID == cid && h.cancel != nil {
		close(h.cancel)
		h.cancel = nil
	}
}

func (h *Handle) errorLocked(cid uint32, code byte) { h.sendAsync(cid, cmdError, []byte{code}) }

func (h *Handle) dispatchLocked(cid uint32, cmd byte, data []byte) {
	switch cmd {
	case cmdInit:
		if len(data) != 8 {
			h.errorLocked(cid, errInvalidLen)
			return
		}
		nc := cid
		if cid == broadcast {
			h.nextCID++
			nc = h.nextCID
		}
		h.cids[nc] = true
		caps := byte(0x04)
		if h.k.cfg.U2FOnly {
			caps = 0
		}
		resp := append([]byte(nil), data...)
		resp = binary.BigEndian.AppendUint32(resp, nc)
		resp = append(resp, 2, 1, 0, 0, caps)
		h.sendAsync(cid, cmdInit, resp)
	case cmdPing:
		h.sendAsync(cid, cmdPing, data)
	case cmdCBOR, cmdMsg:
		if !h.cids[cid] {
			h.errorLocked(cid, errBadChannel)
			return
		}
		if h.busy {
			h.errorLocked(cid, errBusy)
			return
		}
		if cmd == cmdCBOR && h.k.cfg.U2FOnly {
			h.errorLocked(cid, errInvalidCmd)
			return
		}
		h.busy, h.busyCID, h.cancel = true, cid, make(chan struct{})
		cancel := h.cancel
		h.wg.Add(1)
		go func() {
			defer h.wg.Done()
			var resp []byte
			if cmd == cmdCBOR {
				resp = h.runCBOR(data, cancel)
			} else {
				resp = h.runMsg(data)
			}
			h.mu.Lock()
			h.busy = false
			h.mu.Unlock()
			if resp != nil && !h.k.cfg.Fault.NoAnswer {
				h.send(cid, cmd, resp)
			}
		}()
	default:
		h.errorLocked(cid, errInvalidCmd)
	}
}

// sendAsync queues a message without blocking the caller on the packet delay.
func (h *Handle) sendAsync(cid uint32, cmd byte, data []byte) {
	for _, p := range packets(h.outCID(cid), cmd, data) {
		select {
		case h.out <- p:
		case <-h.closed:
		}
	}
}

func (h *Handle) outCID(cid uint32) uint32 {
	if h.k.cfg.Fault.WrongCID {
		return cid ^ 0x100
	}
	return cid
}

func (h *Handle) send(cid uint32, cmd byte, data []byte) {
	for _, p := range packets(h.outCID(cid), cmd, data) {
		if d := h.k.cfg.Fault.PacketDelay; d > 0 {
			select {
			case <-time.After(d):
			case <-h.closed:
				return
			}
		}
		select {
		case h.out <- p:
		case <-h.closed:
			return
		}
	}
}

func packets(cid uint32, cmd byte, data []byte) [][]byte {
	var out [][]byte
	p := make([]byte, reportSize)
	binary.BigEndian.PutUint32(p, cid)
	p[4] = cmd | 0x80
	p[5], p[6] = byte(len(data)>>8), byte(len(data))
	n := copy(p[7:], data)
	out = append(out, p)
	for seq := byte(0); n < len(data); seq++ {
		p = make([]byte, reportSize)
		binary.BigEndian.PutUint32(p, cid)
		p[4] = seq
		n += copy(p[5:], data[n:])
		out = append(out, p)
	}
	return out
}

// waitTouch blocks until the simulated touch, a cancel or the close of the handle. It sends keepalives with
// status 2 (waiting for user presence).
func (h *Handle) waitTouch(cancel <-chan struct{}) error {
	cfg := h.k.cfg
	var touch <-chan time.Time
	if !cfg.NeverTouch {
		t := time.NewTimer(cfg.TouchDelay)
		defer t.Stop()
		touch = t.C
	}
	tick := time.NewTicker(cfg.KeepaliveInterval)
	defer tick.Stop()
	poll := time.NewTicker(2 * time.Millisecond)
	defer poll.Stop()
	h.mu.Lock()
	cid := h.busyCID
	h.mu.Unlock()
	if cfg.NeverTouch || cfg.TouchDelay > 0 {
		h.send(cid, cmdKeepalive, []byte{2})
	}
	for {
		select {
		case <-touch:
			return nil
		case <-poll.C:
			if h.k.takePress() {
				return nil
			}
		case <-tick.C:
			h.send(cid, cmdKeepalive, []byte{2})
		case <-cancel:
			return errCancelled
		case <-h.closed:
			return io.EOF
		}
	}
}
