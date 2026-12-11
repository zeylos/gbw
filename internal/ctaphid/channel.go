package ctaphid

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"sync"
	"time"
)

// Framing constants of CTAPHID.
const (
	MaxMessageSize = 7609 // 57 + 128*59
	initData       = ReportSize - 7
	contData       = ReportSize - 5
	broadcastCID   = 0xFFFFFFFF
	maxNonceMiss   = 4
	initRespLen    = 17
)

// Commands.
const (
	cmdMsg       = 0x03
	cmdInit      = 0x06
	cmdCBOR      = 0x10
	cmdCancel    = 0x11
	cmdKeepalive = 0x3B
	cmdError     = 0x3F
)

// Capability flags from INIT.
const (
	capWink = 0x01
	capCBOR = 0x04
	capNMsg = 0x08
)

// Keepalive status values.
const (
	KeepaliveProcessing = 1
	KeepaliveUPNeeded   = 2
)

// Timing values; tests shorten them.
var (
	packetTimeout = 2 * time.Second
	initTimeout   = 3 * time.Second
	cancelDrain   = 500 * time.Millisecond
	busyBackoff   = 100 * time.Millisecond
	busyRetries   = 5
	// A flood of packets for other channels is an error; the rate of a busy second client is not.
	foreignPerSecond = 2000
)

// Channel is an initialised CTAPHID channel on a device.
type Channel struct {
	dev   Device
	cid   uint32
	proto byte
	major byte
	minor byte
	build byte
	caps  byte

	txMu    sync.Mutex // one transaction at a time
	writeMu sync.Mutex // Cancel can run during a transaction
}

// Open allocates a channel with CTAPHID_INIT on the broadcast channel.
func Open(ctx context.Context, d Device) (*Channel, error) {
	ctx, cancel := context.WithTimeout(ctx, initTimeout)
	defer cancel()
	c := &Channel{dev: d}
	nonce := make([]byte, 8)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	if err := c.writeMessage(ctx, broadcastCID, cmdInit, nonce); err != nil {
		return nil, err
	}
	for miss := 0; ; {
		resp, err := c.readMessage(ctx, broadcastCID, cmdInit, initRespLen, nil)
		if err != nil {
			return nil, err
		}
		if len(resp) != initRespLen {
			return nil, protocolErr("INIT response has %d bytes", len(resp))
		}
		if !bytes.Equal(resp[:8], nonce) {
			if miss++; miss >= maxNonceMiss {
				return nil, ErrNonceMismatch
			}
			continue
		}
		c.cid = binary.BigEndian.Uint32(resp[8:12])
		if c.cid == 0 || c.cid == broadcastCID {
			return nil, protocolErr("device assigned reserved channel id")
		}
		c.proto, c.major, c.minor, c.build, c.caps = resp[12], resp[13], resp[14], resp[15], resp[16]
		return c, nil
	}
}

// SupportsCBOR reports whether the device has CTAP2.
func (c *Channel) SupportsCBOR() bool { return c.caps&capCBOR != 0 }

// SupportsMsg reports whether the device has CTAPHID_MSG (U2F).
func (c *Channel) SupportsMsg() bool { return c.caps&capNMsg == 0 }

// ProtocolVersion returns the CTAPHID protocol version of the device.
func (c *Channel) ProtocolVersion() byte { return c.proto }

// Path returns the path of the underlying device.
func (c *Channel) Path() string { return c.dev.Path() }

// Close closes the device.
func (c *Channel) Close() error { return c.dev.Close() }

// Cancel sends CTAPHID_CANCEL. The device sends no direct answer.
func (c *Channel) Cancel() error {
	return c.writeMessage(context.Background(), c.cid, cmdCancel, nil)
}

// CBOR runs a CTAPHID_CBOR transaction. onKeepalive can be nil. When ctx ends, the channel sends
// CTAPHID_CANCEL, drains the answer for a short time, and returns the error of ctx.
func (c *Channel) CBOR(ctx context.Context, payload []byte, onKeepalive func(status byte)) ([]byte, error) {
	if !c.SupportsCBOR() {
		return nil, ErrNotSupported
	}
	return c.transact(ctx, cmdCBOR, payload, onKeepalive)
}

// Msg runs a CTAPHID_MSG transaction (U2F). The reply has the status word at its end.
func (c *Channel) Msg(ctx context.Context, apdu []byte) ([]byte, error) {
	if !c.SupportsMsg() {
		return nil, ErrNotSupported
	}
	return c.transact(ctx, cmdMsg, apdu, nil)
}

func (c *Channel) transact(ctx context.Context, cmd byte, payload []byte, ka func(byte)) ([]byte, error) {
	if len(payload) > MaxMessageSize {
		return nil, ErrMessageTooLarge
	}
	c.txMu.Lock()
	defer c.txMu.Unlock()
	for attempt := 0; ; attempt++ {
		if err := c.writeMessage(ctx, c.cid, cmd, payload); err != nil {
			return nil, c.afterError(ctx, cmd, err, false)
		}
		resp, err := c.readMessage(ctx, c.cid, cmd, MaxMessageSize, ka)
		if err == nil {
			return resp, nil
		}
		if errors.Is(err, ErrChannelBusy) && attempt < busyRetries && ctx.Err() == nil {
			t := time.NewTimer(busyBackoff << attempt)
			select {
			case <-ctx.Done():
				t.Stop()
			case <-t.C:
			}
			continue
		}
		return nil, c.afterError(ctx, cmd, err, true)
	}
}

func (c *Channel) afterError(ctx context.Context, cmd byte, err error, sent bool) error {
	cerr := ctx.Err()
	if cerr == nil {
		return err
	}
	if cmd == cmdCBOR && sent {
		// After a deadline the caller drops the device: no wait for the answer, so the deadline holds.
		c.cancelAndDrain(ctx, errors.Is(cerr, context.Canceled))
	}
	return cerr
}

func (c *Channel) cancelAndDrain(ctx context.Context, drain bool) {
	dctx, stop := context.WithTimeout(context.WithoutCancel(ctx), cancelDrain)
	defer stop()
	if c.writeMessage(dctx, c.cid, cmdCancel, nil) != nil || !drain {
		return
	}
	// The device answers with KEEPALIVE or CBOR status 0x2D, or with its normal answer; any message ends the drain.
	_, _ = c.readMessage(dctx, c.cid, cmdCBOR, MaxMessageSize, nil)
}

func (c *Channel) writeMessage(ctx context.Context, cid uint32, cmd byte, data []byte) error {
	if len(data) > MaxMessageSize {
		return ErrMessageTooLarge
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	pkt := make([]byte, ReportSize)
	binary.BigEndian.PutUint32(pkt, cid)
	pkt[4] = cmd | 0x80
	binary.BigEndian.PutUint16(pkt[5:], uint16(len(data)))
	n := copy(pkt[7:], data)
	data = data[n:]
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.dev.WriteReport(pkt); err != nil {
		return err
	}
	for seq := byte(0); len(data) > 0; seq++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		clear(pkt[4:])
		pkt[4] = seq
		n := copy(pkt[5:], data)
		data = data[n:]
		if err := c.dev.WriteReport(pkt); err != nil {
			return err
		}
	}
	return nil
}

func (c *Channel) readReport(ctx context.Context, timeout time.Duration) ([]byte, error) {
	rctx := ctx
	if timeout > 0 {
		var stop context.CancelFunc
		rctx, stop = context.WithTimeout(ctx, timeout)
		defer stop()
	}
	r, err := c.dev.ReadReport(rctx)
	if err != nil {
		if ctx.Err() == nil && rctx.Err() != nil {
			return nil, ErrTimeout
		}
		return nil, err
	}
	if len(r) != ReportSize {
		return nil, protocolErr("report has %d bytes", len(r))
	}
	return r, nil
}

// readMessage reads one message for cid. KEEPALIVE packets go to ka; ERROR packets become *Error.
func (c *Channel) readMessage(ctx context.Context, cid uint32, want byte, maxLen int, ka func(byte)) ([]byte, error) {
	if maxLen > MaxMessageSize {
		maxLen = MaxMessageSize
	}
	var (
		foreign   int
		foreignAt time.Time
	)
	var (
		buf     []byte
		total   int
		seq     byte
		started bool
	)
	for {
		timeout := time.Duration(0)
		if started {
			timeout = packetTimeout
		}
		r, err := c.readReport(ctx, timeout)
		if err != nil {
			return nil, err
		}
		if binary.BigEndian.Uint32(r) != cid {
			// Another client on the same key can keep a long transaction busy: only the rate counts.
			if now := time.Now(); now.Sub(foreignAt) >= time.Second {
				foreignAt, foreign = now, 0
			}
			if foreign++; foreign > foreignPerSecond {
				return nil, protocolErr("flood of packets for other channels")
			}
			continue
		}
		if r[4]&0x80 == 0 {
			if !started {
				return nil, protocolErr("continuation packet without initialisation packet")
			}
			if r[4] != seq {
				return nil, protocolErr("sequence %d, want %d", r[4], seq)
			}
			seq++
			buf = append(buf, r[5:5+min(contData, total-len(buf))]...)
		} else {
			if started {
				return nil, protocolErr("initialisation packet inside a message")
			}
			cmd := r[4] & 0x7F
			bcnt := int(binary.BigEndian.Uint16(r[5:]))
			switch cmd {
			case cmdKeepalive:
				if bcnt != 1 {
					return nil, protocolErr("keepalive length %d", bcnt)
				}
				if ka != nil {
					ka(r[7])
				}
				continue
			case cmdError:
				if bcnt != 1 {
					return nil, protocolErr("error packet length %d", bcnt)
				}
				return nil, &Error{Code: r[7]}
			case want:
			default:
				return nil, protocolErr("unexpected command 0x%02x", cmd)
			}
			if bcnt > maxLen {
				return nil, protocolErr("message length %d above limit %d", bcnt, maxLen)
			}
			started, total = true, bcnt
			buf = make([]byte, 0, bcnt)
			buf = append(buf, r[7:7+min(initData, bcnt)]...)
		}
		if len(buf) >= total {
			return buf, nil
		}
	}
}
