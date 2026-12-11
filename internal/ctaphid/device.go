// Package ctaphid implements the CTAPHID transport of FIDO authenticators over raw USB HID reports.
// It parses bytes from a device that can be buggy or hostile: every length is checked before use.
package ctaphid

import (
	"context"
	"errors"
	"fmt"
)

// ReportSize is the size of one CTAPHID report.
const ReportSize = 64

// Device is one raw HID device (report level). Reports are 64 bytes; WriteReport takes the 64-byte
// payload without a report id.
type Device interface {
	WriteReport(p []byte) error
	// ReadReport returns one input report. It returns when ctx ends.
	ReadReport(ctx context.Context) ([]byte, error)
	Close() error
	Path() string
}

// Enumerator lists FIDO devices.
type Enumerator interface {
	Devices() ([]DeviceInfo, error)
}

// DeviceInfo describes one FIDO device. Open opens it for use.
type DeviceInfo struct {
	Path, Name          string
	VendorID, ProductID uint16
	Open                func() (Device, error)
}

// ErrPermission is returned when the system denies access to a device node. The caller can tell the
// user to install a udev rule.
type ErrPermission struct {
	Path string
	Err  error
}

func (e *ErrPermission) Error() string {
	return fmt.Sprintf("permission denied for FIDO device %s", e.Path)
}

func (e *ErrPermission) Unwrap() error { return e.Err }

var (
	// ErrProtocol is the base of every framing or protocol violation by the device.
	ErrProtocol = errors.New("ctaphid: protocol error")
	// ErrTimeout means the device did not send a packet in time.
	ErrTimeout = errors.New("ctaphid: device timeout")
	// ErrNotSupported means the device lacks the capability of the command.
	ErrNotSupported = errors.New("ctaphid: command not supported by device")
	// ErrMessageTooLarge means a message is longer than MaxMessageSize.
	ErrMessageTooLarge = errors.New("ctaphid: message too large")
	// ErrNonceMismatch means the INIT response did not echo the nonce.
	ErrNonceMismatch = errors.New("ctaphid: INIT nonce mismatch")
)

// Error codes of CTAPHID_ERROR.
const (
	CodeInvalidCmd     = 0x01
	CodeInvalidPar     = 0x02
	CodeInvalidLen     = 0x03
	CodeInvalidSeq     = 0x04
	CodeMsgTimeout     = 0x05
	CodeChannelBusy    = 0x06
	CodeLockRequired   = 0x0A
	CodeInvalidChannel = 0x0B
	CodeOther          = 0x7F
)

// Error is a CTAPHID_ERROR packet from the device.
type Error struct{ Code byte }

// ErrChannelBusy matches an Error with code CodeChannelBusy under errors.Is.
var ErrChannelBusy = &Error{Code: CodeChannelBusy}

func (e *Error) Error() string {
	names := map[byte]string{
		CodeInvalidCmd: "invalid command", CodeInvalidPar: "invalid parameter", CodeInvalidLen: "invalid length",
		CodeInvalidSeq: "invalid sequence", CodeMsgTimeout: "message timeout", CodeChannelBusy: "channel busy",
		CodeLockRequired: "lock required", CodeInvalidChannel: "invalid channel", CodeOther: "unspecified error",
	}
	if n, ok := names[e.Code]; ok {
		return fmt.Sprintf("ctaphid: device error: %s (0x%02x)", n, e.Code)
	}
	return fmt.Sprintf("ctaphid: device error 0x%02x", e.Code)
}

func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Code == e.Code
}

func protocolErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrProtocol, fmt.Sprintf(format, a...))
}
