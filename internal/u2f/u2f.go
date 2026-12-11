// Package u2f implements U2F_AUTHENTICATE over CTAPHID_MSG for authenticators with old registrations.
package u2f

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/zeylos/gbw/internal/ctaphid"
)

const (
	insAuthenticate = 0x02
	insVersion      = 0x03
	p1CheckOnly     = 0x07
	p1Enforce       = 0x03

	maxKeyHandle = 255
	maxSignature = 256
	minSignature = 1
	defaultPoll  = 200 * time.Millisecond
	swOK         = 0x9000
	swConditions = 0x6985
	swWrongData  = 0x6A80
)

var (
	// ErrUserPresenceRequired is status word 0x6985: the device waits for a touch.
	ErrUserPresenceRequired = errors.New("u2f: user presence required")
	// ErrWrongData is status word 0x6A80: the device does not know the key handle.
	ErrWrongData = errors.New("u2f: key handle not known to the device")
	// ErrKeyHandle means the key handle length is outside 1..255.
	ErrKeyHandle = errors.New("u2f: invalid key handle length")
	// ErrMalformedResponse means the device sent a response with a wrong layout.
	ErrMalformedResponse = errors.New("u2f: malformed response from the device")
)

// StatusWordError is any other status word than 0x9000.
type StatusWordError struct{ SW uint16 }

func (e *StatusWordError) Error() string { return fmt.Sprintf("u2f: device status word 0x%04x", e.SW) }

func (e *StatusWordError) Unwrap() error {
	switch e.SW {
	case swConditions:
		return ErrUserPresenceRequired
	case swWrongData:
		return ErrWrongData
	}
	return nil
}

// AuthenticateRequest holds the parameters of U2F_AUTHENTICATE.
type AuthenticateRequest struct {
	ApplicationHash, ChallengeHash [32]byte
	KeyHandle                      []byte
}

// BuildAuthenticateAPDU returns the extended-length APDU of U2F_AUTHENTICATE.
func BuildAuthenticateAPDU(p1 byte, req AuthenticateRequest) ([]byte, error) {
	if len(req.KeyHandle) == 0 || len(req.KeyHandle) > maxKeyHandle {
		return nil, ErrKeyHandle
	}
	lc := 32 + 32 + 1 + len(req.KeyHandle)
	b := make([]byte, 0, 7+lc+2)
	b = append(b, 0x00, insAuthenticate, p1, 0x00, 0x00, byte(lc>>8), byte(lc))
	b = append(b, req.ChallengeHash[:]...)
	b = append(b, req.ApplicationHash[:]...)
	b = append(b, byte(len(req.KeyHandle)))
	b = append(b, req.KeyHandle...)
	return append(b, 0x00, 0x00), nil
}

func exchange(ctx context.Context, ch *ctaphid.Channel, apdu []byte) (body []byte, sw uint16, err error) {
	resp, err := ch.Msg(ctx, apdu)
	if err != nil {
		return nil, 0, err
	}
	if len(resp) < 2 {
		return nil, 0, fmt.Errorf("%w: %d bytes", ErrMalformedResponse, len(resp))
	}
	n := len(resp) - 2
	return resp[:n], binary.BigEndian.Uint16(resp[n:]), nil
}

// Version sends U2F_VERSION and returns the string, which is "U2F_V2" for a conforming device.
func Version(ctx context.Context, ch *ctaphid.Channel) (string, error) {
	body, sw, err := exchange(ctx, ch, []byte{0x00, insVersion, 0x00, 0x00, 0x00, 0x00, 0x00})
	if err != nil {
		return "", err
	}
	if sw != swOK {
		return "", &StatusWordError{SW: sw}
	}
	if len(body) > 32 {
		return "", ErrMalformedResponse
	}
	return string(body), nil
}

// CheckOnly asks whether the device knows the key handle. It needs no touch.
func CheckOnly(ctx context.Context, ch *ctaphid.Channel, req AuthenticateRequest) (known bool, err error) {
	apdu, err := BuildAuthenticateAPDU(p1CheckOnly, req)
	if err != nil {
		return false, err
	}
	_, sw, err := exchange(ctx, ch, apdu)
	if err != nil {
		return false, err
	}
	switch sw {
	case swConditions, swOK:
		return true, nil
	case swWrongData:
		return false, nil
	}
	return false, &StatusWordError{SW: sw}
}

// Authenticate signs the challenge. It repeats the request every poll (200 ms when poll is not
// positive) while the device answers that it needs a touch, until ctx ends.
func Authenticate(ctx context.Context, ch *ctaphid.Channel, req AuthenticateRequest, poll time.Duration) (userPresence byte, counter uint32, signature []byte, err error) {
	if poll <= 0 {
		poll = defaultPoll
	}
	apdu, err := BuildAuthenticateAPDU(p1Enforce, req)
	if err != nil {
		return 0, 0, nil, err
	}
	for {
		body, sw, err := exchange(ctx, ch, apdu)
		if err != nil {
			return 0, 0, nil, err
		}
		switch sw {
		case swOK:
			return parseResponse(body)
		case swConditions:
			t := time.NewTimer(poll)
			select {
			case <-ctx.Done():
				t.Stop()
				return 0, 0, nil, ctx.Err()
			case <-t.C:
			}
		default:
			return 0, 0, nil, &StatusWordError{SW: sw}
		}
	}
}

// ParseResponse parses the body of a successful response: user presence, counter, signature.
func parseResponse(body []byte) (byte, uint32, []byte, error) {
	if len(body) < 5+minSignature || len(body) > 5+maxSignature {
		return 0, 0, nil, fmt.Errorf("%w: %d bytes", ErrMalformedResponse, len(body))
	}
	return body[0], binary.BigEndian.Uint32(body[1:5]), append([]byte(nil), body[5:]...), nil
}

// ParseResponse parses a full response with its status word.
func ParseResponse(resp []byte) (userPresence byte, counter uint32, signature []byte, err error) {
	if len(resp) < 2 {
		return 0, 0, nil, fmt.Errorf("%w: %d bytes", ErrMalformedResponse, len(resp))
	}
	n := len(resp) - 2
	if sw := binary.BigEndian.Uint16(resp[n:]); sw != swOK {
		return 0, 0, nil, &StatusWordError{SW: sw}
	}
	return parseResponse(resp[:n])
}
