// Package ctap implements the part of CTAP 2.1 that gbw needs: authenticatorGetInfo,
// authenticatorGetAssertion, the client PIN protocols 1 and 2, and the hmac-secret extension.
package ctap

import (
	"errors"
	"fmt"
)

// Typed errors for status codes. A *StatusError unwraps to these.
var (
	ErrNoCredentials            = errors.New("ctap: no matching credential on the device")
	ErrUserVerificationRequired = errors.New("ctap: the device requires a PIN or user verification")
	ErrActionTimeout            = errors.New("ctap: the device timed out while it waited for the user")
	ErrCancelled                = errors.New("ctap: the operation was cancelled")
	ErrRequestTooLarge          = errors.New("ctap: the request is too large for the device")
	ErrMalformedResponse        = errors.New("ctap: malformed response from the device")
	ErrUnsupportedOption        = errors.New("ctap: the device does not support the option")
	ErrRequestRejected          = errors.New("ctap: the device rejected the length or a parameter of the request")

	ErrNotAllowed             = errors.New("ctap: the device does not allow this operation")
	ErrPINInvalid             = errors.New("ctap: the PIN is wrong")
	ErrPINBlocked             = errors.New("ctap: the PIN is blocked; the key needs a reset")
	ErrPINAuthInvalid         = errors.New("ctap: the device rejected the PIN authentication")
	ErrPINAuthBlocked         = errors.New("ctap: PIN authentication is blocked; remove the key and insert it again")
	ErrPINNotSet              = errors.New("ctap: the device has no PIN")
	ErrPINRequired            = errors.New("ctap: the device requires a PIN token")
	ErrPINPolicyViolation     = errors.New("ctap: the PIN does not meet the policy of the device")
	ErrPINTokenExpired        = errors.New("ctap: the PIN token of the device expired")
	ErrUserPresenceRequired   = errors.New("ctap: the device needs a touch for this operation")
	ErrUnauthorizedPermission = errors.New("ctap: the PIN token has not the permission for this operation")
)

// Status codes of the device.
const (
	StatusOK                     = 0x00
	StatusInvalidCommand         = 0x01
	StatusInvalidParameter       = 0x02
	StatusInvalidLength          = 0x03
	StatusInvalidCBOR            = 0x12
	StatusMissingParameter       = 0x14
	StatusLimitExceeded          = 0x15
	StatusUserActionTimeout      = 0x2F
	StatusPINTokenExpired        = 0x38
	StatusUserPresenceRequired   = 0x3B
	StatusRequestTooLarge        = 0x39
	StatusUnsupportedOption      = 0x2B
	StatusInvalidOption          = 0x2C
	StatusKeepaliveCancel        = 0x2D
	StatusNoCredentials          = 0x2E
	StatusOperationDenied        = 0x27
	StatusPINInvalid             = 0x31
	StatusPINBlocked             = 0x32
	StatusPINAuthInvalid         = 0x33
	StatusPINAuthBlocked         = 0x34
	StatusPINNotSet              = 0x35
	StatusPINRequired            = 0x36
	StatusActionTimeout          = 0x3A
	StatusUVBlocked              = 0x3C
	StatusUVInvalid              = 0x3F
	StatusNotAllowed             = 0x30
	StatusPINPolicyViolation     = 0x37
	StatusUnauthorizedPermission = 0x40

	// Deprecated: 0x30 is CTAP2_ERR_NOT_ALLOWED. Use StatusNotAllowed.
	StatusUnauthorizedAccess = StatusNotAllowed
)

// StatusError is a non-zero CTAP status byte.
type StatusError struct{ Code byte }

func (e *StatusError) Error() string { return fmt.Sprintf("ctap: device status 0x%02x", e.Code) }

func (e *StatusError) Unwrap() []error {
	var out []error
	if specific := specificError(e.Code); specific != nil {
		out = append(out, specific)
	}
	if impliesUserVerification(e.Code) {
		out = append(out, ErrUserVerificationRequired)
	}
	return out
}

func impliesUserVerification(code byte) bool {
	switch code {
	case StatusOperationDenied, StatusPINInvalid, StatusPINBlocked, StatusPINAuthInvalid, StatusPINAuthBlocked,
		StatusPINNotSet, StatusPINRequired, StatusUVBlocked, StatusUVInvalid:
		return true
	}
	return false
}

func specificError(code byte) error {
	switch code {
	case StatusNoCredentials:
		return ErrNoCredentials
	case StatusActionTimeout, StatusUserActionTimeout:
		return ErrActionTimeout
	case StatusKeepaliveCancel:
		return ErrCancelled
	case StatusRequestTooLarge, StatusLimitExceeded:
		return ErrRequestTooLarge
	case StatusInvalidParameter, StatusInvalidLength:
		return ErrRequestRejected
	case StatusUnsupportedOption, StatusInvalidOption:
		return ErrUnsupportedOption
	case StatusNotAllowed:
		return ErrNotAllowed
	case StatusPINInvalid:
		return ErrPINInvalid
	case StatusPINBlocked:
		return ErrPINBlocked
	case StatusPINAuthInvalid:
		return ErrPINAuthInvalid
	case StatusPINAuthBlocked:
		return ErrPINAuthBlocked
	case StatusPINNotSet:
		return ErrPINNotSet
	case StatusPINRequired:
		return ErrPINRequired
	case StatusPINPolicyViolation:
		return ErrPINPolicyViolation
	case StatusPINTokenExpired:
		return ErrPINTokenExpired
	case StatusUserPresenceRequired:
		return ErrUserPresenceRequired
	case StatusUnauthorizedPermission:
		return ErrUnauthorizedPermission
	}
	return nil
}

func malformed(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformedResponse, fmt.Sprintf(format, a...))
}
