// Package pinentry asks the user for a secret through an external pinentry program (Assuan protocol).
package pinentry

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/zeylos/gbw/internal/assuan"
	"github.com/zeylos/gbw/internal/locked"
)

// CodeCancelled is the Assuan error code of a cancelled dialogue (GPG_ERR_CANCELED from the pinentry source).
const CodeCancelled = 83886179

// CodeNotConfirmed is the Assuan error code of a CONFIRM that the user did not confirm.
const CodeNotConfirmed = 83886194

const maxValueLen = 4096

// LocaleKey is the Env entry that holds the LC_CTYPE locale name of the client. The package sends it as
// OPTION lc-ctype and never puts it in the environment of the program.
const LocaleKey = "GBW_LC_CTYPE"

const maxLocaleLen = 64

var (
	// ErrCancelled means that the user cancelled the dialogue.
	ErrCancelled = errors.New("pinentry cancelled")
	// ErrEmpty means that the user sent an empty secret. The caller must treat it as a wrong password.
	ErrEmpty = assuan.ErrEmpty
	// ErrExited means that the pinentry program ended before it finished the dialogue.
	ErrExited = errors.New("pinentry exited before the end of the dialogue")
	// ErrInquire means that the pinentry program asked for data (INQUIRE). gbw cancels the dialogue.
	ErrInquire = errors.New("pinentry sent an unexpected INQUIRE")
	// ErrUnexpected means that the pinentry program sent a reply that does not fit the step.
	ErrUnexpected = errors.New("pinentry sent an unexpected reply")
	// ErrInvalidRequest means that a value of the request is not safe to pass to the pinentry program.
	ErrInvalidRequest = errors.New("pinentry request refused")
)

// Error is an error reply of the pinentry program. Text is safe to show.
type Error struct {
	Code uint
	Text string
}

func (e *Error) Error() string {
	if e.Text == "" {
		return fmt.Sprintf("pinentry error (code %d)", e.Code)
	}
	return fmt.Sprintf("pinentry error: %s", e.Text)
}

// EnvWhitelist lists the client variables that the agent passes to the pinentry program.
var EnvWhitelist = []string{
	"TERM", "DISPLAY", "XAUTHORITY", "XMODIFIERS", "WAYLAND_DISPLAY", "XDG_SESSION_TYPE", "QT_QPA_PLATFORM",
	"GTK_IM_MODULE", "DBUS_SESSION_BUS_ADDRESS", "QT_IM_MODULE", "PINENTRY_USER_DATA", "PINENTRY_GEOM_HINT",
}

// Request describes one dialogue. Every text field is untrusted: the package escapes it.
type Request struct {
	// Title defaults to "gbw".
	Title  string
	Prompt string
	Desc   string
	// OKText and CancelText set the button texts (SETOK, SETCANCEL) when they are not empty.
	OKText, CancelText string
	// Error is the error line of a retry. The package sends SETERROR only when Error is not empty.
	Error string
	// Grab is false for the flag --no-global-grab.
	Grab bool
	// TTY is the terminal of the client. It must be an absolute path under /dev/.
	TTY string
	// Env holds the client variables. The package ignores a name that is not in EnvWhitelist.
	Env map[string]string
}

// Runner shows pinentry dialogues.
type Runner interface {
	// GetPin asks for a secret. An empty secret gives ErrEmpty. The caller must Destroy the buffer.
	GetPin(ctx context.Context, req Request) (*locked.Buffer, error)
	// Confirm asks for a yes or no. A cancel or a "not confirmed" answer gives false and no error.
	Confirm(ctx context.Context, req Request) (bool, error)
	// ShowMessage shows a notice with an OK button and a Cancel button, and returns at once. dismiss ends the
	// dialogue and is safe to call again. cancelled closes when the user chooses Cancel (or closes the window).
	// OK, a failure of the program, and dismiss do not close it.
	ShowMessage(ctx context.Context, req Request) (dismiss func(), cancelled <-chan struct{}, err error)
}

func validValue(name, v string) error {
	if len(v) > maxValueLen {
		return fmt.Errorf("%w: %s is longer than %d bytes", ErrInvalidRequest, name, maxValueLen)
	}
	if strings.ContainsAny(v, "\x00\r\n") {
		return fmt.Errorf("%w: %s holds a NUL, CR or LF byte", ErrInvalidRequest, name)
	}
	return nil
}

// validLocale accepts 1 to 64 characters of [A-Za-z0-9_.@-].
func validLocale(v string) bool {
	if v == "" || len(v) > maxLocaleLen {
		return false
	}
	for i := range len(v) {
		c := v[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '.', c == '@', c == '-':
		default:
			return false
		}
	}
	return true
}

// utf8Locale reports whether the codeset of the locale name is UTF-8: the part after the first "." and before "@".
func utf8Locale(v string) bool {
	_, rest, ok := strings.Cut(v, ".")
	if !ok {
		return false
	}
	codeset, _, _ := strings.Cut(rest, "@")
	return strings.EqualFold(codeset, "UTF-8") || strings.EqualFold(codeset, "utf8")
}

func validTTY(tty string) error {
	if err := validValue("tty", tty); err != nil {
		return err
	}
	if !strings.HasPrefix(tty, "/dev/") || len(tty) == len("/dev/") || slices.Contains(strings.Split(tty, "/"), "..") {
		return fmt.Errorf("%w: tty must be an absolute path under /dev/ without \"..\"", ErrInvalidRequest)
	}
	return nil
}

// Validate checks the values that the package passes to the child process.
func (r Request) Validate() error {
	if r.TTY != "" {
		if err := validTTY(r.TTY); err != nil {
			return err
		}
	}
	for _, name := range EnvWhitelist {
		if v, ok := r.Env[name]; ok {
			if err := validValue(name, v); err != nil {
				return err
			}
		}
	}
	return nil
}

// childEnv returns base without the whitelisted names, then with the whitelisted client values.
func childEnv(base []string, client map[string]string) []string {
	out := make([]string, 0, len(base)+len(EnvWhitelist))
	for _, e := range base {
		if name, _, _ := strings.Cut(e, "="); !slices.Contains(EnvWhitelist, name) {
			out = append(out, e)
		}
	}
	for _, name := range EnvWhitelist {
		if v, ok := client[name]; ok {
			out = append(out, name+"="+v)
		}
	}
	return out
}

func (r Request) args() []string {
	args := []string{"--timeout", "0"}
	if r.TTY != "" {
		args = append(args, "--ttyname", r.TTY)
	}
	if d := r.Env["DISPLAY"]; d != "" {
		args = append(args, "--display", d)
	}
	if !r.Grab {
		args = append(args, "--no-global-grab")
	}
	return args
}
