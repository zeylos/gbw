package cli

import (
	"errors"
	"fmt"
	"strings"
	"syscall"
)

// usageError is a command line error. Execute ends with exit code 2, as clap does.
type usageError struct {
	msg string
	// showHelp prints the help text of the command and not only the usage line.
	showHelp bool
}

func (e *usageError) Error() string { return e.msg }

// UsageErrorf returns an error that Execute reports with exit code 2.
func UsageErrorf(format string, args ...any) error {
	return &usageError{msg: fmt.Sprintf(format, args...)}
}

// runtimeError is the error of a command that ran. Execute prints it as `gbw <subcommand>: <chain>`.
type runtimeError struct {
	sub string
	err error
}

func (e *runtimeError) Error() string { return e.sub + ": " + e.err.Error() }
func (e *runtimeError) Unwrap() error { return e.err }

// rustIOText formats an I/O error as Rust does ("No such file or directory (os error 2)"),
// so that the messages agree with rbw.
func rustIOText(err error) string {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return err.Error()
	}
	s := errno.Error()
	if s != "" {
		s = strings.ToUpper(s[:1]) + s[1:]
	}
	return fmt.Sprintf("%s (os error %d)", s, int(errno))
}

var syscallENOENT error = syscall.ENOENT
