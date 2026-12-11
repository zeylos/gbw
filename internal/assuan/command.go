package assuan

import (
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

// ErrBadCommand means that a command name does not match ^[A-Z_]+$.
var ErrBadCommand = errors.New("assuan: invalid command name")

// ErrLineTooLong means that a line is longer than the Assuan limit.
var ErrLineTooLong = errors.New("assuan: line too long")

const ellipsis = "..."

func escapedLen(b byte) int {
	if needsEscape(b) {
		return 3
	}
	return 1
}

func validName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		if c := name[i]; (c < 'A' || c > 'Z') && c != '_' {
			return false
		}
	}
	return true
}

// WriteCommand writes "NAME escaped-arg" and LF to w in one Write call.
//
// When the line would be longer than MaxLine bytes, WriteCommand cuts arg at a rune boundary and appends "...".
// It never cuts inside a %XX sequence, because it cuts the text before it escapes the text.
func WriteCommand(w io.Writer, name, arg string) error {
	if !validName(name) {
		return ErrBadCommand
	}
	if arg == "" {
		if len(name)+1 > MaxLine {
			return ErrLineTooLong
		}
		return write(w, name+"\n")
	}
	budget := MaxLine - len(name) - 2
	total := 0
	for i := 0; i < len(arg); i++ {
		total += escapedLen(arg[i])
	}
	if total > budget {
		if budget < len(ellipsis) {
			return ErrLineTooLong
		}
		budget -= len(ellipsis)
		used, cut := 0, 0
		for cut < len(arg) {
			_, size := utf8.DecodeRuneInString(arg[cut:])
			n := 0
			for i := cut; i < cut+size; i++ {
				n += escapedLen(arg[i])
			}
			if used+n > budget {
				break
			}
			used += n
			cut += size
		}
		arg = arg[:cut] + ellipsis
	}
	return write(w, name+" "+Escape(arg)+"\n")
}

func write(w io.Writer, line string) error {
	if len(line) > MaxLine {
		return fmt.Errorf("%w: %d bytes", ErrLineTooLong, len(line))
	}
	_, err := io.WriteString(w, line)
	return err
}
