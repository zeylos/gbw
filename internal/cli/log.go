package cli

import (
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/zeylos/gbw/internal/sanitize"
)

// Logger writes the log lines of rbw (`LEVEL: message`) to the stderr of a command.
type Logger struct {
	w     io.Writer
	width int
}

func newLogger(w io.Writer) *Logger {
	l := &Logger{w: w}
	if f, ok := w.(*os.File); ok {
		if ws, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ); err == nil && ws.Col > 1 {
			l.width = int(ws.Col) - 1
		}
	}
	return l
}

func (l *Logger) log(level, format string, args ...any) {
	line := level + ": " + fmt.Sprintf(format, escapeArgs(args)...)
	if l.width > 0 {
		line = fill(line, l.width)
	}
	fmt.Fprintln(l.w, line)
}

// escapeArgs escapes the text arguments: they can hold entry data with control characters.
func escapeArgs(args []any) []any {
	out := make([]any, len(args))
	for i, a := range args {
		switch v := a.(type) {
		case string:
			a = sanitize.Row(v)
		case error:
			a = sanitize.Row(v.Error())
		}
		out[i] = a
	}
	return out
}

// Error logs at level ERROR.
func (l *Logger) Error(format string, args ...any) { l.log("ERROR", format, args...) }

// Warn logs at level WARN.
func (l *Logger) Warn(format string, args ...any) { l.log("WARN", format, args...) }

// Info logs at level INFO.
func (l *Logger) Info(format string, args ...any) { l.log("INFO", format, args...) }

// fill wraps each line at a space, like textwrap::fill. A word that is longer than the width is split.
func fill(text string, width int) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		lines[i] = wrapLine(line, width)
	}
	return strings.Join(lines, "\n")
}

func wrapLine(line string, width int) string {
	if len([]rune(line)) <= width {
		return line
	}
	var out []string
	cur := ""
	for _, word := range strings.Fields(line) {
		for len([]rune(word)) > width {
			r := []rune(word)
			if cur != "" {
				out = append(out, cur)
				cur = ""
			}
			out = append(out, string(r[:width]))
			word = string(r[width:])
		}
		switch {
		case cur == "":
			cur = word
		case len([]rune(cur))+1+len([]rune(word)) <= width:
			cur += " " + word
		default:
			out = append(out, cur)
			cur = word
		}
	}
	if cur != "" || len(out) == 0 {
		out = append(out, cur)
	}
	return strings.Join(out, "\n")
}
