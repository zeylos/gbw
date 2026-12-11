package agentproc

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// The readiness pipe carries one message from the daemon to the starter:
// byte 0 means ready, byte 1 followed by text means a startup failure.
// End of file without a byte means that the daemon ended before it knew.
const (
	readyByte = 0
	errorByte = 1
	maxErrMsg = 4096
)

type readyWriter struct{ f *os.File }

// openReadyWriter returns the writer end that the starter passed, or nil.
// The descriptor must be a pipe: a stray value in the environment must not
// make the daemon write to a file or a socket.
func openReadyWriter() *readyWriter {
	v, ok := os.LookupEnv(EnvReadyFD)
	if !ok {
		return nil
	}
	os.Unsetenv(EnvReadyFD)
	fd, err := strconv.Atoi(v)
	if err != nil || fd < 3 {
		return nil
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFIFO {
		return nil
	}
	unix.CloseOnExec(fd)
	return &readyWriter{f: os.NewFile(uintptr(fd), "ready")}
}

func (w *readyWriter) ready() {
	if w == nil {
		return
	}
	_, _ = w.f.Write([]byte{readyByte})
	w.f.Close()
}

func (w *readyWriter) fail(err error) {
	if w == nil {
		return
	}
	msg := err.Error()
	if len(msg) > maxErrMsg {
		msg = msg[:maxErrMsg]
	}
	_, _ = w.f.Write(append([]byte{errorByte}, msg...))
	w.f.Close()
}

func (w *readyWriter) close() {
	if w != nil {
		w.f.Close()
	}
}

var errNoReadyMessage = errors.New("agent ended before it was ready")

// readReady reads the readiness message from r until the first result.
func readReady(r io.Reader) error {
	b := make([]byte, 1)
	n, err := io.ReadFull(r, b)
	if n == 0 {
		if err == io.EOF || errors.Is(err, os.ErrClosed) {
			return errNoReadyMessage
		}
		return err
	}
	switch b[0] {
	case readyByte:
		return nil
	case errorByte:
		rest, _ := io.ReadAll(io.LimitReader(r, maxErrMsg))
		return fmt.Errorf("agent failed to start: %s", rest)
	}
	return fmt.Errorf("agent sent an unknown startup message")
}
