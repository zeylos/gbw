package ipc

import (
	"bytes"
	"errors"
	"io"
	"net"
)

var errLineTooLong = errors.New("line too long")

// lineReader reads newline-terminated lines and never holds more than the
// limit plus one buffer. It zeroes each byte it hands out.
type lineReader struct {
	conn net.Conn
	buf  []byte
	r, w int
}

func newLineReader(c net.Conn) *lineReader {
	return &lineReader{conn: c, buf: make([]byte, 16<<10)}
}

func (lr *lineReader) fill() error {
	lr.r, lr.w = 0, 0
	for {
		n, err := lr.conn.Read(lr.buf)
		if n > 0 {
			lr.w = n
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (lr *lineReader) waitByte() error {
	if lr.r < lr.w {
		return nil
	}
	return lr.fill()
}

func (lr *lineReader) readLine(limit int) ([]byte, error) {
	var out []byte
	for {
		if lr.r == lr.w {
			if err := lr.fill(); err != nil {
				clear(out)
				if err == io.EOF && len(out) > 0 {
					err = io.ErrUnexpectedEOF
				}
				return nil, err
			}
		}
		chunk := lr.buf[lr.r:lr.w]
		if i := bytes.IndexByte(chunk, '\n'); i >= 0 {
			if len(out)+i > limit {
				clear(out)
				return nil, errLineTooLong
			}
			out = append(out, chunk[:i]...)
			clear(chunk[:i+1])
			lr.r += i + 1
			return out, nil
		}
		if len(out)+len(chunk) > limit {
			clear(out)
			return nil, errLineTooLong
		}
		out = append(out, chunk...)
		clear(chunk)
		lr.r = lr.w
	}
}

func (lr *lineReader) wipe() { clear(lr.buf) }
