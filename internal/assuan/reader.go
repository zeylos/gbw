package assuan

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	// ErrMalformed means that a response line has an unknown keyword or a bad ERR code.
	// The error never holds bytes of the line.
	ErrMalformed = errors.New("assuan: malformed response line")
	// ErrDataPending means that the caller did not read the payload of the last D line.
	ErrDataPending = errors.New("assuan: payload of a D line not read")
	// ErrNoData means that ReadData ran without a D line from ReadResponse.
	ErrNoData = errors.New("assuan: no D line to read")
)

// Kind is the type of a response line.
type Kind int

// Kinds of response line.
const (
	KindOK Kind = iota + 1
	KindErr
	KindData
	KindStatus
	KindComment
	KindInquire
)

func (k Kind) String() string {
	switch k {
	case KindOK:
		return "OK"
	case KindErr:
		return "ERR"
	case KindData:
		return "D"
	case KindStatus:
		return "S"
	case KindComment:
		return "#"
	case KindInquire:
		return "INQUIRE"
	}
	return "unknown"
}

// Response is one parsed line. Text is valid UTF-8 without control characters.
// For KindData, Text is empty: the payload stays in the stream until ReadData reads it.
type Response struct {
	Kind Kind
	Code uint
	Text string
}

// Reader reads response lines with a hard length limit.
// It reads one byte at a time from the source, so it never holds bytes of the next line.
type Reader struct {
	r       io.Reader
	err     error
	pending bool
	// emptyData marks a D line without payload: "D" and LF.
	emptyData bool
	one       [1]byte
	line      []byte
}

// NewReader returns a Reader for r. The source must not be shared with another reader.
func NewReader(r io.Reader) *Reader {
	return &Reader{r: r}
}

const maxEmptyReads = 100

func (r *Reader) fail(err error) error {
	r.err = err
	return err
}

func (r *Reader) readErr(err error, started bool) error {
	switch {
	case errors.Is(err, io.EOF) && !started:
		return r.fail(io.EOF)
	case errors.Is(err, io.EOF):
		return r.fail(io.ErrUnexpectedEOF)
	}
	return r.fail(fmt.Errorf("assuan: read: %w", err))
}

// readInto reads exactly one byte into dst[0]. An error with n == 1 is reported by the next call.
func readInto(src io.Reader, dst []byte) error {
	for range maxEmptyReads {
		n, err := src.Read(dst[:1])
		if n == 1 {
			return nil
		}
		if err != nil {
			return err
		}
	}
	return io.ErrNoProgress
}

func (r *Reader) readByte(started bool) (byte, error) {
	if err := readInto(r.r, r.one[:]); err != nil {
		return 0, r.readErr(err, started)
	}
	b := r.one[0]
	r.one[0] = 0
	return b, nil
}

// ReadResponse reads the next line. An error is final: later calls return the same error.
// io.EOF means that the stream ended between two lines.
//
// A D line returns KindData after its first two bytes. The caller must call ReadData before the next call.
func (r *Reader) ReadResponse() (Response, error) {
	if r.err != nil {
		return Response{}, r.err
	}
	if r.pending {
		return Response{}, ErrDataPending
	}
	var head [8]byte
	n := 0
	count := 0
	sawSpace := false
	for {
		b, err := r.readByte(count > 0)
		if err != nil {
			return Response{}, err
		}
		count++
		if b == '\n' {
			break
		}
		if count > MaxLine {
			return Response{}, r.fail(ErrLineTooLong)
		}
		if b == ' ' {
			sawSpace = true
			break
		}
		if n == len(head) {
			return Response{}, r.fail(ErrMalformed)
		}
		head[n] = b
		n++
		if b == '#' && n == 1 {
			break
		}
	}
	kw := string(head[:n])
	if !sawSpace && kw != "#" {
		kw = strings.TrimSuffix(kw, "\r")
	}
	eol := !sawSpace && kw != "#"
	var kind Kind
	switch kw {
	case "OK":
		kind = KindOK
	case "ERR":
		kind = KindErr
	case "D":
		kind = KindData
	case "S":
		kind = KindStatus
	case "#":
		kind = KindComment
	case "INQUIRE":
		kind = KindInquire
	default:
		return Response{}, r.fail(ErrMalformed)
	}
	if kind == KindData {
		r.emptyData = eol
		r.pending = true
		return Response{Kind: KindData}, nil
	}
	rest := ""
	if !eol {
		var err error
		if rest, err = r.readRest(count); err != nil {
			return Response{}, err
		}
	}
	if kind == KindErr {
		return r.parseErr(rest)
	}
	if kind == KindComment {
		rest = strings.TrimPrefix(rest, " ")
	}
	return Response{Kind: kind, Text: sanitize(rest)}, nil
}

func (r *Reader) readRest(count int) (string, error) {
	r.line = r.line[:0]
	for {
		b, err := r.readByte(true)
		if err != nil {
			return "", err
		}
		if b == '\n' {
			break
		}
		count++
		if count > MaxLine {
			return "", r.fail(ErrLineTooLong)
		}
		r.line = append(r.line, b)
	}
	line := r.line
	if len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	}
	return string(line), nil
}

func (r *Reader) parseErr(rest string) (Response, error) {
	codeStr, text, _ := strings.Cut(rest, " ")
	for i := 0; i < len(codeStr); i++ {
		if codeStr[i] < '0' || codeStr[i] > '9' {
			return Response{}, r.fail(ErrMalformed)
		}
	}
	code, err := strconv.ParseUint(codeStr, 10, 32)
	if err != nil {
		return Response{}, r.fail(ErrMalformed)
	}
	return Response{Kind: KindErr, Code: uint(code), Text: sanitize(text)}, nil
}

// sanitize makes peer text safe to show: invalid UTF-8 and control characters become U+FFFD.
func sanitize(s string) string {
	if utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl) {
		return s
	}
	s = strings.ToValidUTF8(s, "�")
	return strings.Map(func(c rune) rune {
		if unicode.IsControl(c) {
			return '�'
		}
		return c
	}, s)
}
