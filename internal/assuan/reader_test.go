package assuan

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
	"unicode"
	"unicode/utf8"

	"github.com/zeylos/gbw/internal/locked"
)

const marker = "MARKERSECRET-7f3a"

// sizeReader records the length of every Read request.
type sizeReader struct {
	r     io.Reader
	sizes []int
	total int
}

func (s *sizeReader) Read(p []byte) (int, error) {
	s.sizes = append(s.sizes, len(p))
	n, err := s.r.Read(p)
	s.total += n
	return n, err
}

type infiniteReader struct {
	b     byte
	total int
}

func (r *infiniteReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.b
	}
	r.total += len(p)
	return len(p), nil
}

func secretString(t *testing.T, b *locked.Buffer) string {
	t.Helper()
	var s string
	if err := b.With(func(p []byte) error { s = string(p); return nil }); err != nil {
		t.Fatal(err)
	}
	return s
}

// gather mimics the GETPIN step: it skips S and comment lines, collects D lines and stops at OK.
func gather(r *Reader) (string, error) {
	s, err := NewSecret()
	if err != nil {
		return "", err
	}
	defer s.Destroy()
	for {
		resp, err := r.ReadResponse()
		if err != nil {
			return "", err
		}
		switch resp.Kind {
		case KindStatus, KindComment:
		case KindData:
			if err := r.ReadData(s); err != nil {
				return "", err
			}
		case KindOK:
			b, err := s.Take()
			if err != nil {
				return "", err
			}
			defer b.Destroy()
			var out string
			_ = b.With(func(p []byte) error { out = string(p); return nil })
			return out, nil
		default:
			return "", errors.New("unexpected " + resp.Kind.String())
		}
	}
}

func TestReadPasswordVectors(t *testing.T) {
	const pw = "super secret password"
	good := []struct {
		nok   int
		input string
	}{
		{0, "D super secret password\n"},
		{3, "OK\nOK\nOK\nD super secret password\nOK\n"},
		{11, strings.Repeat("OK\n", 11) + "D super secret password\nOK\n"},
		{23, strings.Repeat("OK\n", 23) + "D super secret password\nOK\n"},
	}
	for _, tc := range good {
		r := NewReader(strings.NewReader(tc.input))
		for range tc.nok {
			resp, err := r.ReadResponse()
			if err != nil || resp.Kind != KindOK {
				t.Fatalf("%q: %v %v", tc.input, resp, err)
			}
		}
		s, _ := NewSecret()
		resp, err := r.ReadResponse()
		if err != nil || resp.Kind != KindData {
			t.Fatalf("%q: %v %v", tc.input, resp, err)
		}
		if err := r.ReadData(s); err != nil {
			t.Fatal(err)
		}
		b, err := s.Take()
		if err != nil {
			t.Fatal(err)
		}
		if got := secretString(t, b); got != pw {
			t.Errorf("%q: got %q", tc.input, got)
		}
		b.Destroy()
	}

	matches := []struct{ input, want string }{
		{"D foo%25bar\nOK\n", "foo%bar"},
		{"D foo%0abar\nOK\n", "foo\nbar"},
		{"D foo%0Abar\nOK\n", "foo\nbar"},
		{"D foo%0Gbar\nOK\n", "foo%0Gbar"},
		{"D foo%0\nOK\n", "foo%0"},
		{"D foo%\nOK\n", "foo%"},
		{"D %25foo\nOK\n", "%foo"},
		{"D %25\nOK\n", "%"},
		{"D a\nD b\nOK\n", "ab"},
		{"D a%\nD 25b\nOK\n", "a%25b"},
		{"D a\r\nD b\r\nOK\r\n", "ab"},
		{"S PROGRESS x\n# note\nD a\nS y\nD b\nOK\n", "ab"},
		{"D %0D%0A%00\nOK\n", "\r\n\x00"},
		{"D héllo 世\nOK\n", "héllo 世"},
		{"D  lead and trail \nOK\n", " lead and trail "},
		{"D \xff\xfe\nOK\n", "\xff\xfe"},
		{"D a\nD \nD b\nOK\n", "ab"},
		{"D\nD a\nOK\n", "a"},
	}
	for _, tc := range matches {
		got, err := gather(NewReader(strings.NewReader(tc.input)))
		if err != nil || got != tc.want {
			t.Errorf("%q: got %q, %v; want %q", tc.input, got, err, tc.want)
		}
	}
}

func TestReadEmptySecret(t *testing.T) {
	for _, in := range []string{"OK\n", "D \nOK\n", "D\nOK\n", "S x\nOK\n"} {
		_, err := gather(NewReader(strings.NewReader(in)))
		if !errors.Is(err, ErrEmpty) {
			t.Errorf("%q: %v", in, err)
		}
	}
}

func TestResponses(t *testing.T) {
	tests := []struct {
		in   string
		want Response
	}{
		{"OK\n", Response{Kind: KindOK}},
		{"OK\r\n", Response{Kind: KindOK}},
		{"OK Pleased to meet you, process 42\n", Response{Kind: KindOK, Text: "Pleased to meet you, process 42"}},
		{"OK \n", Response{Kind: KindOK}},
		{"ERR 83886179 Operation cancelled <Pinentry>\n", Response{Kind: KindErr, Code: 83886179, Text: "Operation cancelled <Pinentry>"}},
		{"ERR 5\n", Response{Kind: KindErr, Code: 5}},
		{"ERR 5 \n", Response{Kind: KindErr, Code: 5}},
		{"ERR 4294967295 max\n", Response{Kind: KindErr, Code: 4294967295, Text: "max"}},
		{"ERR 1 bad \xff\xfe utf8\n", Response{Kind: KindErr, Code: 1, Text: "bad � utf8"}},
		{"ERR 1 esc \x1b[31m red\n", Response{Kind: KindErr, Code: 1, Text: "esc �[31m red"}},
		{"ERR 1 two  spaces\r\n", Response{Kind: KindErr, Code: 1, Text: "two  spaces"}},
		{"S PIN_REPEATED\n", Response{Kind: KindStatus, Text: "PIN_REPEATED"}},
		{"S KEY value\r\n", Response{Kind: KindStatus, Text: "KEY value"}},
		{"S \xff\n", Response{Kind: KindStatus, Text: "�"}},
		{"# a comment\n", Response{Kind: KindComment, Text: "a comment"}},
		{"#\n", Response{Kind: KindComment}},
		{"#nospace\n", Response{Kind: KindComment, Text: "nospace"}},
		{"INQUIRE NEEDPIN prompt\n", Response{Kind: KindInquire, Text: "NEEDPIN prompt"}},
		{"INQUIRE\n", Response{Kind: KindInquire}},
		{"D\n", Response{Kind: KindData}},
		{"D secret\n", Response{Kind: KindData}},
	}
	for _, tc := range tests {
		got, err := NewReader(strings.NewReader(tc.in)).ReadResponse()
		if err != nil || got != tc.want {
			t.Errorf("%q: got %+v, %v; want %+v", tc.in, got, err, tc.want)
		}
	}
}

func TestMalformed(t *testing.T) {
	for _, in := range []string{
		"\n", "\r\n", "ok\n", "OKAY\n", "OKAY fine\n", "ERR\n", "ERR \n", "ERR abc text\n", "ERR -1 x\n", "ERR +1 x\n",
		"ERR 4294967296 overflow\n", "ERR 99999999999999999999999 x\n", "ERR 1x text\n", "X foo\n", "DD x\n", "D\tx\n",
		"INQUIRER x\n", "SS x\n", " OK\n", "\x00OK\n", "LONGKEYWORD x\n",
	} {
		_, err := NewReader(strings.NewReader(in)).ReadResponse()
		if !errors.Is(err, ErrMalformed) {
			t.Errorf("%q: %v", in, err)
		}
	}
}

func TestLineLimits(t *testing.T) {
	for _, tc := range []struct {
		prefix string
		n      int
		ok     bool
	}{
		{"S ", 999, true}, {"S ", 1000, true}, {"S ", 1001, false}, {"S ", 100000, false},
		{"# ", 1000, true}, {"# ", 1001, false},
		{"OK ", 1000, true}, {"OK ", 1001, false},
		{"ERR 1 ", 1000, true}, {"ERR 1 ", 1001, false},
	} {
		in := tc.prefix + strings.Repeat("a", tc.n-len(tc.prefix)) + "\nOK\n"
		r := NewReader(strings.NewReader(in))
		_, err := r.ReadResponse()
		if tc.ok && err != nil {
			t.Errorf("%q len %d: %v", tc.prefix, tc.n, err)
		}
		if !tc.ok {
			if !errors.Is(err, ErrLineTooLong) {
				t.Errorf("%q len %d: %v", tc.prefix, tc.n, err)
			}
			if _, err2 := r.ReadResponse(); !errors.Is(err2, ErrLineTooLong) {
				t.Errorf("reader did not stop: %v", err2)
			}
		}
	}
}

func TestDataLineLimits(t *testing.T) {
	for _, tc := range []struct {
		n  int
		ok bool
	}{{999, true}, {1000, true}, {1001, false}, {100000, false}} {
		in := "D " + strings.Repeat("a", tc.n-2) + "\nOK\n"
		got, err := gather(NewReader(strings.NewReader(in)))
		if tc.ok && (err != nil || len(got) != tc.n-2) {
			t.Errorf("len %d: %d bytes, %v", tc.n, len(got), err)
		}
		if !tc.ok && !errors.Is(err, ErrLineTooLong) {
			t.Errorf("len %d: %v", tc.n, err)
		}
	}
}

func TestNeverEndingLine(t *testing.T) {
	for _, head := range []string{"", "S ", "# ", "D ", "ERR 1 ", "OK "} {
		src := &infiniteReader{b: 'A'}
		r := NewReader(io.MultiReader(strings.NewReader(head), src))
		var err error
		s, _ := NewSecret()
		resp, rerr := r.ReadResponse()
		switch {
		case rerr != nil:
			err = rerr
		case resp.Kind == KindData:
			err = r.ReadData(s)
		}
		s.Destroy()
		if !errors.Is(err, ErrLineTooLong) && !errors.Is(err, ErrMalformed) {
			t.Errorf("%q: %v", head, err)
		}
		if src.total > MaxLine+2 {
			t.Errorf("%q: read %d bytes", head, src.total)
		}
	}
}

func TestSecretLimit(t *testing.T) {
	line := func(n int) string { return "D " + strings.Repeat("p", n) + "\n" }
	tests := []struct {
		label string
		in    string
		want  int
		err   error
	}{
		{"4096 in 5 lines", line(900) + line(900) + line(900) + line(900) + line(496) + "OK\n", 4096, nil},
		{"4097 in 5 lines", line(900) + line(900) + line(900) + line(900) + line(497) + "OK\n", 0, ErrSecretTooLong},
		{"4096 escaped", strings.Repeat("D "+strings.Repeat("%25", 300)+"\n", 13) + "D " + strings.Repeat("%25", 196) + "\nOK\n", 4096, nil},
		{"4097 escaped", strings.Repeat("D "+strings.Repeat("%25", 300)+"\n", 13) + "D " + strings.Repeat("%25", 197) + "\nOK\n", 0, ErrSecretTooLong},
		{"many empty lines", strings.Repeat("D \n", 5000) + "OK\n", 0, ErrEmpty},
	}
	for _, tc := range tests {
		got, err := gather(NewReader(strings.NewReader(tc.in)))
		if tc.err == nil && (err != nil || len(got) != tc.want) {
			t.Errorf("%s: %d bytes, %v", tc.label, len(got), err)
		}
		if tc.err != nil && !errors.Is(err, tc.err) {
			t.Errorf("%s: %v", tc.label, err)
		}
	}
}

func TestEOFAtEachStep(t *testing.T) {
	tests := []struct {
		in  string
		err error
	}{
		{"", io.EOF},
		{"O", io.ErrUnexpectedEOF},
		{"OK", io.ErrUnexpectedEOF},
		{"OK ", io.ErrUnexpectedEOF},
		{"ERR 1 text", io.ErrUnexpectedEOF},
		{"D secret", io.ErrUnexpectedEOF},
		{"D ", io.ErrUnexpectedEOF},
		{"D secret\n", io.EOF},
		{"D a\nD b", io.ErrUnexpectedEOF},
		{"D a\nOK", io.ErrUnexpectedEOF},
	}
	for _, tc := range tests {
		_, err := gather(NewReader(strings.NewReader(tc.in)))
		if !errors.Is(err, tc.err) {
			t.Errorf("%q: got %v, want %v", tc.in, err, tc.err)
		}
		if err != nil && strings.Contains(err.Error(), "secret") {
			t.Errorf("%q: error holds payload: %v", tc.in, err)
		}
	}
}

func TestReaderErrorsAreSticky(t *testing.T) {
	r := NewReader(strings.NewReader("X\nOK\n"))
	if _, err := r.ReadResponse(); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
	if _, err := r.ReadResponse(); !errors.Is(err, ErrMalformed) {
		t.Fatalf("not sticky: %v", err)
	}
	r = NewReader(iotest.ErrReader(errors.New("boom")))
	if _, err := r.ReadResponse(); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatal(err)
	}
	r = NewReader(&infiniteZero{})
	if _, err := r.ReadResponse(); !errors.Is(err, io.ErrNoProgress) {
		t.Fatal(err)
	}
}

type infiniteZero struct{}

func (infiniteZero) Read([]byte) (int, error) { return 0, nil }

func TestDataMustBeRead(t *testing.T) {
	r := NewReader(strings.NewReader("D " + marker + "\nOK\n"))
	if _, err := r.ReadResponse(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReadResponse(); !errors.Is(err, ErrDataPending) {
		t.Fatalf("got %v", err)
	}
	s, _ := NewSecret()
	defer s.Destroy()
	if err := NewReader(strings.NewReader("OK\n")).ReadData(s); !errors.Is(err, ErrNoData) {
		t.Fatalf("got %v", err)
	}
	if err := r.ReadData(s); err != nil {
		t.Fatal(err)
	}
	if err := r.ReadData(s); !errors.Is(err, ErrNoData) {
		t.Fatalf("got %v", err)
	}
}

func TestDataIsNotReadBeforeReadData(t *testing.T) {
	src := &sizeReader{r: strings.NewReader("D " + marker + "\n")}
	r := NewReader(src)
	if _, err := r.ReadResponse(); err != nil {
		t.Fatal(err)
	}
	if src.total != 2 {
		t.Fatalf("ReadResponse read %d bytes of a D line, want 2", src.total)
	}
}

func TestOnlyOneByteReads(t *testing.T) {
	in := "OK hi\nS x\nD " + strings.Repeat("a", 900) + "\nD b%25\nERR 1 x\n"
	src := &sizeReader{r: strings.NewReader(in)}
	r := NewReader(src)
	s, _ := NewSecret()
	defer s.Destroy()
	for {
		resp, err := r.ReadResponse()
		if err != nil {
			t.Fatal(err)
		}
		if resp.Kind == KindData {
			before := len(src.sizes)
			if err := r.ReadData(s); err != nil {
				t.Fatal(err)
			}
			for _, n := range src.sizes[before:] {
				if n != 1 {
					t.Fatalf("data phase read request of %d bytes", n)
				}
			}
		}
		if resp.Kind == KindErr {
			break
		}
	}
	for _, n := range src.sizes {
		if n != 1 {
			t.Fatalf("read request of %d bytes", n)
		}
	}
	if s.Len() != 902 {
		t.Fatalf("len %d", s.Len())
	}
}

func TestReadersThatSplitData(t *testing.T) {
	in := "OK\nD a%25b\nD c\r\nS x\nOK\n"
	for name, wrap := range map[string]func(io.Reader) io.Reader{
		"onebyte": iotest.OneByteReader,
		"half":    iotest.HalfReader,
		"dataerr": iotest.DataErrReader,
	} {
		r := NewReader(wrap(strings.NewReader(in)))
		if resp, err := r.ReadResponse(); err != nil || resp.Kind != KindOK {
			t.Fatalf("%s: %v %v", name, resp, err)
		}
		got, err := gather(r)
		if err != nil || got != "a%bc" {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
}

func TestSpoofedSequences(t *testing.T) {
	// A caller that expects OK at each step must not see a PIN from D lines that arrive early.
	r := NewReader(strings.NewReader("OK\nD " + marker + "\nOK\n"))
	if resp, err := r.ReadResponse(); err != nil || resp.Kind != KindOK {
		t.Fatal(resp, err)
	}
	resp, err := r.ReadResponse()
	if err != nil || resp.Kind != KindData || resp.Text != "" {
		t.Fatalf("%+v %v", resp, err)
	}
	if _, err := r.ReadResponse(); !errors.Is(err, ErrDataPending) {
		t.Fatal(err)
	}
}

func TestErrorsNeverHoldPayload(t *testing.T) {
	inputs := []string{
		"D " + marker + "\n", "D " + marker, "D " + marker + strings.Repeat("x", 2000) + "\n",
		"D " + marker + "\r\nERR 1 x\n", "X " + marker + "\n", "D" + marker + "\n",
		strings.Repeat("D "+strings.Repeat("a", 990)+marker+"\n", 6),
	}
	for _, in := range inputs {
		for _, wrap := range []func(io.Reader) io.Reader{func(r io.Reader) io.Reader { return r }, iotest.OneByteReader} {
			r := NewReader(wrap(strings.NewReader(in)))
			s, _ := NewSecret()
			for range 20 {
				resp, err := r.ReadResponse()
				if err == nil && resp.Kind == KindData {
					err = r.ReadData(s)
				}
				if err != nil {
					if strings.Contains(err.Error(), marker) {
						t.Errorf("%q: error holds payload: %v", in[:20], err)
					}
					break
				}
			}
			s.Destroy()
		}
	}
}

func FuzzReader(f *testing.F) {
	for _, s := range []string{
		"OK\n", "OK Pleased\nD secret\nOK\n", "ERR 83886179 x\n", "ERR 99999999999 x\n", "S a\n# c\nINQUIRE x\n", "D a%25\r\nD %0\n",
		"\xff\xfe\n", "ERR 1 \xff\n", strings.Repeat("A", 1500), "D " + strings.Repeat("%25", 400) + "\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		src := &sizeReader{r: bytes.NewReader(in)}
		r := NewReader(src)
		s, err := NewSecret()
		if err != nil {
			t.Skip(err)
		}
		defer s.Destroy()
		for range len(in) + 2 {
			resp, err := r.ReadResponse()
			if err == nil && resp.Kind == KindData {
				err = r.ReadData(s)
				if err == nil && s.Len() > MaxSecret {
					t.Fatalf("secret of %d bytes", s.Len())
				}
			}
			if err != nil {
				if _, again := r.ReadResponse(); again == nil {
					t.Fatal("reader continued after an error")
				}
				break
			}
			if !utf8.ValidString(resp.Text) || strings.ContainsFunc(resp.Text, unicode.IsControl) {
				t.Fatalf("unsafe text %q", resp.Text)
			}
		}
		for _, n := range src.sizes {
			if n != 1 {
				t.Fatalf("read of %d bytes", n)
			}
		}
	})
}

func FuzzReadData(f *testing.F) {
	for _, s := range []string{"", "a", "%25", "%0", "%", "\r", "%0G%0A", strings.Repeat("a", 998), strings.Repeat("%41", 400), "\nOK\n", "\xff"} {
		f.Add(s, s)
	}
	f.Fuzz(func(t *testing.T, first, second string) {
		in := "D " + marker + first + "\nD " + second + "\nOK\n"
		src := &sizeReader{r: strings.NewReader(in)}
		r := NewReader(src)
		s, err := NewSecret()
		if err != nil {
			t.Skip(err)
		}
		defer s.Destroy()
		check := func(err error) {
			if err != nil && strings.Contains(err.Error(), marker) {
				t.Fatalf("error holds payload: %v", err)
			}
		}
		for range 6 {
			resp, err := r.ReadResponse()
			check(err)
			if err == nil && resp.Kind == KindData {
				err = r.ReadData(s)
				check(err)
				if err == nil && s.Len() > MaxSecret {
					t.Fatalf("secret of %d bytes", s.Len())
				}
			}
			if err != nil {
				break
			}
		}
		if src.total > len(in) {
			t.Fatal("read more than the input")
		}
	})
}
