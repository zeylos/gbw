package fakepinentry

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// session runs one pinentry process on pipes and returns the lines that it printed for each command sent.
type session struct {
	t    *testing.T
	in   *os.File
	out  *bufio.Reader
	done chan error
}

func start(t *testing.T, script string) *session {
	// OS pipes buffer like the pipes of rbw. An io.Pipe deadlocks when the client sends commands ahead of the replies.
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	s := &session{t: t, in: inW, out: bufio.NewReader(outR), done: make(chan error, 1)}
	go func() {
		err := Serve(inR, outW, script)
		outW.Close()
		s.done <- err
	}()
	if g := s.line(); !strings.HasPrefix(g, "OK ") {
		t.Fatalf("greeting = %q", g)
	}
	return s
}

func (s *session) line() string {
	l, err := s.out.ReadString('\n')
	if err != nil {
		s.t.Fatalf("read: %v (got %q)", err, l)
	}
	return strings.TrimSuffix(l, "\n")
}

func (s *session) send(cmd string) {
	if _, err := io.WriteString(s.in, cmd+"\n"); err != nil {
		s.t.Fatal(err)
	}
}

func (s *session) ask(cmd string) string { s.send(cmd); return s.line() }

func (s *session) finish() {
	s.in.Close()
	if err := <-s.done; err != nil {
		s.t.Fatal(err)
	}
}

func getpin(s *session, prompt string) (string, string) {
	s.ask("SETTITLE rbw")
	s.ask("SETPROMPT " + prompt)
	s.ask("SETDESC Unlock the local database")
	s.send("GETPIN")
	first := s.line()
	if strings.HasPrefix(first, "D ") {
		return first, s.line()
	}
	return first, ""
}

func newScript(t *testing.T, rules []Rule) string {
	p := filepath.Join(t.TempDir(), "script.json")
	if err := WriteScript(p, rules); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPlainFlow(t *testing.T) {
	p := newScript(t, []Rule{{Match: Match{Prompt: "Master"}, Responses: []string{"hunter2"}}})
	s := start(t, p)
	for _, c := range []string{"OPTION ttyname=/dev/pts/1", "SETTITLE rbw", "SETPROMPT Master Password", "SETDESC x", "SETERROR bad"} {
		if g := s.ask(c); g != "OK" {
			t.Fatalf("%s -> %q", c, g)
		}
	}
	if g := s.ask("GETPIN"); g != "D hunter2" {
		t.Fatalf("GETPIN -> %q", g)
	}
	if g := s.line(); g != "OK" {
		t.Fatalf("after D: %q", g)
	}
	if g := s.ask("BYE"); !strings.HasPrefix(g, "OK") {
		t.Fatalf("BYE -> %q", g)
	}
	s.finish()

	log, err := ReadLog(p)
	if err != nil || len(log) != 1 {
		t.Fatalf("log = %v, %v", log, err)
	}
	e := log[0]
	if e.Prompt != "Master Password" || e.Error != "bad" || e.Reply != "pin" || e.Action != "GETPIN" || len(e.Commands) != 6 {
		t.Fatalf("entry = %+v", e)
	}
}

func TestRbwStyleCloseAfterGetpin(t *testing.T) {
	p := newScript(t, []Rule{{Responses: []string{"pw"}}})
	s := start(t, p)
	s.send("SETTITLE rbw")
	s.send("GETPIN")
	s.in.Close()
	var got []string
	for {
		l, err := s.out.ReadString('\n')
		if err != nil {
			break
		}
		got = append(got, strings.TrimSpace(l))
	}
	<-s.done
	if strings.Join(got, ",") != "OK,D pw,OK" {
		t.Fatalf("got %v", got)
	}
}

func TestPercentEncoding(t *testing.T) {
	p := newScript(t, []Rule{{Responses: []string{"a%b\r\nc"}}})
	s := start(t, p)
	d, _ := getpin(s, "x")
	if d != "D a%25b%0D%0Ac" {
		t.Fatalf("got %q", d)
	}
	s.finish()
	if percentDecode("a%25b%0A") != "a%b\n" || percentDecode("100%") != "100%" || percentDecode("%zz") != "%zz" {
		t.Fatal("percentDecode")
	}
}

func TestMultiResponseOrderAcrossProcesses(t *testing.T) {
	p := newScript(t, []Rule{
		{Match: Match{Prompt: "first"}, Responses: []string{"one", "two", "three"}},
		{Responses: []string{"other"}},
	})
	var got []string
	for i := 0; i < 5; i++ {
		s := start(t, p)
		d, _ := getpin(s, "the first prompt")
		got = append(got, d)
		s.finish()
	}
	s := start(t, p)
	d, _ := getpin(s, "something")
	got = append(got, d)
	s.finish()
	want := "D one,D two,D three,D three,D three,D other"
	if strings.Join(got, ",") != want {
		t.Fatalf("got %v, want %s", got, want)
	}
}

func TestCancelErrorAndNoMatch(t *testing.T) {
	p := newScript(t, []Rule{
		{Match: Match{Prompt: "cancel"}, Cancel: true},
		{Match: Match{Prompt: "fail"}, Error: "boom"},
		{Match: Match{Prompt: "code"}, Error: "83886081 coded"},
		{Match: Match{Error: "wrong"}, Responses: []string{"second"}},
	})
	s := start(t, p)
	check := func(prompt, want string) {
		t.Helper()
		if g, _ := getpin(s, prompt); g != want {
			t.Fatalf("%s: got %q, want %q", prompt, g, want)
		}
	}
	check("cancel", "ERR 83886179 Operation cancelled <Pinentry>")
	check("fail", "ERR 83886360 boom")
	check("code", "ERR 83886081 coded")
	check("unknown", "ERR 83886179 Operation cancelled <Pinentry>")
	s.ask("SETERROR wrong password")
	s.ask("SETPROMPT p")
	if g := s.ask("GETPIN"); g != "D second" {
		t.Fatalf("got %q", g)
	}
	s.line()
	s.finish()
	log, _ := ReadLog(p)
	var kinds []string
	for _, e := range log {
		kinds = append(kinds, e.Reply)
	}
	if strings.Join(kinds, ",") != "cancel,error,error,nomatch,pin" {
		t.Fatalf("kinds = %v", kinds)
	}
}

func TestUnknownConfirmMessage(t *testing.T) {
	p := newScript(t, nil)
	s := start(t, p)
	for _, c := range []string{"FOOBAR 1 2", "GETINFO pid", "CONFIRM", "MESSAGE", "RESET"} {
		if g := s.ask(c); g != "OK" {
			t.Fatalf("%s -> %q", c, g)
		}
	}
	s.finish()
	log, _ := ReadLog(p)
	if len(log) != 2 || log[0].Action != "CONFIRM" || log[1].Action != "MESSAGE" {
		t.Fatalf("log = %+v", log)
	}
}

func TestNoScript(t *testing.T) {
	s := start(t, "")
	if g, _ := getpin(s, "x"); !strings.HasPrefix(g, "ERR 83886179") {
		t.Fatalf("got %q", g)
	}
	s.finish()
}
