package fakepinentry

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func newStrict(t *testing.T, sc Script) string {
	p := filepath.Join(t.TempDir(), "script.json")
	if err := WriteScriptFile(p, sc); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestStrictExhaustedUnknownAndEmpty(t *testing.T) {
	p := newStrict(t, Script{Strict: true, Rules: []Rule{
		{Match: Match{Prompt: "one"}, Responses: []string{"a"}},
		{Match: Match{Prompt: "empty"}},
	}})
	s := start(t, p)
	if d, _ := getpin(s, "one"); d != "D a" {
		t.Fatalf("first: %q", d)
	}
	if d, _ := getpin(s, "one"); !strings.HasPrefix(d, "ERR ") || !strings.Contains(d, "used up") {
		t.Fatalf("exhausted: %q", d)
	}
	if d, _ := getpin(s, "empty"); d != errCancelled {
		t.Fatalf("empty list: %q", d)
	}
	if d, _ := getpin(s, "nothing matches"); !strings.Contains(d, "no rule matches") || d == errCancelled {
		t.Fatalf("no rule: %q", d)
	}
	if g := s.ask("SETKEYINFO x"); !strings.HasPrefix(g, "ERR ") {
		t.Fatalf("unknown command: %q", g)
	}
	s.finish()
	log, _ := ReadLog(p)
	var kinds []string
	for _, e := range log {
		kinds = append(kinds, e.Reply)
	}
	if strings.Join(kinds, ",") != "pin,exhausted,cancel,nomatch" {
		t.Fatalf("log kinds %v", kinds)
	}
}

func TestListFormStaysLenient(t *testing.T) {
	s := start(t, newScript(t, []Rule{{Responses: []string{"a"}}}))
	getpin(s, "x")
	if d, _ := getpin(s, "x"); d != "D a" {
		t.Fatalf("the last response repeats in the list form: %q", d)
	}
	if g := s.ask("SETKEYINFO x"); g != "OK" {
		t.Fatalf("unknown command: %q", g)
	}
	s.finish()
}

func TestBrokenBehaviors(t *testing.T) {
	for behavior, want := range map[string]string{BehaviorCrash: "", BehaviorGarbage: "this is not an assuan reply\n"} {
		p := newStrict(t, Script{Behavior: behavior})
		var out bytes.Buffer
		if err := Serve(strings.NewReader(""), &out, p); err != nil {
			t.Fatal(behavior, err)
		}
		if out.String() != want {
			t.Fatalf("%s printed %q", behavior, out.String())
		}
	}
	p := newStrict(t, Script{Behavior: "bogus"})
	if err := Serve(strings.NewReader(""), &bytes.Buffer{}, p); err == nil {
		t.Fatal("unknown behavior accepted")
	}
}

func TestProcessStartLog(t *testing.T) {
	p := newScript(t, []Rule{{Responses: []string{"a"}}})
	err := ServeProcess(strings.NewReader("BYE\n"), &bytes.Buffer{}, p, Process{
		Argv:    []string{"--timeout", "0", "--ttyname", "/dev/pts/9"},
		Environ: []string{"PATH=/bin", "DISPLAY=:9", "TERM=xterm", "PINENTRY_USER_DATA=" + p},
	})
	if err != nil {
		t.Fatal(err)
	}
	log, _ := ReadLog(p)
	if len(log) != 1 || log[0].Action != "START" || strings.Join(log[0].Argv, " ") != "--timeout 0 --ttyname /dev/pts/9" ||
		strings.Join(log[0].Env, ",") != "DISPLAY=:9,TERM=xterm" {
		t.Fatalf("%+v", log)
	}
}

func TestScriptObjectForm(t *testing.T) {
	p := newStrict(t, Script{Strict: true, Rules: []Rule{{Responses: []string{"x"}}}})
	sc, err := ReadScriptFile(p)
	if err != nil || !sc.Strict || len(sc.Rules) != 1 {
		t.Fatalf("%+v %v", sc, err)
	}
	rules, err := ReadScript(p)
	if err != nil || len(rules) != 1 {
		t.Fatalf("%v %v", rules, err)
	}
}
