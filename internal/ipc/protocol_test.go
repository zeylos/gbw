package ipc

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"reflect"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden files")

var requestCases = []Request{
	{Action: Action{Type: ActionLogin}},
	{Action: Action{Type: ActionRegister}},
	{TTY: "/dev/pts/3", Env: map[string]string{"TERM": "xterm", "DISPLAY": ":0"}, Action: Action{Type: ActionUnlock}},
	{Action: Action{Type: ActionCheckLock}},
	{Action: Action{Type: ActionLock}},
	{Action: Action{Type: ActionSync}},
	{Action: Action{Type: ActionDecrypt, Cipherstring: "2.aaa|bbb|ccc"}},
	{Action: Action{Type: ActionDecrypt, Cipherstring: "2.aaa|bbb|ccc", EntryKey: "2.k|k|k", OrgID: "org1", EntryID: "e1"}},
	{Action: Action{Type: ActionDecrypt, Cipherstring: "2.aaa|bbb|ccc", NoPrompt: true}},
	{Action: Action{Type: ActionEncrypt, Plaintext: "secret \"quoted\" é"}},
	{Action: Action{Type: ActionEncrypt, Plaintext: "", OrgID: "org1"}},
	{Action: Action{Type: ActionEncrypt, Plaintext: "new", EntryID: "e1"}},
	{Action: Action{Type: ActionClipboardStore, Text: "hunter2"}},
	{Action: Action{Type: ActionQuit}},
	{Action: Action{Type: ActionVersion}},
	{Action: Action{Type: ActionStatus}},
	{Action: Action{Type: ActionClipboardClear}},
}

var responseCases = []Response{
	Ack(),
	ErrorResponse("locked"),
	{Type: RespDecrypt, Plaintext: "pw"},
	{Type: RespDecrypt, Plaintext: ""},
	{Type: RespEncrypt, Cipherstring: "2.a|b|c"},
	{Type: RespVersion, Version: "0.1.0"},
	{Type: RespStatus, Status: StatusInfo{Profile: "work", Locked: true, LoggedIn: true, LastSync: 1765324800}},
	SSOURLResponse("https://vault.example.com/#/sso?state=abc"),
}

func TestRequestRoundTrip(t *testing.T) {
	for _, want := range requestCases {
		b, err := EncodeRequest(want)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeRequest(b)
		if err != nil {
			t.Fatalf("%s: %v", b, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %+v want %+v", b, got, want)
		}
	}
}

func TestResponseRoundTrip(t *testing.T) {
	for _, want := range responseCases {
		b, err := EncodeResponse(want)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeResponse(b)
		if err != nil {
			t.Fatalf("%s: %v", b, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %+v want %+v", b, got, want)
		}
	}
}

func golden(t *testing.T, file string, lines [][]byte) {
	t.Helper()
	got := append(bytes.Join(lines, []byte("\n")), '\n')
	path := "testdata/" + file
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs; the wire format changed:\n%s\nwant:\n%s", file, got, want)
	}
}

func TestGoldenWireFormat(t *testing.T) {
	var reqs, resps [][]byte
	for _, r := range requestCases {
		b, _ := EncodeRequest(r)
		reqs = append(reqs, b)
	}
	for _, r := range responseCases {
		b, _ := EncodeResponse(r)
		resps = append(resps, b)
	}
	golden(t, "requests.jsonl", reqs)
	golden(t, "responses.jsonl", resps)
}

func TestActionNames(t *testing.T) {
	want := "login register unlock check_lock lock sync decrypt encrypt clipboard_store quit version status clipboard_clear"
	var got []string
	for _, a := range []ActionType{ActionLogin, ActionRegister, ActionUnlock, ActionCheckLock, ActionLock, ActionSync,
		ActionDecrypt, ActionEncrypt, ActionClipboardStore, ActionQuit, ActionVersion, ActionStatus, ActionClipboardClear} {
		got = append(got, string(a))
	}
	if strings.Join(got, " ") != want {
		t.Errorf("got %v", got)
	}
}

func TestDecodeRequestRejects(t *testing.T) {
	longVal := strings.Repeat("a", MaxValueLen+1)
	var env33 []string
	for i := 0; i < 33; i++ {
		env33 = append(env33, `"K`+string(rune('A'+i%26))+strings.Repeat("x", i)+`":"v"`)
	}
	cases := []struct{ name, line string }{
		{"empty", ``},
		{"spaces", `   `},
		{"garbage", "\x00\x01\x02\xff\xfe"},
		{"not object", `[1,2]`},
		{"string", `"login"`},
		{"missing type", `{"tty":"x"}`},
		{"empty type", `{"type":""}`},
		{"null type", `{"type":null}`},
		{"unknown type", `{"type":"rm_rf"}`},
		{"type wrong case", `{"type":"Login"}`},
		{"type number", `{"type":1}`},
		{"unknown field", `{"type":"login","extra":1}`},
		{"unknown field nested", `{"type":"login","environment":{"TERM":"x"},"zzz":{"a":[1]}}`},
		{"field of other type", `{"type":"login","text":"x"}`},
		{"decrypt without cipherstring", `{"type":"decrypt"}`},
		{"decrypt with plaintext", `{"type":"decrypt","cipherstring":"a","plaintext":"b"}`},
		{"encrypt with text", `{"type":"encrypt","plaintext":"a","text":"b"}`},
		{"clipboard without text", `{"type":"clipboard_store"}`},
		{"cipherstring number", `{"type":"decrypt","cipherstring":5}`},
		{"cipherstring object", `{"type":"decrypt","cipherstring":{}}`},
		{"tty number", `{"type":"login","tty":3}`},
		{"env array", `{"type":"login","environment":[]}`},
		{"env value number", `{"type":"login","environment":{"TERM":1}}`},
		{"trailing data", `{"type":"login"}{"type":"lock"}`},
		{"trailing garbage", `{"type":"login"} x`},
		{"truncated", `{"type":"login"`},
		{"deep nesting", `{"type":"login","a":` + strings.Repeat("[", 100000) + strings.Repeat("]", 100000) + `}`},
		{"deep nesting unclosed", strings.Repeat("[", 500000)},
		{"invalid utf8", "{\"type\":\"encrypt\",\"plaintext\":\"\xff\xfe\"}"},
		{"invalid utf8 in key", "{\"ty\xc0pe\":\"login\"}"},
		{"NUL in tty", `{"type":"login","tty":"a\u0000b"}`},
		{"NUL in env value", `{"type":"login","environment":{"TERM":"a\u0000b"}}`},
		{"NUL in dropped env key", `{"type":"login","environment":{"A\u0000":"b"}}`},
		{"tty too long", `{"type":"login","tty":"` + longVal + `"}`},
		{"env value too long", `{"type":"login","environment":{"TERM":"` + longVal + `"}}`},
		{"33 env entries", `{"type":"login","environment":{` + strings.Join(env33, ",") + `}}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := DecodeRequest([]byte(c.line))
			var de *DecodeError
			if !errors.As(err, &de) {
				t.Fatalf("want DecodeError, got %v", err)
			}
		})
	}
}

func TestDecodeRequestAccepts(t *testing.T) {
	t.Run("duplicate keys last wins", func(t *testing.T) {
		r, err := DecodeRequest([]byte(`{"type":"login","type":"lock"}`))
		if err != nil || r.Action.Type != ActionLock {
			t.Fatalf("%v %+v", err, r)
		}
	})
	t.Run("null optional", func(t *testing.T) {
		r, err := DecodeRequest([]byte(`{"type":"decrypt","cipherstring":"a","entry_key":null,"tty":null,"environment":null}`))
		if err != nil || r.Action.EntryKey != "" || r.Env != nil {
			t.Fatalf("%v %+v", err, r)
		}
	})
	t.Run("non whitelisted env dropped", func(t *testing.T) {
		r, err := DecodeRequest([]byte(`{"type":"login","environment":{"TERM":"x","LD_PRELOAD":"/evil","PATH":"/x","term":"y"}}`))
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(r.Env, map[string]string{"TERM": "x"}) {
			t.Fatalf("%v", r.Env)
		}
	})
	t.Run("32 entries", func(t *testing.T) {
		var parts []string
		for i := 0; i < MaxEnvEntries; i++ {
			parts = append(parts, `"X`+strings.Repeat("y", i)+`":"v"`)
		}
		if _, err := DecodeRequest([]byte(`{"type":"login","environment":{` + strings.Join(parts, ",") + `}}`)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("max value", func(t *testing.T) {
		v := strings.Repeat("a", MaxValueLen)
		if _, err := DecodeRequest([]byte(`{"type":"login","environment":{"TERM":"` + v + `"}}`)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("surrounding whitespace", func(t *testing.T) {
		if _, err := DecodeRequest([]byte(" \t{\"type\":\"login\"}\r ")); err != nil {
			t.Fatal(err)
		}
	})
}

func TestDecodeErrorsDoNotEcho(t *testing.T) {
	const marker = "SECRETMARKER9f3a"
	lines := []string{
		`{"type":"` + marker + `"}`,
		`{"` + marker + `":1}`,
		`{"type":"login","` + marker + `":1}`,
		`{"type":"decrypt","cipherstring":{"` + marker + `":1}}`,
		`{"type":"login","tty":"` + marker + "\x00" + `"}`,
		`{"type":"login","tty":3,"x":"` + marker + `"}`,
		`{"type":"login"} ` + marker,
		marker,
		"{\"type\":\"" + marker + "\xff\"}",
	}
	for _, l := range lines {
		_, err := DecodeRequest([]byte(l))
		if err == nil {
			t.Fatalf("accepted %q", l)
		}
		if strings.Contains(err.Error(), marker) {
			t.Errorf("error echoes content: %v", err)
		}
	}
	for _, l := range []string{`{"type":"` + marker + `"}`, marker, `{"type":"error","error":"x","` + marker + `":1}`} {
		if _, err := DecodeResponse([]byte(l)); err == nil || strings.Contains(err.Error(), marker) {
			t.Errorf("response decode of %q: %v", l, err)
		}
	}
}

func TestDecodeResponseRejects(t *testing.T) {
	for _, l := range []string{``, `{}`, `{"type":"nope"}`, `{"type":"ack","error":"x"}`, `{"type":"error"}`,
		`{"type":"decrypt"}`, `{"type":"decrypt","plaintext":"a","error":"b"}`, `{"type":"status"}`,
		`{"type":"version","version":1}`, `{"type":"ack","x":1}`,
		`{"type":"sso_url"}`, `{"type":"sso_url","url":"a","error":"b"}`, `{"type":"ack","url":"a"}`,
		`{"type":"sso_url","url":"a\nb"}`, `{"type":"sso_url","url":"` + strings.Repeat("a", MaxURLLen+1) + `"}`} {
		if _, err := DecodeResponse([]byte(l)); err == nil {
			t.Errorf("accepted %q", l)
		}
	}
}

func TestEnvFromProcess(t *testing.T) {
	t.Setenv("TERM", "xterm")
	t.Setenv("DISPLAY", "a\xffb")
	t.Setenv("XAUTHORITY", strings.Repeat("a", MaxValueLen+1))
	t.Setenv("LD_PRELOAD", "/evil")
	env := EnvFromProcess()
	if env["TERM"] != "xterm" || env["LD_PRELOAD"] != "" {
		t.Fatalf("%v", env)
	}
	if _, ok := env["DISPLAY"]; ok {
		t.Error("invalid UTF-8 value kept")
	}
	if _, ok := env["XAUTHORITY"]; ok {
		t.Error("long value kept")
	}
	t.Setenv("GBW_TTY", "/dev/pts/9")
	if TTYName() != "/dev/pts/9" {
		t.Error("GBW_TTY ignored")
	}
}

func FuzzDecodeRequest(f *testing.F) {
	for _, r := range requestCases {
		b, _ := EncodeRequest(r)
		f.Add(b)
	}
	f.Add([]byte(`{"type":"login","environment":{"TERM":"x","BAD":"y"}}`))
	f.Add([]byte("\xff\x00{"))
	f.Fuzz(func(t *testing.T, line []byte) {
		r, err := DecodeRequest(line)
		if err != nil {
			var de *DecodeError
			if !errors.As(err, &de) {
				t.Fatalf("non DecodeError: %v", err)
			}
			return
		}
		b, err := EncodeRequest(r)
		if err != nil {
			t.Fatal(err)
		}
		r2, err := DecodeRequest(b)
		if err != nil {
			t.Fatalf("re-decode of %s: %v", b, err)
		}
		if !reflect.DeepEqual(r, r2) {
			t.Fatalf("round trip differs: %+v vs %+v", r, r2)
		}
	})
}

func FuzzDecodeResponse(f *testing.F) {
	for _, r := range responseCases {
		b, _ := EncodeResponse(r)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		r, err := DecodeResponse(line)
		if err != nil {
			return
		}
		b, _ := EncodeResponse(r)
		r2, err := DecodeResponse(b)
		if err != nil || !reflect.DeepEqual(r, r2) {
			t.Fatalf("round trip differs: %+v vs %+v (%v)", r, r2, err)
		}
	})
}

func TestNoPromptField(t *testing.T) {
	for line, want := range map[string]bool{
		`{"type":"decrypt","cipherstring":"x","no_prompt":true}`:  true,
		`{"type":"decrypt","cipherstring":"x","no_prompt":false}`: false,
		`{"type":"decrypt","cipherstring":"x"}`:                   false,
	} {
		r, err := DecodeRequest([]byte(line))
		if err != nil || r.Action.NoPrompt != want {
			t.Errorf("%s: %+v %v", line, r, err)
		}
	}
	for _, line := range []string{
		`{"type":"encrypt","plaintext":"x","no_prompt":true}`,
		`{"type":"unlock","no_prompt":true}`,
		`{"type":"decrypt","cipherstring":"x","no_prompt":"yes"}`,
		`{"type":"decrypt","cipherstring":"x","no_prompt":null,"no_prompt":1}`,
	} {
		if _, err := DecodeRequest([]byte(line)); err == nil {
			t.Errorf("accepted %s", line)
		}
	}
}

func TestEncodeDecryptMatchesJSON(t *testing.T) {
	cases := []string{"", "plain", "quote\" back\\ nl\n cr\r tab\t", "ctl\x00\x01\x1f\x7f", "<tag>&amp;",
		"line sep ", "multi é 中 \U0001F600", "bad\xffbyte\xc3(", "\xe2\x80", strings.Repeat("a\"", 5000)}
	for _, in := range cases {
		for _, resp := range []Response{{Type: RespDecrypt, Plaintext: in}, DecryptResponse([]byte(in))} {
			b, err := EncodeResponse(resp)
			if err != nil {
				t.Fatal(err)
			}
			if len(b) != cap(b) {
				t.Errorf("%q: buffer %d bytes, capacity %d: the size pass is wrong", in, len(b), cap(b))
			}
			var w struct{ Type, Plaintext string }
			if err := json.Unmarshal(b, &w); err != nil {
				t.Fatalf("%q: %v: %s", in, err, b)
			}
			want, _ := json.Marshal(in)
			var wantStr string
			_ = json.Unmarshal(want, &wantStr)
			if w.Type != "decrypt" || w.Plaintext != wantStr {
				t.Errorf("%q: got %q, want %q", in, w.Plaintext, wantStr)
			}
			if strings.ContainsAny(string(b), "\n\r  ") {
				t.Errorf("%q: raw line break in the encoded line", in)
			}
		}
	}
}

func TestLocaleName(t *testing.T) {
	tests := []struct {
		label, all, ctype, lang, want string
	}{
		{"all wins", "a", "b", "c", "a"},
		{"ctype beats lang", "", "b", "c", "b"},
		{"lang", "", "", "c", "c"},
		{"none", "", "", "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.label, func(t *testing.T) {
			t.Setenv("LC_ALL", tc.all)
			t.Setenv("LC_CTYPE", tc.ctype)
			t.Setenv("LANG", tc.lang)
			if got := LocaleName(); got != tc.want {
				t.Fatalf("got %q", got)
			}
			env := EnvFromProcess()
			if v, ok := env[LocaleKey]; v != tc.want || ok != (tc.want != "") {
				t.Fatalf("env %v", env)
			}
		})
	}
}

func TestLocaleKeyIgnoresProcessVariable(t *testing.T) {
	t.Setenv("LC_ALL", "")
	t.Setenv("LC_CTYPE", "")
	t.Setenv("LANG", "")
	t.Setenv(LocaleKey, "evil")
	if _, ok := EnvFromProcess()[LocaleKey]; ok {
		t.Fatal("the process variable reached the request")
	}
}

func TestLocaleKeyOnWire(t *testing.T) {
	r, err := DecodeRequest([]byte(`{"type":"unlock","environment":{"GBW_LC_CTYPE":"C.UTF-8"}}`))
	if err != nil || r.Env[LocaleKey] != "C.UTF-8" {
		t.Fatalf("%v %v", r, err)
	}
}
