package diff

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/testutil/seed"
)

func TestScenarioTable(t *testing.T) {
	nameRE := regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
	known := map[string]bool{}
	for _, g := range GroupOrder {
		known[g] = true
	}
	seen := map[string]bool{}
	scs := Scenarios()
	if len(scs) < 300 {
		t.Errorf("only %d scenarios", len(scs))
	}
	for _, sc := range scs {
		if !known[sc.Group] {
			t.Errorf("%s: unknown group", sc.Key())
		}
		if !nameRE.MatchString(sc.Name) {
			t.Errorf("%s: bad name", sc.Key())
		}
		if seen[sc.Key()] {
			t.Errorf("%s: duplicate", sc.Key())
		}
		seen[sc.Key()] = true
		switch sc.Account {
		case "alice", "bob", "carol":
		case "dave":
			if sc.Shared() {
				t.Errorf("%s: dave has a second factor and needs a private tree", sc.Key())
			}
			if !strings.HasPrefix(sc.Name, "2fa-") {
				t.Errorf("%s: scenario of dave without the prefix 2fa-", sc.Key())
			}
		default:
			t.Errorf("%s: bad account %q", sc.Key(), sc.Account)
		}
		if sc.Shape != nil && !sc.Random {
			t.Errorf("%s: shape without random", sc.Key())
		}
		if sc.Capture != "" && sc.Shape == nil {
			t.Errorf("%s: capture without shape", sc.Key())
		}
		pp := PinParams{Password: "x", Code: func() (string, error) { return "000000", nil }}
		if _, err := PinentryScript(sc.Pinentry, pp); err != nil {
			t.Errorf("%s: %v", sc.Key(), err)
		}
		for _, p := range sc.Prep {
			if len(p) > 0 && strings.HasPrefix(p[0], "pinentry=") {
				if _, err := PinentryScript(strings.TrimPrefix(p[0], "pinentry="), pp); err != nil {
					t.Errorf("%s: prep: %v", sc.Key(), err)
				}
			}
		}
		if sc.Group != "mutate" && sc.Mutates {
			t.Errorf("%s: mutating scenario outside the mutate group", sc.Key())
		}
		if len(sc.Args) == 0 && sc.Name != "no-args" {
			t.Errorf("%s: no args", sc.Key())
		}
	}
	for i := 1; i < len(scs); i++ {
		if scs[i-1].Group == "mutate" && scs[i].Group != "mutate" {
			t.Fatal("the mutate group is not last")
		}
	}
}

func TestEveryCommandAndFlagIsUsed(t *testing.T) {
	var all []string
	for _, sc := range Scenarios() {
		all = append(all, strings.Join(sc.Args, " "))
	}
	text := "\n" + strings.Join(all, "\n") + "\n"
	for _, want := range []string{
		"config show", "config set", "config unset", "register", "login", "unlock", "unlocked", "sync", "list", "ls ",
		"get ", "search ", "code ", "totp ", "add ", "generate ", "gen ", "edit ", "remove ", "rm ", "history ", "lock", "purge",
		"stop-agent", "gen-completions bash", "gen-completions zsh", "gen-completions fish", "gen-completions powershell",
		"gen-completions elvish", "gen-completions nushell", "gen-completions fig",
		"--fields", "--raw", "--full", "--field", "-f ", "--list-fields", "-l ", "--clipboard", "-c ", "--folder", "-i ",
		"--ignorecase", "--uri", "--no-symbols", "--only-numbers", "--nonconfusables", "--diceware", "--version", "--help",
	} {
		if !strings.Contains(text, want) && !strings.Contains(text, strings.TrimSpace(want)+"\n") {
			t.Errorf("no scenario uses %q", want)
		}
	}
}

func TestTOTPVectors(t *testing.T) {
	// RFC 6238 appendix B.
	cases := []struct {
		algo   string
		secret string
		unix   int64
		want   string
	}{
		{"SHA1", "12345678901234567890", 59, "94287082"},
		{"SHA256", "12345678901234567890123456789012", 59, "46119246"},
		{"SHA512", "1234567890123456789012345678901234567890123456789012345678901234", 59, "90693936"},
		{"SHA1", "12345678901234567890", 1111111109, "07081804"},
		{"SHA1", "12345678901234567890", 20000000000, "65353130"},
	}
	for _, c := range cases {
		s := &TOTPSpec{Secret: []byte(c.secret), Algo: c.algo, Digits: 8, Period: 30}
		if got := s.Code(time.Unix(c.unix, 0)); got != c.want {
			t.Errorf("%s at %d: %s, want %s", c.algo, c.unix, got, c.want)
		}
	}
}

func TestParseTOTP(t *testing.T) {
	bare, err := ParseTOTP("jbsw y3dp ehpk 3pxp")
	if err != nil || string(bare.Secret) != "Hello!\xde\xad\xbe\xef" || bare.Digits != 6 || bare.Period != 30 || bare.Algo != "SHA1" {
		t.Fatalf("bare: %+v %v", bare, err)
	}
	o, err := ParseTOTP("otpauth://totp/Example:a@b?secret=GEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8&period=60")
	if err != nil || o.Algo != "SHA256" || o.Digits != 8 || o.Period != 60 || string(o.Secret) != "1234567890" {
		t.Fatalf("otpauth: %+v %v", o, err)
	}
	st, err := ParseTOTP("steam://JBSWY3DPEHPK3PXP")
	if err != nil || st.Algo != "STEAM" || st.Digits != 5 {
		t.Fatalf("steam: %+v %v", st, err)
	}
	if code := st.Code(time.Unix(1700000000, 0)); len(code) != 5 || strings.Trim(code, steamAlphabet) != "" {
		t.Fatalf("steam code %q", code)
	}
	if _, err := ParseTOTP("https://example.com/x"); err == nil {
		t.Fatal("no error for a bad scheme")
	}
}

func TestShape(t *testing.T) {
	ok := map[string]Shape{"aB3!x": {"all", 5}, "aB3x": {"nosymbols", 4}, "0123": {"numbers", 4}, "3a6y": {"nonconf", 4},
		"drop-down yo-yo": {"diceware", 2}, "abacus zoom": {"diceware", 2}}
	for pw, s := range ok {
		if err := s.Check(pw); err != nil {
			t.Errorf("%q: %v", pw, err)
		}
	}
	bad := map[string]Shape{"aB3!": {"all", 5}, "aB3!x": {"nosymbols", 5}, "01a3": {"numbers", 4}, "1111": {"nonconf", 4},
		"a  b": {"diceware", 2}, "A b": {"diceware", 2}, "abacus notaword": {"diceware", 2}, "abacus": {"diceware", 2}}
	for pw, s := range bad {
		if s.Check(pw) == nil {
			t.Errorf("%q passes as %v", pw, s)
		}
	}
}

func testTable() *Table {
	return TableFromSeed(&seed.Result{
		Organizations: []seed.Organization{{ID: "00000000-0000-4000-8000-0000000000aa", Name: "gbw-org", CollectionID: "00000000-0000-4000-8000-0000000000ab"}},
		Accounts: []seed.Account{{
			Name: "alice", UserID: "00000000-0000-4000-8000-000000000001",
			Folders: []seed.Folder{{ID: "00000000-0000-4000-8000-000000000002", Name: "work"}},
			Ciphers: []seed.Cipher{
				{ID: "00000000-0000-4000-8000-000000000003", FolderID: "00000000-0000-4000-8000-000000000002",
					Item: seed.Item{Name: "github", Login: &seed.Login{Username: "foo"}}},
				{ID: "00000000-0000-4000-8000-000000000004", Item: seed.Item{Name: "github", Login: &seed.Login{Username: "foo"}}},
				{ID: "00000000-0000-4000-8000-000000000005", Item: seed.Item{Name: "k", SSHKey: &seed.SSHKey{PublicKey: "ssh-rsa AAAA", PrivateKey: "-----\nkey\n-----", KeyFingerprint: "SHA256:xyz"}}},
			},
		}},
	})
}

func TestTable(t *testing.T) {
	tb := testTable()
	in := "id 00000000-0000-4000-8000-000000000003 and 00000000-0000-4000-8000-000000000004 UPPER 00000000-0000-4000-8000-0000000000AA hex 00000000000040008000000000000003 other 11111111-2222-4333-8444-555555555555\n"
	out := string(tb.Normalize([]byte(in)))
	want := "id <id:alice/work/github@foo> and <id:alice/github@foo> UPPER <ID:org/gbw-org:org> hex <idhex:alice/work/github@foo> other 11111111-2222-4333-8444-555555555555\n"
	if out != want {
		t.Fatalf("got  %q\nwant %q", out, want)
	}
	back, err := tb.Expand("<id:alice/work/github@foo>")
	if err != nil || back != "00000000-0000-4000-8000-000000000003" {
		t.Fatalf("expand: %q %v", back, err)
	}
	if up, _ := tb.Expand("<IDHEX:alice/github@foo>"); up != "00000000000040008000000000000004" {
		t.Fatalf("expand IDHEX: %q", up)
	}
	if _, err := tb.Expand("<id:nobody>"); err == nil {
		t.Fatal("unknown token has no error")
	}
	js := string(tb.Normalize([]byte(`"private_key": "-----\nkey\n-----", "x": "ssh-rsa AAAA"`)))
	if !strings.Contains(js, "<random:k:private_key>") || !strings.Contains(js, "<random:k:public_key>") {
		t.Fatalf("rsa literals: %s", js)
	}
	m, err := tb.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	tb2, err := UnmarshalTable(m)
	if err != nil {
		t.Fatal(err)
	}
	if string(tb2.Normalize([]byte(in))) != want {
		t.Fatal("table changed in the JSON round trip")
	}
	if err := tb.Learn("alice", []byte(`[{"id":"00000000-0000-4000-8000-000000000009","name":"new","user":null,"folder":"f"}]`)); err != nil {
		t.Fatal(err)
	}
	if got := string(tb.Normalize([]byte("00000000-0000-4000-8000-000000000009"))); got != "<id:alice/f/new>" {
		t.Fatalf("learned: %s", got)
	}
	// Two new entries with the same name would get their suffix in the order of the server answer.
	two := `[{"id":"00000000-0000-4000-8000-00000000000a","name":"dup","user":null,"folder":null},` +
		`{"id":"00000000-0000-4000-8000-00000000000b","name":"dup","user":null,"folder":null}]`
	if err := tb.Learn("alice", []byte(two)); err == nil {
		t.Fatal("two new entries with one name are accepted")
	}
	// One new entry whose name is taken gets the suffix #2.
	if err := tb.Learn("alice", []byte(`[{"id":"00000000-0000-4000-8000-00000000000c","name":"new","user":null,"folder":"f"}]`)); err != nil {
		t.Fatal(err)
	}
	if got := string(tb.Normalize([]byte("00000000-0000-4000-8000-00000000000c"))); got != "<id:alice/f/new#2>" {
		t.Fatalf("suffix: %s", got)
	}
}

func TestSlug(t *testing.T) {
	for in, want := range map[string]string{"Hello, World": "hello-world", "a.b": "a.b", "--x--": "x", "Café": "caf"} {
		if got := slug(in); got != want {
			t.Errorf("slug(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestJSONEscape(t *testing.T) {
	if got := jsonEscape("a<b>&\"c\\\n"); got != `a<b>&\"c\\\n` {
		t.Fatalf("%s", got)
	}
}

func TestSweepStaleRunners(t *testing.T) {
	base := t.TempDir()
	mk := func(name, owner string) (dir string, cmd *exec.Cmd) {
		dir = filepath.Join(base, name)
		run := filepath.Join(dir, "run", "x")
		if err := os.MkdirAll(run, 0o700); err != nil {
			t.Fatal(err)
		}
		cmd = exec.Command("sleep", "60")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
		if err := os.WriteFile(filepath.Join(run, "pidfile"), []byte(strconv.Itoa(cmd.Process.Pid)), 0o600); err != nil {
			t.Fatal(err)
		}
		if owner != "" {
			if err := os.WriteFile(filepath.Join(dir, ownerFile), []byte(owner), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return dir, cmd
	}
	dead := exec.Command("true")
	if err := dead.Run(); err != nil {
		t.Fatal(err)
	}
	staleDir, staleCmd := mk("gd-stale", strconv.Itoa(dead.Process.Pid))
	liveDir, liveCmd := mk("gd-live", strconv.Itoa(os.Getpid()))
	freshDir, freshCmd := mk("gd-noowner", "")
	SweepStaleRunners(base)
	if _, err := os.Stat(staleDir); err == nil {
		t.Error("the tree of a dead owner stays")
	}
	for _, d := range []string{liveDir, freshDir} {
		if _, err := os.Stat(d); err != nil {
			t.Errorf("%s was removed: %v", d, err)
		}
	}
	waited := make(chan error, 1)
	go func() { waited <- staleCmd.Wait() }()
	select {
	case <-waited:
	case <-time.After(5 * time.Second):
		t.Error("the agent of a dead owner is still running")
	}
	for _, c := range []*exec.Cmd{liveCmd, freshCmd} {
		if err := syscall.Kill(c.Process.Pid, 0); err != nil {
			t.Errorf("an agent of a live or fresh tree was killed: %v", err)
		}
	}
}
