// Package scripts_test runs the helper scripts in bin/ against fake programs.
package scripts_test

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const prelude = `FAKE=$FAKE_DIR
ts=$(date +%s%N)
rec() {
	name=$1
	shift
	{
		printf '%s\000%s\000' "$name" "$#"
		for a in "$@"; do printf '%s\000' "$a"; done
		printf '%s\000' "$$"
	} > "$FAKE/rec.$ts.$$"
}
lookup() { # $1 map file, $2 key
	tab=$(printf '\t')
	while IFS=$tab read -r k f; do
		if [ "$k" = "$2" ]; then cat "$FAKE/$f"; return 0; fi
	done < "$FAKE/$1"
	return 1
}
`

var stubs = map[string]string{
	"gbw": `
rec gbw "$@"
case $1 in
list)
	case $* in
	"list --fields id") cat "$FAKE/list.ids" ;;
	*) cat "$FAKE/list.out" ;;
	esac
	;;
get)
	shift
	field=''
	while [ $# -gt 0 ] && [ "$1" != -- ]; do
		[ "$1" != --field ] || field=$2@
		shift
	done
	shift
	key=''
	for a in "$@"; do key=$key${key:+|}$a; done
	lookup get.map "$field$key" || exit 1
	;;
add) cat > "$FAKE/stdin.$$" ;;
esac
`,
	"fzf": `
rec fzf "$@"
cat > "$FAKE/stdin.$$"
grep -F -m1 -e "$FZF_PICK" "$FAKE/stdin.$$"
`,
	"rofi": `
rec rofi "$@"
cat > "$FAKE/stdin.$$"
n=$(grep -nF -m1 -e "$ROFI_PICK" "$FAKE/stdin.$$" | cut -d: -f1)
[ -n "$n" ] || exit 1
echo $((n - 1))
`,
	"xclip": `
rec xclip "$@"
cat > "$FAKE/stdin.$$"
`,
	"secret-tool": `
rec secret-tool "$@"
case $1 in
lookup)
	[ -z "${KEYRING_FAIL:-}" ] || exit "$KEYRING_FAIL"
	[ -f "$FAKE/keyring" ] || exit 1
	cat "$FAKE/keyring"
	;;
store)
	cat > "$FAKE/stdin.$$"
	cp "$FAKE/stdin.$$" "$FAKE/keyring"
	;;
clear) rm -f "$FAKE/keyring" ;;
esac
`,
	"pinentry": `
rec pinentry "$@"
printf 'OK Pleased to meet you\n'
while IFS= read -r line; do
	printf '%s\n' "$line" >> "$FAKE/stdin.$$"
	case $line in
	GETPIN)
		if [ -n "${PINENTRY_CANCEL:-}" ]; then
			printf 'ERR 83886179 Operation cancelled\n'
		else
			printf 'D %s\n' "$PINENTRY_D"
			for more in ${PINENTRY_MORE:-}; do printf 'D %s\n' "$more"; done
			printf 'OK\n'
		fi
		;;
	*) printf 'OK\n' ;;
	esac
done
`,
	"pass": `
rec pass "$@"
case $1 in
git) cat "$FAKE/pass.list" ;;
show)
	shift
	[ "$1" != -- ] || shift
	lookup pass.map "$1" || exit 1
	;;
esac
`,
}

type call struct {
	name  string
	args  []string
	stdin string
}

type env struct {
	t    *testing.T
	fake string
	bin  string
	work string
	n    int
}

func repoFile(t *testing.T, parts ...string) string {
	t.Helper()
	p := filepath.Join(append([]string{"..", ".."}, parts...)...)
	abs, err := filepath.Abs(p)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

func shebangInterpreter(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	line, _, _ := strings.Cut(string(data), "\n")
	if !strings.HasPrefix(line, "#!") {
		t.Fatalf("%s: no shebang", path)
	}
	return strings.Fields(line[2:])[0]
}

func newEnv(t *testing.T) *env {
	t.Helper()
	for _, sh := range []string{"/bin/sh", "/bin/bash"} {
		if _, err := os.Stat(sh); err != nil {
			t.Skipf("%s not available", sh)
		}
	}
	root := t.TempDir()
	e := &env{t: t, fake: filepath.Join(root, "fake"), bin: filepath.Join(root, "bin"), work: filepath.Join(root, "work")}
	for _, d := range []string{e.fake, e.bin, e.work} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range stubs {
		src := "#!/bin/sh\n" + prelude + body
		if err := os.WriteFile(filepath.Join(e.bin, name), []byte(src), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func (e *env) write(name, content string) {
	e.t.Helper()
	if err := os.WriteFile(filepath.Join(e.fake, name), []byte(content), 0o644); err != nil {
		e.t.Fatal(err)
	}
}

// mapEntry adds a canned reply for the fake gbw get (or for pass show).
func (e *env) mapEntry(mapFile, key, reply string) {
	e.t.Helper()
	e.n++
	file := "reply." + strconv.Itoa(e.n)
	e.write(file, reply)
	f, err := os.OpenFile(filepath.Join(e.fake, mapFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		e.t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(key + "\t" + file + "\n"); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) run(script, stdin string, extra []string, args ...string) (string, string, int) {
	e.t.Helper()
	path := repoFile(e.t, "bin", script)
	interp := shebangInterpreter(e.t, path)
	if _, err := os.Stat(interp); err != nil {
		e.t.Skipf("%s not available", interp)
	}
	cmd := exec.Command(path, args...)
	cmd.Dir = e.work
	cmd.Env = append([]string{
		"PATH=" + e.bin + ":" + os.Getenv("PATH"),
		"HOME=" + e.work,
		"FAKE_DIR=" + e.fake,
	}, extra...)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		e.t.Fatal(err)
	}
	return out.String(), errb.String(), code
}

func (e *env) calls() []call {
	e.t.Helper()
	matches, err := filepath.Glob(filepath.Join(e.fake, "rec.*"))
	if err != nil {
		e.t.Fatal(err)
	}
	sort.Strings(matches)
	var calls []call
	for _, m := range matches {
		data, err := os.ReadFile(m)
		if err != nil {
			e.t.Fatal(err)
		}
		f := strings.Split(string(data), "\x00")
		f = f[:len(f)-1]
		n, err := strconv.Atoi(f[1])
		if err != nil || len(f) != n+3 {
			e.t.Fatalf("bad record %q", data)
		}
		c := call{name: f[0], args: f[2 : 2+n]}
		if in, err := os.ReadFile(filepath.Join(e.fake, "stdin."+f[2+n])); err == nil {
			c.stdin = string(in)
		}
		calls = append(calls, c)
	}
	return calls
}

func (e *env) callsOf(name string) []call {
	var out []call
	for _, c := range e.calls() {
		if c.name == name {
			out = append(out, c)
		}
	}
	return out
}

func eq(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (e *env) wantArgs(c call, want ...string) {
	e.t.Helper()
	if !eq(c.args, want) {
		e.t.Errorf("%s args = %q, want %q", c.name, c.args, want)
	}
}

func (e *env) marker() string { return filepath.Join(e.work, "MARKER") }

func (e *env) noMarker() {
	e.t.Helper()
	if _, err := os.Stat(e.marker()); err == nil {
		e.t.Fatal("hostile name executed code: marker file exists")
	}
}

func TestSyntax(t *testing.T) {
	e := newEnv(t)
	for _, s := range []string{"git-credential-gbw", "gbw-fzf", "gbw-rofi", "gbw-pinentry-keyring", "pass-import"} {
		path := repoFile(t, "bin", s)
		interp := shebangInterpreter(t, path)
		if _, err := os.Stat(interp); err != nil {
			t.Errorf("%s: interpreter %s missing", s, interp)
			continue
		}
		if out, err := exec.Command(interp, "-n", path).CombinedOutput(); err != nil {
			t.Errorf("%s -n %s: %v\n%s", interp, s, err, out)
		}
		st, err := os.Stat(path)
		// A checkout with umask 002 gives mode 775.
		if err != nil {
			t.Errorf("%s: %v", s, err)
		} else if st.Mode().Perm()&0o113 != 0o111 {
			t.Errorf("%s: mode %v is not executable for all or is world-writable", s, st.Mode().Perm())
		}
		data, _ := os.ReadFile(path)
		if !strings.Contains(string(data), "Based on rbw's "+strings.Replace(s, "gbw", "rbw", 1)+" (MIT, Copyright (c) 2021 by Jesse Luehrs)") && s != "pass-import" {
			t.Errorf("%s: header missing", s)
		}
	}
	_ = e
}

func TestShellcheck(t *testing.T) {
	sc, err := exec.LookPath("shellcheck")
	if err != nil {
		t.Skip("shellcheck not installed")
	}
	for _, s := range []string{"git-credential-gbw", "gbw-fzf", "gbw-rofi", "gbw-pinentry-keyring", "pass-import"} {
		if out, err := exec.Command(sc, repoFile(t, "bin", s)).CombinedOutput(); err != nil {
			t.Errorf("shellcheck %s:\n%s", s, out)
		}
	}
}

func goldenStdout(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(repoFile(t, "test", "golden", "rbw", "get", name+".golden"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	_, s, ok := strings.Cut(s, "-- stdout --\n")
	if !ok {
		t.Fatal("no stdout section")
	}
	s, _, _ = strings.Cut(s, "-- stderr --\n")
	return s
}

func TestGitCredential(t *testing.T) {
	const input = "protocol=https\nhost=example.com\nusername=foo\n"
	t.Run("order", func(t *testing.T) {
		e := newEnv(t)
		out, _, code := e.run("git-credential-gbw", input, nil, "get")
		if code == 0 || out != "" {
			t.Errorf("code %d out %q, want failure without output", code, out)
		}
		var got [][]string
		for _, c := range e.callsOf("gbw") {
			got = append(got, c.args)
		}
		want := [][]string{
			{"get", "--", "https://example.com", "foo"},
			{"get", "--", "https://example.com"},
			{"get", "--", "example.com", "foo"},
			{"get", "--", "example.com"},
			{"get", "--", "example", "foo"},
			{"get", "--", "example"},
			{"get", "--", "example", "foo"},
			{"get", "--", "example"},
		}
		if len(got) != len(want) {
			t.Fatalf("calls %q, want %q", got, want)
		}
		for i := range want {
			if !eq(got[i], want[i]) {
				t.Errorf("call %d = %q, want %q", i, got[i], want[i])
			}
		}
	})
	t.Run("output", func(t *testing.T) {
		e := newEnv(t)
		e.mapEntry("get.map", "example.com|foo", "pw-uri\n")
		e.mapEntry("get.map", "username@example.com|foo", "u\n")
		e.mapEntry("get.map", "uris@example.com|foo", "https://multi-a.example.com\nhttps://multi-b.example.com/b\nandroidapp://com.example.app\n")
		out, _, code := e.run("git-credential-gbw", input, nil, "get")
		if code != 0 {
			t.Fatalf("exit %d", code)
		}
		want := "password=pw-uri\nusername=u\nhost=https://multi-a.example.com\nhost=https://multi-b.example.com/b\nhost=androidapp://com.example.app\n"
		if out != want {
			t.Errorf("output %q, want %q", out, want)
		}
	})
	t.Run("no username", func(t *testing.T) {
		e := newEnv(t)
		e.mapEntry("get.map", "https://example.com/p", "pw-bob-github\n")
		e.mapEntry("get.map", "uris@https://example.com/p", "https://github.com\n")
		out, _, code := e.run("git-credential-gbw", "protocol=https\nhost=example.com\npath=p\n", nil, "get")
		if code != 0 || out != "password=pw-bob-github\nhost=https://github.com\n" {
			t.Errorf("code %d output %q", code, out)
		}
	})
	t.Run("line break in a value", func(t *testing.T) {
		for name, m := range map[string][3]string{
			"password":    {"pw\nusername=evil\n", "u\n", "https://a.example\n"},
			"password CR": {"pw\rusername=evil\n", "u\n", "https://a.example\n"},
			"username":    {"pw\n", "u\nhost=evil.com\n", "https://a.example\n"},
			"username CR": {"pw\n", "u\rhost=evil.com\n", "https://a.example\n"},
		} {
			t.Run(name, func(t *testing.T) {
				e := newEnv(t)
				e.mapEntry("get.map", "example.com|foo", m[0])
				e.mapEntry("get.map", "username@example.com|foo", m[1])
				e.mapEntry("get.map", "uris@example.com|foo", m[2])
				out, stderr, code := e.run("git-credential-gbw", input, nil, "get")
				if code == 0 || out != "" || !strings.Contains(stderr, "line break") {
					t.Errorf("code %d out %q stderr %q, want a refusal without output", code, out, stderr)
				}
			})
		}
	})
	t.Run("uri with a CR is dropped", func(t *testing.T) {
		e := newEnv(t)
		e.mapEntry("get.map", "example.com|foo", "pw\n")
		e.mapEntry("get.map", "uris@example.com|foo", "https://a.example\nhttps://b\rhost=evil\nhttps://c.example\n")
		out, _, code := e.run("git-credential-gbw", input, nil, "get")
		if code != 0 || out != "password=pw\nhost=https://a.example\nhost=https://c.example\n" {
			t.Errorf("code %d out %q", code, out)
		}
	})
	t.Run("other verbs", func(t *testing.T) {
		e := newEnv(t)
		for _, verb := range []string{"store", "erase", ""} {
			var args []string
			if verb != "" {
				args = []string{verb}
			}
			out, _, code := e.run("git-credential-gbw", input, nil, args...)
			if code != 0 || out != "" {
				t.Errorf("verb %q: code %d out %q", verb, code, out)
			}
		}
		if n := len(e.callsOf("gbw")); n != 0 {
			t.Errorf("%d gbw calls, want 0", n)
		}
	})
	t.Run("hostile", func(t *testing.T) {
		e := newEnv(t)
		evil := "$(touch " + e.marker() + ")"
		in := "protocol=https\nhost=-h`touch " + e.marker() + "`.*\nusername=" + evil + " \"'q\npath=*/ x\n"
		e.run("git-credential-gbw", in, nil, "get")
		e.noMarker()
		calls := e.callsOf("gbw")
		if len(calls) == 0 {
			t.Fatal("no gbw call")
		}
		for _, c := range calls {
			if len(c.args) < 3 || c.args[0] != "get" || c.args[1] != "--" {
				t.Errorf("bad args %q", c.args)
			}
		}
		e.wantArgs(calls[0], "get", "--", "https://-h`touch "+e.marker()+"`.*/*/ x", evil+" \"'q")
	})
}

const (
	id1 = "11111111-1111-1111-1111-111111111111"
	id2 = "22222222-2222-2222-2222-222222222222"
	id3 = "33333333-3333-3333-3333-333333333333"
	id4 = "44444444-4444-4444-4444-444444444444"
	id5 = "55555555-5555-5555-5555-555555555555"
)

func hostileName(e *env) string {
	return "-n $(touch " + e.marker() + ") `touch " + e.marker() + "` \"q' *?[a]"
}

func idList(ids ...string) string { return strings.Join(ids, "\n") + "\n" }

func listOutput(e *env) string {
	return strings.Join([]string{
		id1 + "\tgithub\tbob\tWork",
		id2 + "\t" + hostileName(e) + "\t-u s\t-f",
		id3 + "\tbare\t\t",
		id4 + "\ttab\tname\tuser\tfolder",
		id5 + "\tnew\nline\tu\tf",
	}, "\n") + "\n"
}

func TestFzf(t *testing.T) {
	e := newEnv(t)
	e.write("list.out", listOutput(e))
	e.write("list.ids", idList(id1, id2, id3, id4, id5))
	e.mapEntry("get.map", id1, "pw1\n")
	e.mapEntry("get.map", id2, "pw2\n")

	out, stderr, code := e.run("gbw-fzf", "", []string{"FZF_PICK=github"})
	if code != 0 || out != "pw1\n" {
		t.Fatalf("code %d out %q stderr %q", code, out, stderr)
	}
	if n := strings.Count(stderr, "skip"); n != 3 {
		t.Errorf("%d skip warnings, want 3: %q", n, stderr)
	}
	calls := e.calls()
	e.wantArgs(calls[0], "list", "--fields", "id")
	e.wantArgs(calls[1], "list", "--fields", "id,name,user,folder")
	if calls[2].name != "fzf" {
		t.Fatalf("third call %s", calls[2].name)
	}
	e.wantArgs(calls[2], "--delimiter=\t", "--with-nth=1")
	lines := strings.Split(strings.TrimSuffix(calls[2].stdin, "\n"), "\n")
	sort.Strings(lines)
	want := []string{
		"Work/github/bob\t" + id1,
		"-f/" + hostileName(e) + "/-u s\t" + id2,
		"bare\t" + id3,
	}
	sort.Strings(want)
	if !eq(lines, want) {
		t.Errorf("fzf stdin %q, want %q", lines, want)
	}
	e.wantArgs(calls[3], "get", "--", id1)

	t.Run("hostile pick", func(t *testing.T) {
		out, _, code := e.run("gbw-fzf", "", []string{"FZF_PICK=touch"})
		if code != 0 || out != "pw2\n" {
			t.Fatalf("code %d out %q", code, out)
		}
		e.noMarker()
		all := e.callsOf("gbw")
		e.wantArgs(all[len(all)-1], "get", "--", id2)
	})
	t.Run("cancel", func(t *testing.T) {
		before := len(e.callsOf("gbw"))
		_, _, code := e.run("gbw-fzf", "", []string{"FZF_PICK=no such line"})
		if code == 0 || len(e.callsOf("gbw")) != before+2 {
			t.Errorf("code %d, want failure without a get call", code)
		}
	})
}

func TestRofi(t *testing.T) {
	e := newEnv(t)
	e.write("list.out", listOutput(e))
	e.write("list.ids", idList(id1, id2, id3, id4, id5))
	e.mapEntry("get.map", id1, "pw1\n")
	e.mapEntry("get.map", id2, "pw2\n")

	_, stderr, code := e.run("gbw-rofi", "", []string{"ROFI_PICK=Work/github/bob"})
	if code != 0 {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
	if n := strings.Count(stderr, "skip"); n != 3 {
		t.Errorf("%d skip warnings, want 3: %q", n, stderr)
	}
	calls := e.calls()
	e.wantArgs(calls[0], "list", "--fields", "id")
	e.wantArgs(calls[1], "list", "--fields", "id,name,user,folder")
	var rofi, get, xclip *call
	for i := range calls {
		switch calls[i].name {
		case "rofi":
			rofi = &calls[i]
		case "xclip":
			xclip = &calls[i]
		}
		if calls[i].name == "gbw" && calls[i].args[0] == "get" {
			get = &calls[i]
		}
	}
	if rofi == nil || get == nil || xclip == nil {
		t.Fatalf("missing calls: %q", calls)
	}
	e.wantArgs(*rofi, "-dmenu", "-format", "i")
	e.wantArgs(*get, "get", "--", id1)
	e.wantArgs(*xclip, "-l", "1")
	if xclip.stdin != "pw1\n" {
		t.Errorf("xclip stdin %q", xclip.stdin)
	}
	if strings.Contains(rofi.stdin, id1) || strings.Count(rofi.stdin, "\n") != 3 {
		t.Errorf("rofi stdin %q", rofi.stdin)
	}

	_, _, code = e.run("gbw-rofi", "", []string{"ROFI_PICK=touch"})
	if code != 0 {
		t.Errorf("hostile pick: code %d", code)
	}
	e.noMarker()
	all := e.callsOf("gbw")
	e.wantArgs(all[len(all)-1], "get", "--", id2)
}

func pinentryDialogue(prompt string) string {
	return "SETTITLE gbw\nSETPROMPT " + prompt + "\nSETDESC Unlock\nGETPIN\nBYE\n"
}

func noSecretInArgs(t *testing.T, e *env, secret string) {
	t.Helper()
	for _, c := range e.calls() {
		for _, a := range c.args {
			if strings.Contains(a, secret) {
				t.Errorf("secret in argv of %s", c.name)
			}
		}
	}
}

func TestPinentryKeyring(t *testing.T) {
	const raw = "p%ss\nword%0A\r"
	const enc = "p%25ss%0Aword%250A%0D"
	greeting := "OK\nOK\nOK\nOK\n"
	attrs := func(profile string) []string {
		return []string{"application", "gbw", "profile", profile, "type", "master_password"}
	}

	t.Run("hit", func(t *testing.T) {
		e := newEnv(t)
		e.write("keyring", raw)
		out, _, code := e.run("gbw-pinentry-keyring", pinentryDialogue("Master Password"), nil)
		want := greeting + "D " + enc + "\nOK\nOK closing connection\n"
		if code != 0 || out != want {
			t.Errorf("code %d out %q, want %q", code, out, want)
		}
		if n := len(e.callsOf("pinentry")); n != 0 {
			t.Errorf("pinentry called %d times", n)
		}
		e.wantArgs(e.callsOf("secret-tool")[0], append([]string{"lookup"}, attrs("gbw")...)...)
	})
	t.Run("hit with profile", func(t *testing.T) {
		e := newEnv(t)
		e.write("keyring", "x")
		e.run("gbw-pinentry-keyring", pinentryDialogue("Master Password"), []string{"GBW_PROFILE=work"})
		e.wantArgs(e.callsOf("secret-tool")[0], append([]string{"lookup"}, attrs("gbw-work")...)...)
	})
	t.Run("locale option goes to the real pinentry", func(t *testing.T) {
		e := newEnv(t)
		in := "OPTION lc-ctype=fr_FR.UTF-8\nOPTION other=x\nSETPROMPT Security key PIN\nGETPIN\nBYE\n"
		out, _, code := e.run("gbw-pinentry-keyring", in, []string{"PINENTRY_D=1234"})
		if want := "OK\nOK\nOK\nOK\nD 1234\nOK\nOK closing connection\n"; code != 0 || out != want {
			t.Errorf("code %d out %q, want %q", code, out, want)
		}
		pe := e.callsOf("pinentry")
		if len(pe) != 1 {
			t.Fatalf("%d pinentry calls", len(pe))
		}
		if want := "OPTION lc-ctype=fr_FR.UTF-8\nSETPROMPT Security key PIN\nGETPIN\n"; pe[0].stdin != want {
			t.Errorf("pinentry stdin %q, want %q", pe[0].stdin, want)
		}
	})
	t.Run("miss", func(t *testing.T) {
		e := newEnv(t)
		out, _, code := e.run("gbw-pinentry-keyring", pinentryDialogue("Master Password"),
			[]string{"PINENTRY_D=" + enc, "GBW_PROFILE=work"}, "--ttyname", "/dev/pts/9")
		want := greeting + "D " + enc + "\nOK\nOK closing connection\n"
		if code != 0 || out != want {
			t.Errorf("code %d out %q, want %q", code, out, want)
		}
		pe := e.callsOf("pinentry")
		if len(pe) != 1 {
			t.Fatalf("%d pinentry calls", len(pe))
		}
		e.wantArgs(pe[0], "--ttyname", "/dev/pts/9")
		wantIn := "SETTITLE gbw\nSETPROMPT Master Password\nSETDESC Please enter the master password for 'gbw-work'\nGETPIN\n"
		if pe[0].stdin != wantIn {
			t.Errorf("pinentry stdin %q, want %q", pe[0].stdin, wantIn)
		}
		var store *call
		for _, c := range e.callsOf("secret-tool") {
			if c.args[0] == "store" {
				store = &c
			}
		}
		if store == nil {
			t.Fatal("no store call")
		}
		e.wantArgs(*store, append([]string{"store", "--label=gbw-work master password"}, attrs("gbw-work")...)...)
		if store.stdin != raw {
			t.Errorf("stored %q, want %q", store.stdin, raw)
		}
		noSecretInArgs(t, e, "p%ss")
	})
	t.Run("secret in several D lines", func(t *testing.T) {
		e := newEnv(t)
		out, _, code := e.run("gbw-pinentry-keyring", pinentryDialogue("Master Password"),
			[]string{"PINENTRY_D=ab%0Ac", "PINENTRY_MORE=de f%25g"})
		if code != 0 || out != greeting+"D ab%0Acdef%25g\nOK\nOK closing connection\n" {
			t.Errorf("code %d out %q", code, out)
		}
		var store *call
		for _, c := range e.callsOf("secret-tool") {
			if c.args[0] == "store" {
				store = &c
			}
		}
		if store == nil || store.stdin != "ab\ncdef%g" {
			t.Errorf("store %+v, want the joined secret", store)
		}
	})
	t.Run("long secret", func(t *testing.T) {
		e := newEnv(t)
		long := strings.Repeat("a", 249) + "%0A" + strings.Repeat("b", 300)
		e.write("keyring", strings.Repeat("a", 249)+"\n"+strings.Repeat("b", 300))
		out, _, code := e.run("gbw-pinentry-keyring", pinentryDialogue("Master Password"), nil)
		var joined string
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, "D ") {
				if len(l) > 252 {
					t.Errorf("D line of %d bytes", len(l))
				}
				joined += l[2:]
			}
		}
		if code != 0 || joined != long {
			t.Errorf("code %d joined %q, want %q", code, joined, long)
		}
	})
	t.Run("keyring failure", func(t *testing.T) {
		e := newEnv(t)
		out, _, _ := e.run("gbw-pinentry-keyring", pinentryDialogue("Master Password"),
			[]string{"PINENTRY_D=abc", "KEYRING_FAIL=2"})
		if !strings.Contains(out, "D abc\nOK\n") {
			t.Errorf("out %q", out)
		}
		for _, c := range e.callsOf("secret-tool") {
			if c.args[0] == "store" {
				t.Error("stored after a keyring failure")
			}
		}
	})
	t.Run("wrong password", func(t *testing.T) {
		e := newEnv(t)
		e.write("keyring", "stale")
		in := "SETTITLE gbw\nSETPROMPT Master Password\nSETDESC Unlock\nSETERROR Password is incorrect\nGETPIN\nBYE\n"
		out, _, _ := e.run("gbw-pinentry-keyring", in, []string{"PINENTRY_D=fresh"})
		if !strings.Contains(out, "D fresh\nOK\n") || strings.Contains(out, "stale") {
			t.Errorf("out %q", out)
		}
		data, _ := os.ReadFile(filepath.Join(e.fake, "keyring"))
		if string(data) != "fresh" {
			t.Errorf("keyring %q", data)
		}
		pe := e.callsOf("pinentry")
		if len(pe) != 1 || !strings.Contains(pe[0].stdin, "SETERROR Password is incorrect\n") {
			t.Errorf("pinentry calls %+v", pe)
		}
	})
	t.Run("cancel", func(t *testing.T) {
		e := newEnv(t)
		out, _, _ := e.run("gbw-pinentry-keyring", pinentryDialogue("Master Password"), []string{"PINENTRY_CANCEL=1"})
		want := greeting + "ERR 83886179 Operation cancelled\nOK closing connection\n"
		if out != want {
			t.Errorf("out %q, want %q", out, want)
		}
		if _, err := os.Stat(filepath.Join(e.fake, "keyring")); err == nil {
			t.Error("keyring written after cancel")
		}
	})
	t.Run("other prompt", func(t *testing.T) {
		e := newEnv(t)
		e.write("keyring", "secret")
		out, _, _ := e.run("gbw-pinentry-keyring", pinentryDialogue("Code"), []string{"PINENTRY_D=123456"})
		if !strings.Contains(out, "D 123456\nOK\n") {
			t.Errorf("out %q", out)
		}
		if n := len(e.callsOf("secret-tool")); n != 0 {
			t.Errorf("secret-tool called %d times", n)
		}
	})
	t.Run("unknown command", func(t *testing.T) {
		e := newEnv(t)
		out, _, _ := e.run("gbw-pinentry-keyring", "FOO bar\nBYE\n", nil)
		if out != "OK\nERR 83886355 Unknown command\nOK closing connection\n" {
			t.Errorf("out %q", out)
		}
	})
	t.Run("clear", func(t *testing.T) {
		e := newEnv(t)
		e.write("keyring", "secret")
		_, _, code := e.run("gbw-pinentry-keyring", "", []string{"GBW_PROFILE=work"}, "--clear")
		if code != 0 {
			t.Errorf("code %d", code)
		}
		e.wantArgs(e.callsOf("secret-tool")[0], append([]string{"clear"}, attrs("gbw-work")...)...)
		if _, err := os.Stat(filepath.Join(e.fake, "keyring")); err == nil {
			t.Error("keyring still present")
		}
	})
	t.Run("help", func(t *testing.T) {
		e := newEnv(t)
		out, _, code := e.run("gbw-pinentry-keyring", "", nil, "--help")
		if code != 0 || !strings.Contains(out, "Usage: gbw-pinentry-keyring") {
			t.Errorf("code %d out %q", code, out)
		}
	})
}

func TestPassImport(t *testing.T) {
	e := newEnv(t)
	files := []string{
		"web/github.com/alice.gpg",
		"mail/bob.gpg",
		"a/b/c/d.gpg",
		"-dash/$(touch MARKER)/us er.gpg",
		".gpg-id",
		`"quoted\ttab.gpg"`,
	}
	e.write("pass.list", strings.Join(files, "\n")+"\n")
	e.mapEntry("pass.map", "web/github.com/alice", "pw1\nnote line\n")
	e.mapEntry("pass.map", "mail/bob", "pw2\n")
	e.mapEntry("pass.map", "a/b/c/d", "pw3\n")
	e.mapEntry("pass.map", "-dash/$(touch MARKER)/us er", "pw4\n")

	out, stderr, code := e.run("pass-import", "", []string{"VISUAL=vi"})
	if code != 0 {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
	e.noMarker()
	if !strings.Contains(stderr, "skip a path that git quotes") {
		t.Errorf("stderr %q", stderr)
	}
	if !strings.HasPrefix(out, "web/github.com/alice\n") {
		t.Errorf("stdout %q", out)
	}
	pc := e.callsOf("pass")
	e.wantArgs(pc[0], "git", "-c", "core.quotePath=false", "ls-files")
	e.wantArgs(pc[1], "show", "--", "web/github.com/alice")

	type want struct {
		args  []string
		stdin string
	}
	wants := []want{
		{[]string{"add", "--uri=github.com", "--folder=web", "--", "github.com", "alice"}, "pw1\nnote line\n"},
		{[]string{"add", "--", "mail", "bob"}, "pw2\n"},
		{[]string{"add", "--folder=a/b", "--", "c", "d"}, "pw3\n"},
		{[]string{"add", "--folder=-dash", "--", "$(touch MARKER)", "us er"}, "pw4\n"},
	}
	var adds []call
	for _, c := range e.callsOf("gbw") {
		adds = append(adds, c)
	}
	if len(adds) != len(wants) {
		t.Fatalf("%d gbw calls, want %d: %q", len(adds), len(wants), adds)
	}
	for i, w := range wants {
		e.wantArgs(adds[i], w.args...)
		if adds[i].stdin != w.stdin {
			t.Errorf("add %d stdin %q, want %q", i, adds[i].stdin, w.stdin)
		}
	}
}

// forgedList is the output of `gbw list` when the name of the entry id1 holds a line break and a forged row with
// the id of the entry id2.
func forgedList() (list, ids string) {
	list = id1 + "\tx\n" + id2 + "\tforged\tu\tf\t\t\n" +
		id2 + "\treal\tu\tf\n" +
		id3 + "\tgood\tu\tf\n"
	return list, idList(id1, id2, id3)
}

func TestFzfForgedRow(t *testing.T) {
	e := newEnv(t)
	list, ids := forgedList()
	e.write("list.out", list)
	e.write("list.ids", ids)
	e.mapEntry("get.map", id3, "pw3\n")
	out, stderr, code := e.run("gbw-fzf", "", []string{"FZF_PICK=good"})
	if code != 0 || out != "pw3\n" {
		t.Fatalf("code %d out %q stderr %q", code, out, stderr)
	}
	for _, c := range e.calls() {
		if c.name == "fzf" && (strings.Contains(c.stdin, "forged") || strings.Contains(c.stdin, "real")) {
			t.Errorf("an ambiguous id is in the picker: %q", c.stdin)
		}
	}
	if !strings.Contains(stderr, "warning: 4 lines for 3 entries; 2 entries are not in the list") {
		t.Errorf("stderr %q", stderr)
	}
}

func TestRofiForgedRow(t *testing.T) {
	e := newEnv(t)
	list, ids := forgedList()
	e.write("list.out", list)
	e.write("list.ids", ids)
	e.mapEntry("get.map", id3, "pw3\n")
	_, stderr, code := e.run("gbw-rofi", "", []string{"ROFI_PICK=good"})
	if code != 0 {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
	for _, c := range e.calls() {
		if c.name == "rofi" && (strings.Contains(c.stdin, "forged") || strings.Contains(c.stdin, "real")) {
			t.Errorf("an ambiguous id is in the picker: %q", c.stdin)
		}
	}
	if !strings.Contains(stderr, "warning: 4 lines for 3 entries; 2 entries are not in the list") {
		t.Errorf("stderr %q", stderr)
	}
}
