package diff

import (
	"strings"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/testutil/golden"
	"github.com/zeylos/gbw/internal/testutil/seed"
)

func TestCanonList(t *testing.T) {
	in := "github\tzed\ngit\tx\ngithub\talpha\n"
	if _, err := CanonList([]string{"list", "--fields", "name,user"}, []byte(in), nil); err == nil {
		t.Fatal("unsorted names are accepted")
	}
	out, err := CanonList([]string{"list", "--fields", "name,user"}, []byte("git\tx\ngithub\tzed\ngithub\talpha\n"), nil)
	if err != nil || string(out) != "git\tx\ngithub\talpha\ngithub\tzed\n" {
		t.Fatalf("%q %v", out, err)
	}
	raw := "[\n  {\n    \"id\": \"b\",\n    \"name\": \"x\"\n  },\n  {\n    \"id\": \"a\",\n    \"name\": \"x\"\n  }\n]\n"
	out, err = CanonList([]string{"list", "--raw"}, []byte(raw), nil)
	if err != nil || !strings.HasPrefix(string(out), "[\n  {\n    \"id\": \"a\"") || !strings.HasSuffix(string(out), "  }\n]\n") {
		t.Fatalf("%q %v", out, err)
	}
	unsorted := "[\n  {\n    \"name\": \"b\"\n  },\n  {\n    \"name\": \"a\"\n  }\n]\n"
	if _, err := CanonList([]string{"list", "--raw"}, []byte(unsorted), nil); err == nil {
		t.Fatal("unsorted raw names are accepted")
	}
}

func TestCanonListWithoutNameColumn(t *testing.T) {
	args := []string{"list", "--fields", "user"}
	probeArgs, ok := ListProbe(args)
	if !ok || strings.Join(probeArgs, " ") != "list --fields user,name" {
		t.Fatalf("%v %v", probeArgs, ok)
	}
	if p, ok := ListProbe([]string{"search", "x", "--fields=id,type"}); !ok || p[2] != "--fields=id,type,name" {
		t.Fatalf("%v %v", p, ok)
	}
	for _, a := range [][]string{{"list"}, {"list", "--fields", "id,name"}, {"list", "--raw"}, {"list", "--raw", "--fields", "id"}} {
		if _, ok := ListProbe(a); ok {
			t.Errorf("%v needs no probe", a)
		}
	}
	// The tool keeps the order of its database when the fields have no name. The probe has the real order.
	got, err := CanonList(args, []byte("b\na\nc\n"), []byte("c\tn1\nb\tn2\na\tn3\n"))
	if err != nil || string(got) != "c\nb\na\n" {
		t.Fatalf("order of the probe: %q %v", got, err)
	}
	// Lines of equal names are sorted by text.
	got, _ = CanonList(args, []byte("z\na\n"), []byte("z\tn\na\tn\n"))
	if string(got) != "a\nz\n" {
		t.Fatalf("ties: %q", got)
	}
	for name, bad := range map[string][2]string{
		"no probe":         {"a\n", ""},
		"other line":       {"a\n", "b\tn\n"},
		"repeated line":    {"a\na\nb\n", "a\tn\nb\tn\nb\tn\n"},
		"line count":       {"a\nb\n", "a\tn\n"},
		"names decreasing": {"b\na\n", "a\tz\nb\ty\n"},
	} {
		var pr []byte
		if bad[1] != "" {
			pr = []byte(bad[1])
		}
		if _, err := CanonList(args, []byte(bad[0]), pr); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestNormalizeHelpers(t *testing.T) {
	got := string(canonMultiple([]byte("x: multiple entries found: b@y, a@y, c@y\n")))
	if got != "x: multiple entries found: a@y, b@y, c@y\n" {
		t.Fatalf("%q", got)
	}
	from := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	to := from.Add(time.Minute)
	in := "2026-12-10T12:00:03Z: pw\n2024-06-01T12:00:00.000Z: old\n2026-12-10T12:01:00.123456Z: x\n" +
		"  \"last_used_date\": \"2026-12-10T12:00:09.5Z\",\n  \"last_used_date\": \"2023-01-15T08:30:00.000000Z\",\n" +
		"other 2026-12-10T12:00:03Z in text\n"
	out, n := normalizeHistoryTimes([]byte(in), from, to)
	want := "<now>: pw\n2024-06-01T12:00:00.000Z: old\n2026-12-10T12:01:00.123456Z: x\n" +
		"  \"last_used_date\": \"<now>\",\n  \"last_used_date\": \"2023-01-15T08:30:00.000000Z\",\n" +
		"other 2026-12-10T12:00:03Z in text\n"
	if n != 2 || string(out) != want {
		t.Fatalf("%d %q", n, out)
	}
	if at := recentTime(from, to, []byte("a 2026-12-10T12:00:03Z"), []byte("b")); at != "2026-12-10T12:00:03Z" {
		t.Fatalf("recent: %q", at)
	}
	if at := recentTime(from, to, []byte("2024-06-01T12:00:00.000Z"), nil); at != "" {
		t.Fatalf("old time: %q", at)
	}
}

func TestCompareTools(t *testing.T) {
	sc := &Scenario{Group: "g", Name: "n"}
	a := &golden.File{Stdout: []byte("Usage: rbw x\n"), Stderr: []byte("rbw get: couldn't find entry for 'x': no entry found\n")}
	b := &golden.File{Stdout: []byte("Usage: gbw x\n"), Stderr: []byte("gbw get: couldn't find entry for 'x': no entry found\n")}
	if d := compareWith(sc, a, b, nil); len(d) != 0 {
		t.Fatalf("%v", d)
	}
	b.Stderr = []byte("gbw get: other words\n")
	if d := compareWith(sc, a, b, nil); len(d) != 1 {
		t.Fatalf("the full stderr is compared: %v", d)
	}
	b.Stderr = []byte("gbw get: couldn't find entry for 'x': no entry found\nextra line\n")
	if d := compareWith(sc, a, b, nil); len(d) != 1 {
		t.Fatalf("an extra line is a difference: %v", d)
	}
	b.Stderr = nil
	b.Exit = 1
	if d := compareWith(sc, a, b, nil); len(d) != 2 {
		t.Fatalf("%v", d)
	}
	devs := []Deviation{{Pattern: "g/*", Reason: "test", Fields: []string{"exit", "stderr"}}}
	if d := compareWith(sc, a, b, devs); len(d) != 0 {
		t.Fatalf("%v", d)
	}
	if d := compareWith(&Scenario{Group: "h", Name: "n"}, a, b, devs); len(d) != 2 {
		t.Fatalf("a pattern of another group applies: %v", d)
	}
	a.Extra = []golden.Section{{Name: "dialogue", Data: []byte("GETPIN title=\"rbw\"\n")}}
	b = &golden.File{Stdout: []byte("Usage: gbw x\n"), Stderr: a.Stderr, Extra: []golden.Section{{Name: "dialogue", Data: []byte("GETPIN title=\"gbw\"\n")}}}
	if d := compareWith(sc, a, b, nil); len(d) != 0 {
		t.Fatalf("%v", d)
	}
	b.Extra = []golden.Section{{Name: "dialogue", Data: []byte("GETPIN title=\"gbw\" extra\n")}}
	if d := compareWith(sc, a, b, nil); len(d) != 1 {
		t.Fatalf("%v", d)
	}
}

func TestUsageClass(t *testing.T) {
	help := &Scenario{Group: "misc", Name: "root-help", Args: []string{"--help"}}
	a := &golden.File{Stdout: []byte("Usage: rbw [OPTIONS]\n")}
	b := &golden.File{Stdout: []byte("Usage:\n  gbw [command]\n")}
	if d := CompareTools(help, a, b); len(d) != 0 {
		t.Fatalf("help text is compared by class: %v", d)
	}
	b.Stdout = nil
	if d := CompareTools(help, a, b); len(d) != 1 {
		t.Fatalf("empty help: %v", d)
	}
	bad := &Scenario{Group: "misc", Name: "unknown-flag", Args: []string{"--bogus"}}
	a = &golden.File{Exit: 2, Stderr: []byte("error: unexpected argument '--bogus' found\n")}
	b = &golden.File{Exit: 2, Stderr: []byte("Error: unknown flag: --bogus\n")}
	if d := CompareTools(bad, a, b); len(d) != 0 {
		t.Fatalf("usage error text is compared by class: %v", d)
	}
	b.Exit = 1
	if d := CompareTools(bad, a, b); len(d) != 1 {
		t.Fatalf("the exit code must stay 2: %v", d)
	}
	other := &Scenario{Group: "get", Name: "x", Args: []string{"get", "x"}}
	a = &golden.File{Exit: 1, Stderr: []byte("rbw get: a\n")}
	b = &golden.File{Exit: 1, Stderr: []byte("rbw get: b\n")}
	if d := CompareTools(other, a, b); len(d) != 1 {
		t.Fatalf("other stderr is exact: %v", d)
	}
	for _, d := range Deviations {
		if !strings.Contains(d.Reason, "DEVIATIONS.md") {
			t.Fatalf("deviation %s must name an entry of DEVIATIONS.md: %q", d.Pattern, d.Reason)
		}
	}
}

func TestTwoFactorClock(t *testing.T) {
	now := time.Unix(30*1000+5, 0)
	var slept []time.Duration
	c := &TwoFactorClock{secret: "JBSWY3DPEHPK3PXP", last: 1000, now: func() time.Time { return now }}
	c.sleep = func(d time.Duration) { slept = append(slept, d); now = now.Add(d) }
	want := func(step int64) string { code, _ := seed.TOTPCode("JBSWY3DPEHPK3PXP", step); return code }
	// The current step is used up: use the next step, which the server allows as drift.
	if code, _ := c.Next(); code != want(1001) || len(slept) != 0 {
		t.Fatalf("first: %s %v", code, slept)
	}
	// Step 1001 is used up and starts in 25 s: wait, then use 1002.
	code, _ := c.Next()
	if code != want(1002) || len(slept) != 1 || slept[0] < 25*time.Second || slept[0] > 27*time.Second {
		t.Fatalf("second: %s %v", code, slept)
	}
	// A later step is free: use the current step.
	now = time.Unix(30*1010+1, 0)
	if code, _ := c.Next(); code != want(1010) {
		t.Fatalf("third: %s", code)
	}
}

func TestPinentryPresets(t *testing.T) {
	pp := PinParams{Password: "pw", ClientID: "user.1", ClientSecret: "sec", Code: func() (string, error) { return "123123", nil }}
	for _, preset := range pinentryPresets {
		sc, err := PinentryScript(preset, pp)
		if err != nil || !sc.Strict {
			t.Errorf("%s: %+v %v", preset, sc, err)
		}
	}
	none, _ := PinentryScript("none", pp)
	cancel, _ := PinentryScript("cancel", pp)
	if len(none.Rules) != 0 || len(cancel.Rules) != 1 || !cancel.Rules[0].Cancel {
		t.Fatalf("none and cancel must differ: %+v %+v", none, cancel)
	}
	if _, err := PinentryScript("2fa-ok", PinParams{}); err == nil {
		t.Fatal("a preset with a code needs a code source")
	}
	if _, err := PinentryScript("bogus", pp); err == nil {
		t.Fatal("unknown preset")
	}
}

func TestScenarioCoverage(t *testing.T) {
	keys := map[string]bool{}
	for _, sc := range Scenarios() {
		keys[sc.Key()] = true
	}
	for _, want := range []string{"auth/register-ok", "auth/2fa-login-ok", "auth/2fa-login-wrong3", "auth/2fa-login-wrong-then-right",
		"auth/login-pinentry-missing", "auth/login-pinentry-crash", "auth/login-pinentry-garbage", "auth/unlock-pinentry-env-tty",
		"get/uri-barehost-equal", "get/uri-hostport-subdomain", "get/fallback-my-card-custom-text", "get/itemkey-card-field-number",
		"get/reprompt-org-default", "history/six"} {
		if !keys[want] {
			t.Errorf("scenario %s is missing", want)
		}
	}
}
