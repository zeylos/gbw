package cli

import (
	"bytes"
	"context"
	"github.com/zeylos/gbw/internal/config"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const execEnv = "GBW_CLI_TEST_EXEC"

func TestMain(m *testing.M) {
	if os.Getenv(execEnv) == "1" {
		os.Exit(Execute(os.Args[1:], os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

func isolatedEnv(t *testing.T) []string {
	t.Helper()
	h, err := os.MkdirTemp("", "gbwe")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(h) })
	env := []string{execEnv + "=1", "HOME=" + h, "PATH=" + os.Getenv("PATH")}
	for _, k := range []string{"XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_RUNTIME_DIR"} {
		d := filepath.Join(h, k)
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		env = append(env, k+"="+d)
	}
	return env
}

func runSub(t *testing.T, env []string, args ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = env
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return code, out.String(), errb.String()
}

func TestNonUTF8ArgsAreUsageErrors(t *testing.T) {
	env := isolatedEnv(t)
	for _, args := range [][]string{
		{"config", "set", "email", "a\xff"},
		{"get", "a\xff"},
		{"list", "--fields", "\xff"},
		{"generate", "\xfe"},
		{"--profile", "\xff", "list"},
		{"profiles", "add", "\xc3"},
	} {
		code, out, errs := runSub(t, env, args...)
		if code != 2 || out != "" || !strings.Contains(errs, "invalid UTF-8") {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", args, code, out, errs)
		}
	}
	if code, _, _ := runSub(t, env, "config", "set", "email", "a@b.c"); code != 0 {
		t.Errorf("valid args: exit %d", code)
	}
}

func TestBoolFlagsRejectValuesAndRepeats(t *testing.T) {
	env := isolatedEnv(t)
	cases := [][]string{
		{"get", "x", "--raw=false"}, {"get", "x", "--raw=true"}, {"get", "x", "--full=1"}, {"get", "x", "-c=false"},
		{"get", "x", "--raw", "--raw"}, {"get", "x", "-c", "--clipboard"},
		{"list", "--raw=false"}, {"search", "x", "--raw=true"}, {"code", "x", "--clipboard=false"},
		{"generate", "5", "--no-symbols=true"}, {"generate", "5", "--diceware", "--diceware"},
		{"import-rbw", "--force=false"}, {"import-rbw", "--all", "--all"}, {"list", "--help=false"},
	}
	for _, args := range cases {
		code, out, errs := runSub(t, env, args...)
		if code != 2 || out != "" || !strings.Contains(errs, "error: ") {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", args, code, out, errs)
		}
		flag := ""
		for _, a := range args {
			if strings.HasPrefix(a, "--") {
				flag = strings.SplitN(a, "=", 2)[0]
			}
		}
		if flag != "" && !strings.Contains(errs, "'"+flag+"'") {
			t.Errorf("%q: stderr does not name %s: %q", args, flag, errs)
		}
	}
	// A bare flag still works: the run reaches the command and fails there, not in the parser.
	code, _, errs := runSub(t, env, "generate", "5", "--no-symbols")
	if code != 0 {
		t.Errorf("bare flag: exit %d, stderr %q", code, errs)
	}
}

func TestEmptyProfile(t *testing.T) {
	env := isolatedEnv(t)
	code, out, errs := runSub(t, env, "--profile", "", "config", "show")
	if code != 2 || out != "" || !strings.Contains(errs, "--profile") {
		t.Errorf("flag: exit %d, stdout %q, stderr %q", code, out, errs)
	}
	code, out, errs = runSub(t, append(env, "GBW_PROFILE="), "config", "show")
	if code != 1 || out != "" || !strings.Contains(errs, "GBW_PROFILE") {
		t.Errorf("env: exit %d, stdout %q, stderr %q", code, out, errs)
	}
	code, _, errs = runSub(t, env, "config", "set", "email", "a@b.c")
	if code != 0 {
		t.Errorf("no profile set: exit %d, %q", code, errs)
	}
}

func TestProfilesRemoveDefaultPrintsNotice(t *testing.T) {
	env := isolatedEnv(t)
	for _, args := range [][]string{{"profiles", "add", "w"}, {"profiles", "default", "w"}} {
		if code, _, errs := runSub(t, env, args...); code != 0 {
			t.Fatal(args, code, errs)
		}
	}
	code, out, errs := runSub(t, env, "profiles", "remove", "w")
	if code != 0 || out != "" || !strings.Contains(errs, "default profile setting is cleared") || !strings.Contains(errs, `"default"`) {
		t.Errorf("exit %d, stdout %q, stderr %q", code, out, errs)
	}
	if _, errs := runSubDefault(t, env); errs != "default" {
		t.Errorf("default is %q", errs)
	}
	// A non-default profile gives no notice.
	runSub(t, env, "profiles", "add", "x")
	if _, _, errs := runSub(t, env, "profiles", "remove", "x"); errs != "" {
		t.Errorf("stderr %q", errs)
	}
}

func runSubDefault(t *testing.T, env []string) (int, string) {
	code, out, _ := runSub(t, env, "profiles", "default")
	return code, strings.TrimSpace(out)
}

func TestConfigSetReplacesBrokenConfig(t *testing.T) {
	env := isolatedEnv(t)
	if code, _, errs := runSub(t, env, "config", "set", "email", "a@b.c"); code != 0 {
		t.Fatal(code, errs)
	}
	var cfgDir string
	for _, e := range env {
		if strings.HasPrefix(e, "XDG_CONFIG_HOME=") {
			cfgDir = strings.TrimPrefix(e, "XDG_CONFIG_HOME=")
		}
	}
	file, _ := filepath.Glob(filepath.Join(cfgDir, "*", "config.json"))
	if len(file) == 0 {
		file, _ = filepath.Glob(filepath.Join(cfgDir, "*", "*", "*", "config.json"))
	}
	if len(file) != 1 {
		t.Fatalf("config file not found under %s: %v", cfgDir, file)
	}
	if err := os.WriteFile(file[0], []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := runSub(t, env, "config", "set", "email", "z@b.c"); code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	code, out, _ := runSub(t, env, "config", "show")
	if code != 0 || !strings.Contains(out, `"email": "z@b.c"`) {
		t.Errorf("exit %d, %q", code, out)
	}
}

func TestStoreAccessTokenLockTimeout(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "db.json")
	hold, err := lockWithTimeout(context.Background(), path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	old := tokenLockTimeout
	tokenLockTimeout = 150 * time.Millisecond
	defer func() { tokenLockTimeout = old }()
	start := time.Now()
	err = storeAccessToken(context.Background(), path, "tok")
	if err != errLockTimeout || time.Since(start) > 3*time.Second {
		t.Fatalf("err %v after %v", err, time.Since(start))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	tokenLockTimeout = 10 * time.Second
	if err := storeAccessToken(ctx, path, "tok"); err != context.DeadlineExceeded {
		t.Fatalf("context: %v", err)
	}
	hold()
	if f, err := os.OpenFile(path+".lock", os.O_RDWR, 0); err == nil {
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			t.Errorf("lock not released: %v", err)
		}
		f.Close()
	}
}

func TestLockTimeoutWarningLevels(t *testing.T) {
	env := isolatedEnv(t)
	code, _, errs := runSub(t, env, "config", "set", "lock_timeout", "86401")
	if code != 0 || !strings.HasPrefix(errs, "WARN: lock_timeout is more than 24 hours") || strings.Contains(errs, "ERROR") {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
	if _, out, _ := runSub(t, env, "config", "show"); !strings.Contains(out, `"lock_timeout": 86401`) {
		t.Fatalf("value not saved: %s", out)
	}
	code, _, errs = runSub(t, env, "config", "set", "lock_timeout", "0")
	if code != 0 || errs != "ERROR: lock_timeout must be greater than 0\n" {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
	if code, _, errs = runSub(t, env, "config", "set", "lock_timeout", "86400"); code != 0 || errs != "" {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
}

func TestLogoutTimeoutNoticeIsWarning(t *testing.T) {
	env := isolatedEnv(t)
	code, _, errs := runSub(t, env, "config", "set", "logout_timeout", "600")
	if code != 0 || errs != "WARN: "+config.LogoutTimeoutNotice+"\n" {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
	if _, out, _ := runSub(t, env, "config", "show"); !strings.Contains(out, `"logout_timeout": 600`) || !strings.HasSuffix(out, "\"unlock_method\": \"password\"\n}\n") {
		t.Fatalf("show: %s", out)
	}
	if code, _, errs = runSub(t, env, "config", "set", "logout_timeout", "0"); code != 0 || errs != "" {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
	if code, _, errs = runSub(t, env, "config", "set", "unlock_method", "fingerprint"); code == 0 || !strings.Contains(errs, "invalid value for unlock_method: must be password or passkey") {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
	if code, _, errs = runSub(t, env, "config", "set", "unlock_method", "passkey"); code != 0 || errs != "" {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
}
