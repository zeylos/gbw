package diff

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/zeylos/gbw/internal/testutil/fakepinentry"
)

// Raw is the observed result of one CLI call.
type Raw struct {
	Exit   int
	Stdout []byte
	Stderr []byte
}

// RunnerOptions configure a Runner.
type RunnerOptions struct {
	Tool     Tool
	Email    string
	Password string
	BaseURL  string
	// Pinentry is the path of the fake pinentry binary.
	Pinentry string
	// Configure writes the standard config at start.
	Configure bool
	// ClientID and ClientSecret are the API key of the account, for the register presets.
	ClientID, ClientSecret string
	// TwoFactor returns a valid second factor code. A preset that needs a valid code calls it.
	TwoFactor func() (string, error)
}

// Runner runs a tool for one account in a private directory tree. The agent that the
// tool starts lives and dies with the Runner.
type Runner struct {
	opt     RunnerOptions
	Dir     string
	env     []string
	scripts int
}

const callTimeout = 2 * time.Minute

// NewRunner creates the directory tree. The base is short, because Unix socket paths have a limit of 108 bytes.
func NewRunner(opt RunnerOptions) (*Runner, error) {
	sweepOnce.Do(func() { SweepStaleRunners("/tmp") })
	dir, err := os.MkdirTemp("/tmp", "gd-")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, ownerFile), []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	r := &Runner{opt: opt, Dir: dir}
	for _, d := range []string{"home", "config", "cache", "data", "run", "work", "pin"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			_ = os.RemoveAll(dir)
			return nil, err
		}
	}
	r.env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + filepath.Join(dir, "home"),
		"XDG_CONFIG_HOME=" + filepath.Join(dir, "config"),
		"XDG_CACHE_HOME=" + filepath.Join(dir, "cache"),
		"XDG_DATA_HOME=" + filepath.Join(dir, "data"),
		"XDG_RUNTIME_DIR=" + filepath.Join(dir, "run"),
	}
	if opt.Tool.AgentEnv != "" && opt.Tool.AgentBin != "" {
		r.env = append(r.env, opt.Tool.AgentEnv+"="+opt.Tool.AgentBin)
	}
	if opt.Configure {
		for _, c := range opt.Tool.ConfigCommands(Settings{Email: opt.Email, BaseURL: opt.BaseURL, Pinentry: opt.Pinentry}) {
			res, err := r.Exec(c, nil, nil, "ok")
			if err != nil || res.Exit != 0 {
				r.Close()
				return nil, fmt.Errorf("configure %v: exit %v, %v, %s", c, res, err, res.Stderr)
			}
		}
	}
	return r, nil
}

// PinParams are the values that the pinentry presets put into a script.
type PinParams struct {
	Password               string
	ClientID, ClientSecret string
	// Code returns a valid second factor code. It is called only by the presets that need one.
	Code func() (string, error)
}

// Pinentry presets. All scripts are strict (see fakepinentry.Script), so a call that asks for more or other
// dialogues than the preset lists fails.
//
//	ok                master password once
//	wrong3            three wrong master passwords
//	wrong-then-right  one wrong, then the right master password
//	cancel            every dialogue is cancelled
//	none              no rule: any GETPIN gets an ERR (a pinentry that does not know the dialogue)
//	crash             the pinentry exits without the greeting
//	garbage           the pinentry prints text that is not an Assuan reply
//	register          API key id and secret, then the master password
//	register-wrong3   the right id and three wrong secrets
//	2fa-ok            master password, then the right authenticator code
//	2fa-wrong3        master password, then three wrong codes
//	2fa-wrong-then-right  master password, one wrong code, then the right code
//	2fa-empty         master password, then three empty codes
//	2fa-non-numeric   master password, then three codes with letters
//	2fa-cancel        master password, then a cancelled code dialogue
var pinentryPresets = []string{"ok", "wrong3", "wrong-then-right", "cancel", "none", "crash", "garbage", "register", "register-wrong3",
	"2fa-ok", "2fa-wrong3", "2fa-wrong-then-right", "2fa-empty", "2fa-non-numeric", "2fa-cancel"}

// PinentryScript returns the script of a named pinentry behaviour.
func PinentryScript(preset string, p PinParams) (fakepinentry.Script, error) {
	master := fakepinentry.Rule{Match: fakepinentry.Match{Prompt: "Master Password"}, Responses: []string{p.Password}}
	authenticator := func(responses ...string) fakepinentry.Rule {
		return fakepinentry.Rule{Match: fakepinentry.Match{Prompt: "Authenticator App"}, Responses: responses}
	}
	code := func() (string, error) {
		if p.Code == nil {
			return "", fmt.Errorf("preset %q needs a second factor code", preset)
		}
		return p.Code()
	}
	sc := fakepinentry.Script{Strict: true}
	switch preset {
	case "", "ok":
		sc.Rules = []fakepinentry.Rule{master}
	case "wrong3":
		master.Responses = []string{"wrong-1", "wrong-2", "wrong-3"}
		sc.Rules = []fakepinentry.Rule{master}
	case "wrong-then-right":
		master.Responses = []string{"wrong-1", p.Password}
		sc.Rules = []fakepinentry.Rule{master}
	case "cancel":
		sc.Rules = []fakepinentry.Rule{{Cancel: true}}
	case "none":
	case "crash":
		sc.Behavior = fakepinentry.BehaviorCrash
	case "garbage":
		sc.Behavior = fakepinentry.BehaviorGarbage
	case "register":
		sc.Rules = []fakepinentry.Rule{
			{Match: fakepinentry.Match{Prompt: "client__id"}, Responses: []string{p.ClientID}},
			{Match: fakepinentry.Match{Prompt: "client__secret"}, Responses: []string{p.ClientSecret}},
			master,
		}
	case "register-wrong3":
		sc.Rules = []fakepinentry.Rule{
			{Match: fakepinentry.Match{Prompt: "client__id"}, Responses: []string{p.ClientID, p.ClientID, p.ClientID}},
			{Match: fakepinentry.Match{Prompt: "client__secret"}, Responses: []string{"wrong-secret-1", "wrong-secret-2", "wrong-secret-3"}},
		}
	case "2fa-ok", "2fa-wrong-then-right":
		c, err := code()
		if err != nil {
			return sc, err
		}
		if preset == "2fa-ok" {
			sc.Rules = []fakepinentry.Rule{master, authenticator(c)}
		} else {
			sc.Rules = []fakepinentry.Rule{master, authenticator("123456", c)}
		}
	case "2fa-wrong3":
		sc.Rules = []fakepinentry.Rule{master, authenticator("123456", "234567", "345678")}
	case "2fa-empty":
		sc.Rules = []fakepinentry.Rule{master, authenticator("", "", "")}
	case "2fa-non-numeric":
		sc.Rules = []fakepinentry.Rule{master, authenticator("abcdef", "ghijkl", "mnopqr")}
	case "2fa-cancel":
		sc.Rules = []fakepinentry.Rule{master, {Match: fakepinentry.Match{Prompt: "Authenticator App"}, Cancel: true}}
	default:
		return sc, fmt.Errorf("unknown pinentry preset %q", preset)
	}
	return sc, nil
}

func (r *Runner) pinParams() PinParams {
	return PinParams{Password: r.opt.Password, ClientID: r.opt.ClientID, ClientSecret: r.opt.ClientSecret, Code: r.opt.TwoFactor}
}

func (r *Runner) writeScript(preset string) (string, error) {
	sc, err := PinentryScript(preset, r.pinParams())
	if err != nil {
		return "", err
	}
	r.scripts++
	path := filepath.Join(r.Dir, "pin", strconv.Itoa(r.scripts)+".json")
	return path, fakepinentry.WriteScriptFile(path, sc)
}

// Exec runs the tool once. The pinentry preset selects the script that answers the prompts of this call.
func (r *Runner) Exec(args []string, stdin []byte, extraEnv []string, preset string) (*Raw, error) {
	script, err := r.writeScript(preset)
	if err != nil {
		return nil, err
	}
	env := append(append([]string{}, r.env...), "PINENTRY_USER_DATA="+script)
	for _, e := range extraEnv {
		if strings.HasPrefix(e, "@") {
			e = r.opt.Tool.EnvPrefix + e[1:]
		}
		env = append(env, e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.opt.Tool.Bin, args...)
	cmd.Dir = filepath.Join(r.Dir, "work")
	cmd.Env = env
	if len(stdin) > 0 {
		cmd.Stdin = bytes.NewReader(stdin)
	} else {
		cmd.Stdin = nil // /dev/null: not a terminal
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	// The agent is a daemon that can keep the pipes open after the CLI exits.
	cmd.WaitDelay = 3 * time.Second
	runErr := cmd.Run()
	res := &Raw{Stdout: out.Bytes(), Stderr: errb.Bytes()}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return res, fmt.Errorf("%s %v: no exit after %s (harness error, not a result)", r.opt.Tool.Name, args, callTimeout)
	}
	var ee *exec.ExitError
	switch {
	case runErr == nil:
	case errors.As(runErr, &ee):
		res.Exit = ee.ExitCode()
	case errors.Is(runErr, exec.ErrWaitDelay):
		// The process exited, the pipes stayed open: keep the output.
	default:
		return res, runErr
	}
	return res, nil
}

// PinentryLog returns the dialogues of the last script of the Runner that the given call number used.
func (r *Runner) PinentryLog() ([]fakepinentry.LogEntry, error) {
	return fakepinentry.ReadLog(filepath.Join(r.Dir, "pin", strconv.Itoa(r.scripts)+".json"))
}

// Close stops the agent and removes the directory tree. It is safe to call it twice.
func (r *Runner) Close() error {
	if r.Dir == "" {
		return nil
	}
	if len(r.opt.Tool.StopArgs) > 0 {
		_, _ = r.Exec(r.opt.Tool.StopArgs, nil, nil, "none")
	}
	r.killStrays()
	err := os.RemoveAll(r.Dir)
	r.Dir = ""
	return err
}

const ownerFile = "owner"

var sweepOnce sync.Once

// SweepStaleRunners stops the agents and removes the trees of Runners whose test process is gone. A test that
// is killed or times out runs no cleanup and leaves its agents. A tree without an owner file is stale after one hour.
func SweepStaleRunners(base string) {
	dirs, _ := filepath.Glob(filepath.Join(base, "gd-*"))
	for _, d := range dirs {
		b, err := os.ReadFile(filepath.Join(d, ownerFile))
		if err != nil {
			if fi, serr := os.Stat(d); serr != nil || time.Since(fi.ModTime()) < time.Hour {
				continue
			}
		} else if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err != nil || pid <= 1 || syscall.Kill(pid, 0) != syscall.ESRCH {
			continue
		}
		killStrays(d)
		_ = os.RemoveAll(d)
	}
}

func (r *Runner) killStrays() { killStrays(r.Dir) }

// killStrays ends any process that still has a pidfile in the runtime directory.
func killStrays(dir string) {
	matches, _ := filepath.Glob(filepath.Join(dir, "run", "*", "pidfile"))
	for _, m := range matches {
		b, err := os.ReadFile(m)
		if err != nil {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil || pid <= 1 {
			continue
		}
		if syscall.Kill(pid, 0) == nil {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
}
