package diff

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/zeylos/gbw/internal/testutil/fakepinentry"
	"github.com/zeylos/gbw/internal/testutil/golden"
	"github.com/zeylos/gbw/internal/testutil/seed"
)

// Env is what a suite needs from the seeded server.
type Env struct {
	// BaseURL is the server address that the tools use. It can be a proxy.
	BaseURL string
	Seed    *seed.Result
	// Pinentry is the path of the fake pinentry binary.
	Pinentry string
	// Proxy is the proxy at BaseURL, when there is one.
	Proxy *Proxy

	mu     sync.Mutex
	clocks map[string]*TwoFactorClock
}

// Clock returns the second factor clock of an account that has a second factor.
func (e *Env) Clock(name string) (*TwoFactorClock, error) {
	a, err := e.Account(name)
	if err != nil {
		return nil, err
	}
	if a.TwoFactor == nil {
		return nil, fmt.Errorf("account %q has no second factor", name)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.clocks == nil {
		e.clocks = map[string]*TwoFactorClock{}
	}
	if e.clocks[name] == nil {
		e.clocks[name] = NewTwoFactorClock(a.TwoFactor)
	}
	return e.clocks[name], nil
}

// Account returns the seeded account.
func (e *Env) Account(name string) (*seed.Account, error) {
	for i := range e.Seed.Accounts {
		if e.Seed.Accounts[i].Name == name {
			return &e.Seed.Accounts[i], nil
		}
	}
	return nil, fmt.Errorf("no seeded account %q", name)
}

// Suite runs scenarios with one tool against one seeded server.
type Suite struct {
	Tool  Tool
	Env   *Env
	Table *Table
	Logf  func(format string, args ...any)

	shared  map[string]*Runner
	dirty   map[string]bool
	restart map[string]bool
	started time.Time
}

func NewSuite(tool Tool, env *Env, table *Table) *Suite {
	return &Suite{Tool: tool, Env: env, Table: table, Logf: func(string, ...any) {},
		shared: map[string]*Runner{}, dirty: map[string]bool{}, restart: map[string]bool{}, started: time.Now()}
}

// Close stops all agents and removes the private trees.
func (s *Suite) Close() {
	for _, r := range s.shared {
		_ = r.Close()
	}
	s.shared = map[string]*Runner{}
}

func (s *Suite) newRunner(account string, configure bool) (*Runner, error) {
	a, err := s.Env.Account(account)
	if err != nil {
		return nil, err
	}
	opt := RunnerOptions{Tool: s.Tool, Email: a.Email, Password: a.MasterPassword,
		BaseURL: s.Env.BaseURL, Pinentry: s.Env.Pinentry, Configure: configure,
		ClientID: a.ClientID, ClientSecret: a.ClientSecret}
	if a.TwoFactor != nil {
		clock, err := s.Env.Clock(account)
		if err != nil {
			return nil, err
		}
		opt.TwoFactor = clock.Next
	}
	return NewRunner(opt)
}

func (s *Suite) mustExec(r *Runner, args ...string) error { return s.mustExecWith(r, "ok", args...) }

func (s *Suite) mustExecWith(r *Runner, preset string, args ...string) error {
	res, err := r.Exec(args, nil, nil, preset)
	if err != nil {
		return err
	}
	if res.Exit != 0 {
		return fmt.Errorf("%s %v: exit %d: %s", s.Tool.Name, args, res.Exit, res.Stderr)
	}
	return nil
}

// bringUp makes the account logged in, unlocked and synced.
func (s *Suite) bringUp(r *Runner) error {
	if err := s.mustExec(r, "unlock"); err != nil {
		return err
	}
	return s.mustExec(r, "sync")
}

func (s *Suite) sharedRunner(sc *Scenario) (*Runner, error) {
	r := s.shared[sc.Account]
	if r == nil {
		var err error
		if r, err = s.newRunner(sc.Account, true); err != nil {
			return nil, err
		}
		s.shared[sc.Account] = r
		s.dirty[sc.Account] = true
	}
	if s.restart[sc.Account] {
		if err := s.mustExec(r, "stop-agent"); err != nil {
			return nil, fmt.Errorf("restart %s: %w", sc.Account, err)
		}
		s.restart[sc.Account] = false
		s.dirty[sc.Account] = true
	}
	if s.dirty[sc.Account] {
		if err := s.bringUp(r); err != nil {
			return nil, fmt.Errorf("restore %s: %w", sc.Account, err)
		}
		s.dirty[sc.Account] = false
	}
	switch sc.Setup {
	case SetupLocked:
		return r, s.mustExec(r, "lock")
	case SetupNoAgent:
		return r, s.mustExec(r, "stop-agent")
	case SetupLoggedOut:
		return r, s.mustExec(r, "purge")
	}
	return r, nil
}

// failedDialogue tells whether a scenario cancelled a password dialogue or answered it empty or wrong. The gbw agent
// pauses all reprompt dialogues after three of them (see DEVIATIONS.md, Reprompt back-off), and the pause would reach
// the next scenario on the shared agent. The Suite restarts the agent before that scenario. The rule is wider than the
// back-off on purpose: a single failure, a crash or a timeout can add to a count of the next scenario, and the
// scenarios do not run far enough apart to rely on the 10 s window. rbw has no pause, so the restart changes no result.
func failedDialogue(sc *Scenario, log []fakepinentry.LogEntry) bool {
	if sc.Pinentry == "crash" || sc.Pinentry == "garbage" {
		return true
	}
	for _, e := range log {
		if e.Action == "GETPIN" && (e.Error != "" || (e.Reply != "pin" && e.Reply != "ok")) {
			return true
		}
	}
	return false
}

var disturbing = map[string]bool{"lock": true, "stop-agent": true, "purge": true}

// Run executes one scenario and returns the normalised record.
func (s *Suite) Run(sc *Scenario) (*golden.File, error) {
	var r *Runner
	var err error
	if sc.Shared() {
		r, err = s.sharedRunner(sc)
		if sc.Setup != SetupDefault || disturbing[sc.command()] {
			s.dirty[sc.Account] = true
		}
	} else {
		r, err = s.newRunner(sc.Account, sc.Setup == SetupConfigured)
		if err == nil {
			defer r.Close()
		}
	}
	if err != nil {
		return nil, err
	}
	for _, p := range sc.Prep {
		pa, err := s.expandAll(p)
		if err != nil {
			return nil, err
		}
		preset := "ok"
		if len(pa) > 0 && strings.HasPrefix(pa[0], "pinentry=") {
			preset, pa = strings.TrimPrefix(pa[0], "pinentry="), pa[1:]
		}
		if err := s.mustExecWith(r, preset, pa...); err != nil {
			return nil, fmt.Errorf("prep: %w", err)
		}
	}
	args, err := s.expandAll(sc.Args)
	if err != nil {
		return nil, err
	}
	t0 := time.Now()
	raw, err := r.Exec(args, []byte(sc.Stdin), sc.Env, sc.Pinentry)
	t1 := time.Now()
	if err != nil {
		return nil, err
	}
	log, err := r.PinentryLog()
	if err != nil {
		return nil, err
	}
	if sc.Shared() && failedDialogue(sc, log) {
		s.restart[sc.Account] = true
	}
	var probe []byte
	if probeArgs, ok := ListProbe(args); ok && s.isListing(sc) && raw.Exit == 0 {
		res, err := r.Exec(probeArgs, nil, nil, "ok")
		switch {
		case err != nil:
			return nil, err
		case res.Exit != 0:
			return nil, fmt.Errorf("%s: name probe %v failed: %s", sc.Key(), probeArgs, res.Stderr)
		}
		probe = s.cleanText(r, res.Stdout)
	}
	f, err := s.finish(sc, r, raw, log, probe, t0, t1)
	if err != nil {
		return nil, err
	}
	if sc.Mutates {
		res, err := r.Exec([]string{"list", "--raw"}, nil, nil, "ok")
		switch {
		case err != nil:
			return nil, err
		case res.Exit != 0:
			// A vault that the tool cannot read (see edit-login-itemkey) has no ids to learn.
			s.Logf("learn ids after %s: list failed: %s", sc.Key(), res.Stderr)
		default:
			if err := s.Table.Learn(sc.Account, res.Stdout); err != nil {
				return nil, err
			}
		}
	}
	return f, nil
}

func (s *Suite) expandAll(args []string) ([]string, error) {
	out := make([]string, len(args))
	for i, a := range args {
		v, err := s.Table.Expand(a)
		if err != nil {
			return nil, err
		}
		out[i] = v
	}
	return out, nil
}

func (s *Suite) cleanText(r *Runner, b []byte) []byte {
	b = replacePath(b, r.Dir, "<tmp>")
	b = replacePath(b, s.Env.Pinentry, "<fakepinentry>")
	b = replacePath(b, s.Env.BaseURL, "<server>")
	b = replacePath(b, s.Tool.AgentBin, "<agent>")
	b = replacePath(b, s.Tool.Bin, "<bin>")
	b = serverTimeRE.ReplaceAll(b, []byte("Server time: <server-time> UTC"))
	return s.Table.Normalize(b)
}

func (s *Suite) isListing(sc *Scenario) bool {
	c := sc.command()
	return (c == "list" || c == "ls" || c == "search") && !hasArg(sc.Args, "--help") && !hasArg(sc.Args, "-h")
}

func (s *Suite) finish(sc *Scenario, r *Runner, raw *Raw, log []fakepinentry.LogEntry, probe []byte, t0, t1 time.Time) (*golden.File, error) {
	stdout, stderr := raw.Stdout, raw.Stderr
	if raw.Exit == 0 {
		var err error
		if stdout, err = s.verifyOutput(sc, stdout, t0, t1); err != nil {
			return nil, fmt.Errorf("%s: %w", sc.Key(), err)
		}
	}
	stdout, stderr = s.cleanText(r, stdout), s.cleanText(r, stderr)
	n := 0
	if sc.TimeDependent {
		stdout, n = normalizeHistoryTimes(stdout, s.started.Add(-time.Second), t1.Add(2*time.Second))
		if n == 0 && raw.Exit == 0 {
			return nil, fmt.Errorf("%s: marked timeDependent but no history date of this run", sc.Key())
		}
	}
	if at := recentTime(s.started.Add(-time.Second), t1.Add(2*time.Second), stdout, stderr); at != "" {
		return nil, fmt.Errorf("%s: output has the time %s of this run and the scenario is not marked timeDependent", sc.Key(), at)
	}
	if s.isListing(sc) && raw.Exit == 0 {
		var err error
		if stdout, err = CanonList(sc.Args, stdout, probe); err != nil {
			return nil, fmt.Errorf("%s: %w", sc.Key(), err)
		}
	}
	stderr = canonMultiple(stderr)

	f := &golden.File{Name: sc.Key(), Args: sc.Args, Stdin: []byte(sc.Stdin), Env: sc.Env, Exit: raw.Exit,
		Stdout: stdout, Stderr: stderr}
	f.Extra = append(f.Extra, golden.Section{Name: "account", Data: []byte(sc.Account + "\n")})
	if sc.Setup != SetupDefault {
		f.Extra = append(f.Extra, golden.Section{Name: "setup", Data: []byte(sc.Setup + "\n")})
	}
	if sc.Pinentry != "" {
		f.Extra = append(f.Extra, golden.Section{Name: "pinentry", Data: []byte(sc.Pinentry + "\n")})
	}
	if len(sc.Prep) > 0 {
		var b strings.Builder
		for _, p := range sc.Prep {
			b.WriteString(strings.Join(p, " ") + "\n")
		}
		f.Extra = append(f.Extra, golden.Section{Name: "prep", Data: []byte(b.String())})
	}
	var dialogue, process strings.Builder
	for _, e := range log {
		if e.Action == "START" {
			fmt.Fprintf(&process, "argv=%q env=%q\n", e.Argv, e.Env)
			continue
		}
		fmt.Fprintf(&dialogue, "%s title=%q prompt=%q desc=%q error=%q reply=%s\n", e.Action, e.Title, e.Prompt, e.Desc, e.Error, e.Reply)
	}
	if dialogue.Len() > 0 {
		f.Extra = append(f.Extra, golden.Section{Name: "dialogue", Data: s.cleanText(r, []byte(dialogue.String()))})
	}
	if sc.PinLog {
		if process.Len() == 0 {
			return nil, fmt.Errorf("%s: PinLog is set but the pinentry did not start", sc.Key())
		}
		f.Extra = append(f.Extra, golden.Section{Name: "pinentry-process", Data: s.cleanText(r, []byte(process.String()))})
	}
	return f, nil
}

// verifyOutput checks the random and time-based output of a successful call and replaces it by a token.
func (s *Suite) verifyOutput(sc *Scenario, stdout []byte, t0, t1 time.Time) ([]byte, error) {
	if sc.TOTP != "" {
		a, err := s.Env.Account(sc.Account)
		if err != nil {
			return nil, err
		}
		var secret string
		for _, c := range a.Ciphers {
			if c.Name == sc.TOTP && c.Login != nil {
				secret = c.Login.TOTP
			}
		}
		spec, err := ParseTOTP(secret)
		if err != nil {
			return nil, fmt.Errorf("totp of %s: %w", sc.TOTP, err)
		}
		got := strings.TrimSuffix(string(stdout), "\n")
		// The code can change between the start and the end of the call.
		if got != spec.Code(t0) && got != spec.Code(t1) {
			return nil, fmt.Errorf("code %q is not %q or %q", got, spec.Code(t0), spec.Code(t1))
		}
		return []byte(fmt.Sprintf("<totp:%d>\n", spec.Digits)), nil
	}
	if sc.Shape != nil {
		line, rest, _ := strings.Cut(string(stdout), "\n")
		if err := sc.Shape.Check(line); err != nil {
			return nil, fmt.Errorf("generated password: %w", err)
		}
		if sc.Capture != "" {
			tok := "<generated:" + sc.Capture + ">"
			s.Table.AddLiteral(line, tok)
			s.Table.AddLiteral(jsonEscape(line), tok)
		}
		return []byte(sc.Shape.Token() + "\n" + rest), nil
	}
	return stdout, nil
}
