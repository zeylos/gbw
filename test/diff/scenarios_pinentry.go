package diff

func init() { register("auth", pinentryScenarios()) }

const missingPinentry = "/nonexistent/pinentry"

// pinentryScenarios cover the register command with an API key, the second factor, a broken pinentry and
// the environment that the client forwards to the pinentry.
func pinentryScenarios() []Scenario {
	var out []Scenario
	add := func(sc Scenario) { out = append(out, sc) }
	cfg := func(name, account, pinentry string, args ...string) Scenario {
		return Scenario{Name: name, Account: account, Setup: SetupConfigured, Pinentry: pinentry, Args: args}
	}
	missing := [][]string{{"config", "set", "pinentry", missingPinentry}}
	with := func(sc Scenario, f func(*Scenario)) Scenario { f(&sc); return sc }

	// register with a real API key
	add(cfg("register-ok", "alice", "register", "register"))
	add(cfg("register-ok-bob", "bob", "register", "register"))
	add(cfg("register-ok-carol", "carol", "register", "register"))
	add(with(cfg("register-then-login", "alice", "ok", "login"), func(s *Scenario) {
		s.Prep = [][]string{{"pinentry=register", "register"}}
	}))
	add(with(cfg("register-then-login-bob", "bob", "ok", "login"), func(s *Scenario) {
		s.Prep = [][]string{{"pinentry=register", "register"}}
	}))
	add(cfg("register-wrong3", "alice", "register-wrong3", "register"))
	add(Scenario{Name: "register-already-logged-in", Args: []string{"register"}})
	add(cfg("register-extra-arg", "alice", "register", "register", "extra"))
	add(with(cfg("register-pinentry-missing", "alice", "ok", "register"), func(s *Scenario) { s.Prep = missing }))
	add(with(cfg("register-pinentry-crash", "alice", "crash", "register"), func(s *Scenario) { s.PinLog = true }))
	add(with(cfg("register-pinentry-garbage", "alice", "garbage", "register"), func(s *Scenario) { s.PinLog = true }))

	// a pinentry that is missing, exits at once or prints garbage
	add(with(cfg("login-pinentry-missing", "alice", "ok", "login"), func(s *Scenario) { s.Prep = missing }))
	add(with(cfg("unlock-pinentry-missing", "alice", "ok", "unlock"), func(s *Scenario) { s.Prep = missing }))
	add(with(cfg("login-pinentry-crash", "alice", "crash", "login"), func(s *Scenario) { s.PinLog = true }))
	add(with(cfg("login-pinentry-garbage", "alice", "garbage", "login"), func(s *Scenario) { s.PinLog = true }))
	add(with(cfg("unlock-pinentry-crash", "alice", "crash", "unlock"), func(s *Scenario) { s.PinLog = true }))
	add(with(cfg("unlock-pinentry-garbage", "alice", "garbage", "unlock"), func(s *Scenario) { s.PinLog = true }))
	add(Scenario{Name: "unlock-locked-pinentry-crash", Setup: SetupLocked, Pinentry: "crash", PinLog: true, Args: []string{"unlock"}})
	add(Scenario{Name: "unlock-locked-pinentry-garbage", Setup: SetupLocked, Pinentry: "garbage", PinLog: true, Args: []string{"unlock"}})
	add(Scenario{Name: "get-locked-pinentry-crash", Setup: SetupLocked, Pinentry: "crash", Args: []string{"get", "gitlab"}})
	add(Scenario{Name: "get-reprompt-pinentry-crash", Pinentry: "crash", Args: []string{"get", "reprompt-entry"}})
	add(Scenario{Name: "get-reprompt-pinentry-garbage", Pinentry: "garbage", Args: []string{"get", "reprompt-entry"}})

	// the arguments and the environment of the pinentry process
	add(Scenario{Name: "unlock-pinentry-argv-default", Setup: SetupLocked, PinLog: true, Args: []string{"unlock"}})
	add(Scenario{Name: "unlock-pinentry-env-tty", Setup: SetupLocked, PinLog: true, Args: []string{"unlock"},
		Env:   []string{"@TTY=/dev/pts/99", "DISPLAY=:99", "TERM=xterm-test", "WAYLAND_DISPLAY=wayland-test", "HARNESS_NOT_FORWARDED=1"},
		Notes: "the pinentry gets --ttyname and --display and the variables of the forwarded list, not the others"})
	add(Scenario{Name: "unlock-pinentry-env-tty-empty", Setup: SetupLocked, PinLog: true, Args: []string{"unlock"},
		Env: []string{"@TTY="}})
	add(Scenario{Name: "login-pinentry-env-tty", Account: "alice", Setup: SetupConfigured, PinLog: true, Args: []string{"login"},
		Env: []string{"@TTY=/dev/pts/98", "DISPLAY=:98", "XAUTHORITY=/tmp/harness-xauthority"}})
	add(Scenario{Name: "get-reprompt-pinentry-env", PinLog: true, Args: []string{"get", "reprompt-entry"},
		Env: []string{"@TTY=/dev/pts/97", "DISPLAY=:97"}})

	// two-factor login with an authenticator app
	d := func(name, pinentry string, args ...string) Scenario { return cfg(name, "dave", pinentry, args...) }
	add(with(d("2fa-login-ok", "2fa-ok", "login"), func(s *Scenario) { s.PinLog = true }))
	add(d("2fa-login-wrong3", "2fa-wrong3", "login"))
	add(d("2fa-login-wrong-then-right", "2fa-wrong-then-right", "login"))
	add(d("2fa-login-empty-code", "2fa-empty", "login"))
	add(d("2fa-login-non-numeric", "2fa-non-numeric", "login"))
	add(d("2fa-login-cancel", "2fa-cancel", "login"))
	add(d("2fa-login-code-unscripted", "ok", "login"))
	add(d("2fa-login-master-wrong3", "wrong3", "login"))
	add(d("2fa-unlock-configured-cancel", "cancel", "unlock"))
	add(with(d("2fa-login-then-lock-then-list", "ok", "list", "--fields", "name,user"), func(s *Scenario) {
		s.Prep = [][]string{{"pinentry=2fa-ok", "login"}, {"lock"}}
	}))
	add(with(d("2fa-register-then-login", "2fa-ok", "login"), func(s *Scenario) {
		s.Prep = [][]string{{"pinentry=register", "register"}}
	}))
	add(d("2fa-register", "register", "register"))
	add(with(d("2fa-login-pinentry-crash", "crash", "login"), func(s *Scenario) { s.PinLog = true }))
	return out
}
