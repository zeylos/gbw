package diff

func init() { register("auth", authScenarios()) }

func authScenarios() []Scenario {
	var out []Scenario
	add := func(s Scenario) { out = append(out, s) }
	s := func(name string, args ...string) Scenario { return Scenario{Name: name, Args: args} }
	with := func(sc Scenario, f func(*Scenario)) Scenario { f(&sc); return sc }
	setup := func(su Setup) func(*Scenario) { return func(sc *Scenario) { sc.Setup = su } }
	pin := func(su Setup, p string) func(*Scenario) {
		return func(sc *Scenario) { sc.Setup, sc.Pinentry = su, p }
	}
	acct := func(a string, su Setup) func(*Scenario) {
		return func(sc *Scenario) { sc.Account, sc.Setup = a, su }
	}

	// login
	add(with(s("login-first-alice", "login"), setup(SetupConfigured)))
	add(with(s("login-first-bob", "login"), acct("bob", SetupConfigured)))
	add(with(s("login-first-carol", "login"), acct("carol", SetupConfigured)))
	add(s("login-already", "login"))
	add(with(s("login-wrong3", "login"), pin(SetupConfigured, "wrong3")))
	add(with(s("login-wrong-then-right", "login"), pin(SetupConfigured, "wrong-then-right")))
	add(with(s("login-cancel", "login"), pin(SetupConfigured, "cancel")))
	add(with(s("login-no-pinentry-rule", "login"), pin(SetupConfigured, "none")))
	add(with(s("login-no-email", "login"), setup(SetupFresh)))
	add(with(s("login-unreachable", "login"), func(sc *Scenario) {
		sc.Setup = SetupConfigured
		sc.Prep = [][]string{{"config", "set", "base_url", "http://127.0.0.1:1"}}
	}))
	add(with(s("login-extra-arg", "login", "extra"), setup(SetupConfigured)))
	add(with(s("login-wrong3-bob", "login"), func(sc *Scenario) { sc.Account, sc.Setup, sc.Pinentry = "bob", SetupConfigured, "wrong3" }))

	// unlock
	add(with(s("unlock-from-locked", "unlock"), setup(SetupLocked)))
	add(s("unlock-already-unlocked", "unlock"))
	add(with(s("unlock-wrong3", "unlock"), pin(SetupLocked, "wrong3")))
	add(with(s("unlock-wrong-then-right", "unlock"), pin(SetupLocked, "wrong-then-right")))
	add(with(s("unlock-cancel", "unlock"), pin(SetupLocked, "cancel")))
	add(with(s("unlock-no-pinentry-rule", "unlock"), pin(SetupLocked, "none")))
	add(with(s("unlock-bob", "unlock"), acct("bob", SetupLocked)))
	add(with(s("unlock-carol", "unlock"), acct("carol", SetupLocked)))
	add(with(s("unlock-wrong3-bob", "unlock"), func(sc *Scenario) { sc.Account, sc.Setup, sc.Pinentry = "bob", SetupLocked, "wrong3" }))
	add(with(s("unlock-loggedout", "unlock"), setup(SetupLoggedOut)))
	add(with(s("unlock-noagent", "unlock"), setup(SetupNoAgent)))
	add(with(s("unlock-configured", "unlock"), setup(SetupConfigured)))
	add(with(s("unlock-wrong3-configured", "unlock"), pin(SetupConfigured, "wrong3")))
	add(with(s("unlock-no-email", "unlock"), setup(SetupFresh)))

	// unlocked
	add(s("unlocked-yes", "unlocked"))
	add(with(s("unlocked-locked", "unlocked"), setup(SetupLocked)))
	add(with(s("unlocked-noagent", "unlocked"), setup(SetupNoAgent)))
	add(with(s("unlocked-loggedout", "unlocked"), setup(SetupLoggedOut)))
	add(with(s("unlocked-configured", "unlocked"), setup(SetupConfigured)))
	add(with(s("unlocked-no-config", "unlocked"), setup(SetupFresh)))
	add(with(s("unlocked-bob", "unlocked"), acct("bob", SetupDefault)))
	add(with(s("unlocked-extra-arg", "unlocked", "x"), setup(SetupDefault)))

	// sync
	add(s("sync-default", "sync"))
	add(with(s("sync-locked", "sync"), setup(SetupLocked)))
	add(with(s("sync-noagent", "sync"), setup(SetupNoAgent)))
	add(with(s("sync-loggedout", "sync"), setup(SetupLoggedOut)))
	add(with(s("sync-configured", "sync"), setup(SetupConfigured)))
	add(with(s("sync-wrong3-configured", "sync"), pin(SetupConfigured, "wrong3")))
	add(with(s("sync-no-email", "sync"), setup(SetupFresh)))
	add(with(s("sync-bob", "sync"), acct("bob", SetupDefault)))
	add(with(s("sync-carol", "sync"), acct("carol", SetupDefault)))
	add(with(s("sync-extra-arg", "sync", "x"), setup(SetupDefault)))

	// lock
	add(s("lock-default", "lock"))
	add(with(s("lock-already-locked", "lock"), setup(SetupLocked)))
	add(with(s("lock-noagent", "lock"), setup(SetupNoAgent)))
	add(with(s("lock-no-config", "lock"), setup(SetupFresh)))
	add(with(s("lock-configured", "lock"), setup(SetupConfigured)))

	// stop-agent
	add(s("stop-agent-default", "stop-agent"))
	add(with(s("stop-agent-noagent", "stop-agent"), setup(SetupNoAgent)))
	add(with(s("stop-agent-no-config", "stop-agent"), setup(SetupFresh)))
	add(with(s("stop-agent-locked", "stop-agent"), setup(SetupLocked)))

	// purge
	add(s("purge-default", "purge"))
	add(with(s("purge-noagent", "purge"), setup(SetupNoAgent)))
	add(with(s("purge-loggedout", "purge"), setup(SetupLoggedOut)))
	add(with(s("purge-no-config", "purge"), setup(SetupFresh)))
	add(with(s("purge-configured", "purge"), setup(SetupConfigured)))
	add(with(s("list-after-purge", "list"), setup(SetupLoggedOut)))
	add(with(s("get-after-purge", "get", "gitlab"), setup(SetupLoggedOut)))

	// register needs API credentials that the fixture does not have
	add(with(s("register-cancel", "register"), pin(SetupConfigured, "cancel")))
	add(with(s("register-no-pinentry-rule", "register"), pin(SetupConfigured, "none")))
	add(with(s("register-no-email", "register"), setup(SetupFresh)))
	return out
}
