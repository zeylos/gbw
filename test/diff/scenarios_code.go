package diff

func init() {
	register("code", codeScenarios())
	register("history", historyScenarios())
	register("generate", generateScenarios())
}

func codeScenarios() []Scenario {
	var out []Scenario
	for _, e := range []string{"totp-bare", "totp-spaced", "totp-otpauth", "totp-steam"} {
		out = append(out,
			Scenario{Name: "code-" + e, Args: []string{"code", e}, TOTP: e},
			Scenario{Name: "totp-alias-" + e, Args: []string{"totp", e}, TOTP: e},
			Scenario{Name: "get-field-totp-" + e, Args: []string{"get", e, "--field", "totp"}, TOTP: e},
			Scenario{Name: "get-field-code-" + e, Args: []string{"get", e, "-f", "code"}, TOTP: e},
		)
	}
	add := func(name string, args ...string) {
		out = append(out, Scenario{Name: name, Args: append([]string{"code"}, args...)})
	}
	add("no-totp", "nouser")
	add("no-totp-itemkey", "itemkey-entry")
	add("not-a-login-card", "my-card")
	add("not-a-login-note", "my-note")
	add("not-a-login-identity", "my-identity")
	add("not-a-login-ssh", "ssh-ed25519")
	add("missing", "does-not-exist")
	add("ambiguous", "github")
	add("missing-arg")
	out = append(out,
		Scenario{Name: "ignorecase", Args: []string{"code", "-i", "TOTP-BARE"}, TOTP: "totp-bare"},
		Scenario{Name: "no-ignorecase", Args: []string{"code", "TOTP-BARE"}},
		Scenario{Name: "substring-needle", Args: []string{"code", "totp-ot"}, TOTP: "totp-otpauth"},
		Scenario{Name: "by-uuid", Args: []string{"code", "<id:alice/totp-bare@totp-user>"}, TOTP: "totp-bare"},
		Scenario{Name: "by-uuid-upper", Args: []string{"code", "<ID:alice/totp-otpauth@totp-user>"}, TOTP: "totp-otpauth"},
		Scenario{Name: "with-user", Args: []string{"code", "totp-bare", "totp-user"}, TOTP: "totp-bare"},
		Scenario{Name: "with-wrong-user", Args: []string{"code", "totp-bare", "nobody"}},
		Scenario{Name: "with-folder-missing", Args: []string{"code", "totp-bare", "--folder", "work"}},
		Scenario{Name: "clipboard", Args: []string{"code", "--clipboard", "totp-bare"}},
		Scenario{Name: "clipboard-no-totp", Args: []string{"code", "--clipboard", "nouser"}},
		Scenario{Name: "short-clipboard-flag", Args: []string{"code", "-c", "totp-bare"}},
		Scenario{Name: "locked", Setup: SetupLocked, Args: []string{"code", "totp-bare"}, TOTP: "totp-bare"},
		Scenario{Name: "locked-wrong3", Setup: SetupLocked, Pinentry: "wrong3", Args: []string{"code", "totp-bare"}},
		Scenario{Name: "noagent", Setup: SetupNoAgent, Args: []string{"code", "totp-bare"}, TOTP: "totp-bare"},
		Scenario{Name: "get-full-shows-secret", Args: []string{"get", "totp-otpauth", "--full"}},
		Scenario{Name: "get-raw-shows-secret", Args: []string{"get", "totp-steam", "--raw"}},
		Scenario{Name: "list-fields", Args: []string{"get", "totp-bare", "--list-fields"}},
	)
	return out
}

func historyScenarios() []Scenario {
	var out []Scenario
	add := func(name string, args ...string) {
		out = append(out, Scenario{Name: name, Args: append([]string{"history"}, args...)})
	}
	add("entry", "history-entry")
	add("six", "history-six")
	add("six-user", "history-six", "hist6")
	add("six-ignorecase", "-i", "HISTORY-SIX")
	add("by-uuid", "<id:alice/history-entry@hist>")
	add("by-uuid-upper", "<ID:alice/history-entry@hist>")
	add("ignorecase", "-i", "HISTORY-ENTRY")
	add("no-ignorecase", "HISTORY-ENTRY")
	add("with-user", "history-entry", "hist")
	add("with-wrong-user", "history-entry", "nobody")
	add("with-folder", "history-entry", "--folder", "work")
	add("none", "nouser")
	add("card", "my-card")
	add("note", "my-note")
	add("ambiguous", "github")
	add("missing", "does-not-exist")
	add("missing-arg")
	add("uri-needle", "https://gitlab.com")
	add("org-entry", "org-login")
	add("org-reprompt", "org-reprompt-entry")
	add("itemkey-card", "itemkey-card")
	out = append(out,
		Scenario{Name: "locked", Setup: SetupLocked, Args: []string{"history", "history-entry"}},
		Scenario{Name: "noagent", Setup: SetupNoAgent, Args: []string{"history", "history-entry"}},
		Scenario{Name: "locked-wrong3", Setup: SetupLocked, Pinentry: "wrong3", Args: []string{"history", "history-entry"}},
		Scenario{Name: "reprompt-entry", Args: []string{"history", "reprompt-entry"}},
		Scenario{Name: "carol-org", Account: "carol", Args: []string{"history", "github"}},
	)
	return out
}

func generateScenarios() []Scenario {
	var out []Scenario
	shape := func(kind string, n int) *Shape { return &Shape{Kind: kind, Len: n} }
	gen := func(name string, setup Setup, sh *Shape, args ...string) {
		out = append(out, Scenario{Name: name, Setup: setup, Args: append([]string{"generate"}, args...),
			Random: sh != nil, Shape: sh})
	}
	gen("default-20", SetupDefault, shape("all", 20), "20")
	gen("default-1", SetupDefault, shape("all", 1), "1")
	gen("default-200", SetupDefault, shape("all", 200), "200")
	gen("default-no-config", SetupFresh, shape("all", 16), "16")
	gen("default-noagent", SetupNoAgent, shape("all", 16), "16")
	gen("default-locked", SetupLocked, shape("all", 16), "16")
	gen("no-symbols", SetupDefault, shape("nosymbols", 30), "30", "--no-symbols")
	gen("only-numbers", SetupDefault, shape("numbers", 30), "30", "--only-numbers")
	gen("nonconfusables", SetupDefault, shape("nonconf", 30), "30", "--nonconfusables")
	gen("diceware", SetupDefault, shape("diceware", 6), "6", "--diceware")
	gen("diceware-1", SetupDefault, shape("diceware", 1), "1", "--diceware")
	gen("flag-before-len", SetupDefault, shape("nosymbols", 12), "--no-symbols", "12")
	gen("zero", SetupDefault, nil, "0")
	gen("zero-diceware", SetupDefault, nil, "0", "--diceware")
	gen("no-len", SetupDefault, nil)
	gen("len-text", SetupDefault, nil, "abc")
	gen("len-negative", SetupDefault, nil, "-5")
	gen("len-float", SetupDefault, nil, "1.5")
	gen("len-huge", SetupDefault, nil, "99999999999999999999999")
	gen("conflict-symbols-numbers", SetupDefault, nil, "10", "--no-symbols", "--only-numbers")
	gen("conflict-nonconf-diceware", SetupDefault, nil, "10", "--nonconfusables", "--diceware")
	gen("conflict-numbers-diceware", SetupDefault, nil, "10", "--only-numbers", "--diceware")
	gen("conflict-all-four", SetupDefault, nil, "10", "--no-symbols", "--only-numbers", "--nonconfusables", "--diceware")
	gen("same-flag-twice", SetupDefault, nil, "10", "--no-symbols", "--no-symbols")
	gen("unknown-flag", SetupDefault, nil, "10", "--bogus")
	gen("uri-without-name", SetupDefault, shape("all", 10), "10", "--uri", "https://x.example.com")
	gen("folder-without-name", SetupDefault, shape("all", 10), "10", "--folder", "work")
	out = append(out, Scenario{Name: "alias-gen", Args: []string{"gen", "14"}, Random: true, Shape: shape("all", 14)})
	out = append(out, Scenario{Name: "alias-gen-diceware", Args: []string{"gen", "3", "--diceware"}, Random: true, Shape: shape("diceware", 3)})
	return out
}
