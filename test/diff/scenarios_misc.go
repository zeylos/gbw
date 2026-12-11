package diff

func init() { register("misc", miscScenarios()) }

func miscScenarios() []Scenario {
	var out []Scenario
	add := func(name string, args ...string) {
		out = append(out, Scenario{Name: name, Setup: SetupFresh, Args: args})
	}
	add("root-help", "--help")
	add("root-help-short", "-h")
	add("version", "--version")
	add("version-short", "-V")
	add("no-args")
	add("unknown-subcommand", "bogus")
	add("unknown-flag", "--bogus")
	add("help-subcommand", "help")
	add("help-help", "help", "help")
	add("help-unknown", "help", "bogus")
	for _, c := range []string{"config", "register", "login", "unlock", "unlocked", "sync", "list", "ls", "get", "search",
		"code", "totp", "add", "generate", "gen", "edit", "remove", "rm", "history", "lock", "purge", "stop-agent", "gen-completions"} {
		add("help-"+c, c, "--help")
		add("help-short-"+c, c, "-h")
	}
	for _, c := range [][]string{{"config", "show"}, {"config", "set"}, {"config", "unset"}} {
		add("help-"+slug(c...), append(append([]string{}, c...), "--help")...)
	}
	for _, c := range []string{"get", "config", "generate", "gen-completions"} {
		add("help-via-help-"+c, "help", c)
	}
	add("help-via-help-config-set", "help", "config", "set")
	for _, sh := range []string{"bash", "zsh", "fish", "powershell", "elvish", "nushell", "fig"} {
		add("completions-"+sh, "gen-completions", sh)
	}
	add("completions-unknown-shell", "gen-completions", "tcsh")
	add("completions-missing-shell", "gen-completions")
	add("completions-uppercase", "gen-completions", "BASH")
	add("completions-extra-arg", "gen-completions", "bash", "zsh")
	add("get-missing-needle", "get")
	add("get-three-positionals", "get", "a", "b", "c")
	add("get-unknown-flag", "get", "--bogus", "x")
	add("get-folder-missing-value", "get", "x", "--folder")
	add("search-missing-term", "search")
	add("code-missing-needle", "code")
	add("totp-missing-needle", "totp")
	add("add-missing-name", "add")
	add("add-three-positionals", "add", "a", "b", "c")
	add("add-uri-missing-value", "add", "a", "--uri")
	add("edit-missing-needle", "edit")
	add("remove-missing-needle", "remove")
	add("rm-missing-needle", "rm")
	add("history-missing-needle", "history")
	add("generate-missing-len", "generate")
	add("config-set-missing", "config", "set")
	add("config-unknown", "config", "bogus")
	add("combined-short-flags", "get", "-il", "x")
	return out
}
