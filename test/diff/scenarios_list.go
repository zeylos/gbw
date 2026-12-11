package diff

func init() { register("list", listScenarios()) }

func listScenarios() []Scenario {
	var out []Scenario
	add := func(name, account string, setup Setup, args ...string) {
		out = append(out, Scenario{Name: name, Account: account, Setup: setup, Args: args})
	}
	add("default", "alice", SetupDefault, "list")
	add("alias-ls", "alice", SetupDefault, "ls")
	for _, f := range []string{"name", "id", "user", "folder", "type"} {
		add("fields-"+f, "alice", SetupDefault, "list", "--fields", f)
	}
	for _, f := range []string{
		"name,user", "folder,name,user", "id,name,user,folder,type", "type,folder,user,name,id", "name,name",
		"user,folder", "id,type", "name,id",
	} {
		add("fields-"+slug(f), "alice", SetupDefault, "list", "--fields", f)
	}
	add("fields-equals-form", "alice", SetupDefault, "list", "--fields=name,type")
	add("fields-unknown", "alice", SetupDefault, "list", "--fields", "name,bogus")
	add("fields-only-unknown", "alice", SetupDefault, "list", "--fields", "bogus")
	add("fields-empty", "alice", SetupDefault, "list", "--fields", "")
	add("fields-uppercase", "alice", SetupDefault, "list", "--fields", "NAME")
	add("fields-spaces", "alice", SetupDefault, "list", "--fields", "name, user")
	add("fields-trailing-comma", "alice", SetupDefault, "list", "--fields", "name,")
	add("fields-uris", "alice", SetupDefault, "list", "--fields", "uris")
	add("raw", "alice", SetupDefault, "list", "--raw")
	add("raw-with-fields", "alice", SetupDefault, "list", "--raw", "--fields", "id")
	add("raw-alias-ls", "alice", SetupDefault, "ls", "--raw")
	add("extra-arg", "alice", SetupDefault, "list", "extra")
	add("unknown-flag", "alice", SetupDefault, "list", "--bogus")
	add("locked", "alice", SetupLocked, "list")
	add("noagent", "alice", SetupNoAgent, "list")
	add("locked-wrong3", "alice", SetupLocked, "list")
	out[len(out)-1].Pinentry = "wrong3"
	add("locked-cancel", "alice", SetupLocked, "list")
	out[len(out)-1].Pinentry = "cancel"
	add("configured-not-logged-in", "alice", SetupConfigured, "list")
	add("no-config", "alice", SetupFresh, "list")
	add("bob", "bob", SetupDefault, "list", "--fields", "id,name,user,folder,type")
	add("bob-raw", "bob", SetupDefault, "list", "--raw")
	add("carol", "carol", SetupDefault, "list", "--fields", "id,name,user,folder,type")
	add("carol-raw", "carol", SetupDefault, "list", "--raw")
	add("carol-locked", "carol", SetupLocked, "list")
	add("bob-locked", "bob", SetupLocked, "list")
	return out
}
