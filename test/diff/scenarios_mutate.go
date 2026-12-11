package diff

func init() { register("mutate", mutateScenarios()) }

// The scenarios run in this order against a fresh seed. Each change has reads that show the effect.
func mutateScenarios() []Scenario {
	var out []Scenario
	add := func(name, stdin string, args ...string) *Scenario {
		out = append(out, Scenario{Name: name, Stdin: stdin, Args: args})
		return &out[len(out)-1]
	}
	mut := func(name, stdin string, args ...string) *Scenario {
		s := add(name, stdin, args...)
		s.Mutates = true
		return s
	}
	rd := func(name string, args ...string) *Scenario { return add(name, "", args...) }
	shape := func(kind string, n int) *Shape { return &Shape{Kind: kind, Len: n} }
	gen := func(name string, sh *Shape, capture string, args ...string) *Scenario {
		s := mut(name, "", args...)
		s.Random, s.Shape, s.Capture = true, sh, capture
		return s
	}

	// add
	mut("add-basic", "added-pw\nadded notes\nline two\n", "add", "added-basic", "added-user")
	rd("add-basic-get", "get", "added-basic")
	rd("add-basic-get-full", "get", "added-basic", "--full")
	rd("add-basic-get-raw", "get", "added-basic", "--raw")
	rd("add-basic-list", "list", "--fields", "id,name,user,folder,type")
	rd("add-basic-by-uuid", "get", "<id:alice/added-basic@added-user>")
	mut("add-no-user", "pw-added-nouser\n", "add", "added-nouser")
	rd("add-no-user-get-raw", "get", "added-nouser", "--raw")
	mut("add-uris", "pw-added-uris\n", "add", "added-uris", "uri-user", "--uri", "https://a.example.com/x", "--uri", "https://b.example.org")
	rd("add-uris-get-raw", "get", "added-uris", "--raw")
	rd("add-uris-get-full", "get", "added-uris", "--full")
	rd("add-uris-by-first-uri", "get", "https://a.example.com/zzz")
	rd("add-uris-by-second-uri", "get", "https://b.example.org/")
	mut("add-one-uri-no-user", "pw-one-uri\n", "add", "added-one-uri", "--uri", "https://one.example.net")
	rd("add-one-uri-get-raw", "get", "added-one-uri", "--raw")
	mut("add-folder-new", "pw-folder-new\n", "add", "added-folder-new", "fu", "--folder", "brandnew")
	rd("add-folder-new-list", "list", "--fields", "name,folder")
	rd("add-folder-new-search", "search", "added", "--folder", "brandnew", "--fields", "name,folder")
	rd("add-folder-new-get-folder", "get", "added-folder-new", "--folder", "brandnew")
	mut("add-folder-existing", "pw-folder-existing\n", "add", "added-folder-existing", "fe", "--folder", "work")
	rd("add-folder-existing-get-raw", "get", "added-folder-existing", "--raw")
	mut("add-folder-nested-existing", "pw-nested\n", "add", "added-nested", "--folder", "work/infra")
	rd("add-folder-nested-get-raw", "get", "added-nested", "--raw")
	mut("add-folder-second-in-new", "pw-folder-new-2\n", "add", "added-folder-new-2", "--folder", "brandnew")
	rd("add-folder-second-search", "search", "added-folder", "--fields", "name,folder", "--folder", "brandnew")
	mut("add-password-only-no-newline", "onlypw", "add", "added-pw-only")
	rd("add-password-only-get-full", "get", "added-pw-only", "--full")
	mut("add-empty-stdin", "", "add", "added-empty")
	rd("add-empty-get-raw", "get", "added-empty", "--raw")
	rd("add-empty-get", "get", "added-empty")
	mut("add-blank-line-only", "\n", "add", "added-blank")
	rd("add-blank-get-raw", "get", "added-blank", "--raw")
	mut("add-hash-password", "#notacomment\n# comment line\nnotes\n", "add", "added-hash")
	rd("add-hash-get-full", "get", "added-hash", "--full")
	mut("add-blank-lines", "pw-blank-lines\n\n\nnotes after blanks\n# dropped\nlast\n\n\n", "add", "added-blank-lines")
	rd("add-blank-lines-get-raw", "get", "added-blank-lines", "--raw")
	mut("add-crlf", "pw-crlf\r\nnotes-crlf\r\n", "add", "added-crlf")
	rd("add-crlf-get-raw", "get", "added-crlf", "--raw")
	mut("add-unicode", "pä55wörd-日本\nnötes ünï\n", "add", "Ünï-added", "üser-new")
	rd("add-unicode-get-raw", "get", "Ünï-added", "--raw")
	mut("add-duplicate", "pw-dup\n", "add", "github", "foo")
	rd("add-duplicate-get", "get", "github", "foo", "--folder", "work")
	rd("add-duplicate-ambiguous", "get", "github", "dup-none")
	mut("add-long-notes", "pw-long\n"+longNotes(), "add", "added-long")
	rd("add-long-get-full", "get", "added-long", "--full")
	add("add-no-name", "pw\n", "add")
	add("add-uri-invalid-ok", "pw\n", "add", "bad", "--uri", "not a url").Mutates = true
	rd("add-uri-invalid-get-raw", "get", "bad", "--raw")
	add("add-locked", "pw-locked\n", "add", "added-locked").Setup = SetupLocked
	out[len(out)-1].Mutates = true
	rd("add-locked-get", "get", "added-locked")
	add("add-noagent", "pw-noagent\n", "add", "added-noagent").Setup = SetupNoAgent
	out[len(out)-1].Mutates = true
	rd("add-noagent-get", "get", "added-noagent")
	mut("add-bob", "pw-bob-added\nbob notes\n", "add", "bob-added", "bu").Account = "bob"
	rd("add-bob-get-raw", "get", "bob-added", "--raw").Account = "bob"
	rd("add-bob-list", "list", "--fields", "id,name,user").Account = "bob"
	mut("add-carol", "pw-carol-added\n", "add", "carol-added", "--folder", "carolfolder").Account = "carol"
	rd("add-carol-get-raw", "get", "carol-added", "--raw").Account = "carol"
	rd("add-carol-list", "list", "--fields", "name,folder").Account = "carol"

	// generate with a name
	gen("generate-named", shape("all", 24), "gen1", "generate", "24", "gen-named", "gen-user", "--folder", "work")
	rd("generate-named-get", "get", "gen-named")
	rd("generate-named-get-raw", "get", "gen-named", "--raw")
	gen("generate-no-symbols", shape("nosymbols", 16), "gen2", "generate", "16", "gen-nosym", "--no-symbols")
	rd("generate-no-symbols-get-full", "get", "gen-nosym", "--full")
	gen("generate-numbers", shape("numbers", 14), "gen3", "generate", "14", "gen-numbers", "nu", "--only-numbers")
	rd("generate-numbers-get", "get", "gen-numbers")
	gen("generate-nonconfusables", shape("nonconf", 18), "gen4", "generate", "18", "gen-nonconf", "--nonconfusables")
	rd("generate-nonconfusables-get", "get", "gen-nonconf")
	gen("generate-diceware", shape("diceware", 5), "gen5", "gen", "5", "gen-dice", "--diceware")
	rd("generate-diceware-get", "get", "gen-dice")
	gen("generate-with-uri", shape("all", 20), "gen6", "generate", "20", "gen-uri", "gu", "--uri", "https://gen.example.com", "--uri", "https://gen2.example.com")
	rd("generate-with-uri-get-raw", "get", "https://gen.example.com/x", "--raw")
	gen("generate-new-folder", shape("all", 12), "gen7", "generate", "12", "gen-newfolder", "--folder", "genfolder")
	rd("generate-new-folder-list", "list", "--fields", "name,folder")
	gen("generate-zero-length", nil, "", "generate", "0", "gen-zero")
	rd("generate-zero-length-get-raw", "get", "gen-zero", "--raw")
	gen("generate-named-locked", shape("all", 10), "gen8", "generate", "10", "gen-locked").Setup = SetupLocked
	rd("generate-named-locked-get", "get", "gen-locked")
	gen("generate-named-bob", shape("nosymbols", 10), "gen9", "generate", "10", "gen-bob", "--no-symbols").Account = "bob"
	rd("generate-named-bob-get-raw", "get", "gen-bob", "--raw").Account = "bob"

	// edit login
	mut("edit-login", "edited-pw\nedited notes\nsecond edited line\n", "edit", "history-entry")
	rd("edit-login-get-full", "get", "history-entry", "--full")
	r := rd("edit-login-history", "history", "history-entry")
	r.TimeDependent = true
	r = rd("edit-login-get-raw", "get", "history-entry", "--raw")
	r.TimeDependent = true
	mut("edit-login-password-only", "pw-only-edit\n", "edit", "notes-entry")
	rd("edit-login-password-only-get-full", "get", "notes-entry", "--full")
	r = rd("edit-login-password-only-history", "history", "notes-entry")
	r.TimeDependent = true
	mut("edit-login-same-password", "pw-nouser\n", "edit", "nouser")
	rd("edit-login-same-password-history", "history", "nouser").TimeDependent = true
	mut("edit-login-empty-stdin", "", "edit", "gitlab")
	rd("edit-login-empty-stdin-get-raw", "get", "gitlab", "--raw").TimeDependent = true
	mut("edit-login-keeps-totp", "pw-totp-edited\nnote on totp\n", "edit", "totp-bare")
	r = rd("edit-login-keeps-totp-code", "code", "totp-bare")
	r.TOTP = "totp-bare"
	rd("edit-login-keeps-totp-full", "get", "totp-bare", "--full")
	mut("edit-login-keeps-fields", "pw-fields-edited\n", "edit", "fields-entry")
	rd("edit-login-keeps-fields-full", "get", "fields-entry", "--full")
	rd("edit-login-keeps-fields-raw", "get", "fields-entry", "--raw").TimeDependent = true
	mut("edit-login-keeps-uris", "pw-multi-edited\n", "edit", "uri-multi")
	rd("edit-login-keeps-uris-raw", "get", "uri-multi", "--raw").TimeDependent = true
	mut("edit-login-reprompt", "pw-reprompt-edited\n", "edit", "reprompt-entry")
	rd("edit-login-reprompt-get", "get", "reprompt-entry")
	mut("edit-login-by-uuid", "pw-by-uuid\n", "edit", "<id:alice/git@gituser>")
	rd("edit-login-by-uuid-get", "get", "git")
	mut("edit-login-with-user-folder", "pw-foo-work\nnotes foo work\n", "edit", "github", "foo", "--folder", "work")
	rd("edit-login-with-user-folder-get-full", "get", "github", "foo", "--folder", "work", "--full")
	rd("edit-login-with-user-folder-other-intact", "get", "github", "bar", "--folder", "work", "--full")
	mut("edit-login-unicode", "pä55-edited\nünï notes\n", "edit", "Café Ünïcödé 日本語")
	rd("edit-login-unicode-get-full", "get", "Café Ünïcödé 日本語", "--full")
	mut("edit-login-org", "pw-org-edited\norg notes edited\n", "edit", "org-login")
	rd("edit-login-org-get-full", "get", "org-login", "--full")
	add("edit-login-org-carol-sync", "", "sync").Account = "carol"
	rd("edit-login-org-carol-get-full", "get", "org-login", "--full").Account = "carol"
	rd("edit-login-org-carol-get-raw", "get", "org-login", "--raw").Account = "carol"
	out[len(out)-1].TimeDependent = true
	rd("edit-login-org-carol-history", "history", "org-login").Account = "carol"
	out[len(out)-1].TimeDependent = true
	rd("edit-login-org-history", "history", "org-login").TimeDependent = true
	mut("edit-login-org-by-carol", "pw-org-by-carol\ncarol was here\n", "edit", "org-login").Account = "carol"
	rd("edit-login-org-by-carol-get", "get", "org-login", "--full").Account = "carol"
	add("edit-login-org-by-carol-alice-sync", "", "sync")
	rd("edit-login-org-by-carol-alice-get", "get", "org-login", "--full")
	mut("edit-login-bob", "pw-bob-bank-edited\n", "edit", "bob-bank").Account = "bob"
	rd("edit-login-bob-get-raw", "get", "bob-bank", "--raw").Account = "bob"
	out[len(out)-1].TimeDependent = true
	rd("edit-login-bob-history", "history", "bob-bank").Account = "bob"
	out[len(out)-1].TimeDependent = true

	// edit note, and the types that edit refuses
	mut("edit-note", "new note content\nsecond note line\n", "edit", "my-note")
	rd("edit-note-get", "get", "my-note")
	rd("edit-note-get-raw", "get", "my-note", "--raw")
	mut("edit-note-empty", "", "edit", "empty-note")
	rd("edit-note-empty-get-raw", "get", "empty-note", "--raw")
	mut("edit-note-hash-lines", "# not a comment? first\nkept\n# dropped\n", "edit", "empty-note")
	rd("edit-note-hash-lines-get-raw", "get", "empty-note", "--raw")
	mut("edit-note-no-trailing-newline", "no newline", "edit", "empty-note")
	rd("edit-note-no-trailing-newline-get-raw", "get", "empty-note", "--raw")
	add("edit-card", "x\n", "edit", "my-card")
	add("edit-identity", "x\n", "edit", "my-identity")
	add("edit-ssh", "x\n", "edit", "ssh-ed25519")
	rd("edit-card-unchanged", "get", "my-card", "--raw")
	add("edit-ambiguous", "x\n", "edit", "github")
	add("edit-missing", "x\n", "edit", "does-not-exist")
	add("edit-no-args", "x\n", "edit")
	mut("edit-locked", "pw-locked-edit\n", "edit", "uri-port").Setup = SetupLocked
	rd("edit-locked-get", "get", "uri-port")
	mut("edit-locked-wrong3", "pw-never\n", "edit", "uri-ip").Setup = SetupLocked
	out[len(out)-1].Pinentry = "wrong3"
	rd("edit-locked-wrong3-get", "get", "uri-ip")
	mut("edit-noagent", "pw-noagent-edit\n", "edit", "uri-host").Setup = SetupNoAgent
	rd("edit-noagent-get", "get", "uri-host")

	// remove
	mut("remove-added", "", "remove", "added-nouser")
	rd("remove-added-get", "get", "added-nouser")
	rd("remove-added-list", "list", "--fields", "name,user")
	mut("remove-alias-rm", "", "rm", "added-basic", "added-user")
	rd("remove-alias-get", "get", "<id:alice/added-basic@added-user>")
	mut("remove-by-uuid", "", "remove", "<id:alice/added-uris@uri-user>")
	rd("remove-by-uuid-get", "get", "https://a.example.com/zzz")
	mut("remove-folder-entry", "", "remove", "added-folder-existing", "--folder", "work")
	rd("remove-folder-entry-search", "search", "added", "--fields", "name,folder")
	add("remove-ambiguous", "", "remove", "github")
	add("remove-missing", "", "remove", "does-not-exist")
	add("remove-no-args", "", "remove")
	rd("remove-ambiguous-intact", "search", "github", "--fields", "id,name,user,folder")
	mut("remove-ignorecase", "", "remove", "-i", "ADDED-HASH")
	rd("remove-ignorecase-get", "get", "added-hash")
	mut("remove-card", "", "remove", "my-card")
	rd("remove-card-get", "get", "my-card")
	rd("remove-card-list", "search", "my-", "--fields", "name,type")
	mut("remove-note", "", "remove", "my-note")
	mut("remove-reprompt", "", "remove", "reprompt-entry")
	rd("remove-reprompt-get", "get", "reprompt-entry")
	mut("remove-org-entry", "", "remove", "github", "orguser")
	rd("remove-org-entry-alice-list", "search", "github", "--fields", "id,name,user,folder")
	add("remove-org-entry-carol-sync", "", "sync").Account = "carol"
	rd("remove-org-entry-carol-list", "list", "--fields", "name,user").Account = "carol"
	rd("remove-org-entry-carol-get", "get", "github").Account = "carol"
	mut("remove-locked", "", "remove", "added-folder-new-2").Setup = SetupLocked
	rd("remove-locked-get", "get", "added-folder-new-2")
	mut("remove-bob", "", "remove", "bob-added").Account = "bob"
	rd("remove-bob-list", "list", "--fields", "name,user").Account = "bob"
	mut("remove-deleted-twice", "", "remove", "added-one-uri")
	add("remove-same-again", "", "remove", "added-one-uri")
	add("remove-extra-arg", "", "remove", "uri-never", "u", "extra")

	// purge, at the end because the local database must be fetched again afterwards
	add("purge-after-changes", "", "purge")
	add("list-after-changes-purge", "", "list", "--fields", "name,user,folder").Setup = SetupLoggedOut
	add("get-after-changes-purge", "", "get", "history-entry", "--full").Setup = SetupLoggedOut
	// rbw encrypts the edited password of an entry with an item key under the wrong key.
	// The entry then fails the MAC check, and every call that decrypts all names fails.
	mut("edit-login-itemkey", "pw-itemkey-edited\nitemkey notes edited\n", "edit", "itemkey-entry")
	rd("edit-login-itemkey-get-raw", "get", "itemkey-entry", "--raw").TimeDependent = true
	rd("edit-login-itemkey-list", "list")
	rd("edit-login-itemkey-search", "search", "github")
	rd("edit-login-itemkey-get-other", "get", "gitlab")
	rd("edit-login-itemkey-get-self", "get", "itemkey-entry")
	rd("edit-login-itemkey-get-by-uuid", "get", "<id:alice/itemkey-entry@keyed>")
	mut("remove-itemkey", "", "remove", "itemkey-entry")
	rd("remove-itemkey-get", "get", "itemkey-entry")
	rd("remove-itemkey-list", "list", "--fields", "name,user")
	return out
}

func longNotes() string {
	s := ""
	for i := 1; i <= 40; i++ {
		s += "notes line " + string(rune('A'+i%26)) + " with some words to make the line longer\n"
	}
	return s
}
