package diff

import "strings"

func init() { register("get", getScenarios()) }

// Entries by type. Each name is unique in the alice fixture when matched exactly.
var (
	loginEntries = []string{
		"git", "gitlab", "nouser", "notes-entry", "history-entry", "fields-entry", "totp-bare", "totp-otpauth",
		"uri-multi", "itemkey-entry", "reprompt-entry", "org-login", "nopassword-entry", "MiXeD CaSe Name",
		"Café Ünïcödé 日本語", "5f2d8e1a-3b4c-4d6e-8f70-1a2b3c4d5e6f",
		"history-six", "uri-barehost", "uri-hostport", "uri-barehost-host", "org-reprompt-entry",
	}
	otherEntries = []string{
		"my-card", "my-identity", "my-note", "ssh-ed25519", "ssh-rsa3072", "empty-card", "empty-identity", "empty-note",
		"itemkey-card", "itemkey-identity", "itemkey-note",
	}
)

func getScenarios() []Scenario {
	var out []Scenario
	add := func(name string, args ...string) *Scenario {
		out = append(out, Scenario{Name: name, Args: append([]string{"get"}, args...)})
		return &out[len(out)-1]
	}
	all := append(append([]string{}, loginEntries...), otherEntries...)

	for _, e := range all {
		n := slug(e)
		if e == "5f2d8e1a-3b4c-4d6e-8f70-1a2b3c4d5e6f" {
			n = "uuid-named"
		}
		add("default-"+n, e)
		add("full-"+n, e, "--full")
		add("raw-"+n, e, "--raw")
		add("list-fields-"+n, e, "--list-fields")
	}

	// Aliases that each type accepts.
	loginAliases := []string{"notes", "note", "username", "user", "totp", "code", "uris", "urls", "sites", "password", "PASSWORD", "Username"}
	for _, a := range loginAliases {
		add("login-field-"+customName(a), "notes-entry", "--field", a)
		add("login-field-uris-"+customName(a), "uri-multi", "--field", a)
	}
	add("login-field-short-flag", "notes-entry", "-f", "password")
	add("login-field-equals-form", "notes-entry", "--field=username")
	add("login-field-password-nopassword", "nopassword-entry", "--field", "password")
	add("login-field-totp-none", "nouser", "--field", "totp")
	add("login-field-notes-none", "nouser", "--field", "notes")
	add("login-field-uris-none", "nouser", "--field", "uris")
	add("login-field-username-none", "nouser", "--field", "username")
	for _, a := range []string{"number", "card", "exp", "exp_month", "month", "exp_year", "year", "cvv", "code", "cardholder", "cardholder_name", "name", "brand", "type", "notes", "note", "password", "username"} {
		add("card-field-"+slug(a), "my-card", "--field", a)
	}
	for _, a := range []string{"number", "exp", "cvv", "cardholder", "brand", "notes", "name"} {
		add("empty-card-field-"+slug(a), "empty-card", "--field", a)
	}
	for _, a := range []string{"name", "email", "address", "city", "state", "postcode", "zipcode", "zip", "country", "phone", "ssn",
		"license", "passport", "username", "notes", "title", "first_name", "middle_name", "last_name", "address1", "address2", "address3",
		"company", "identityname", "password"} {
		add("identity-field-"+slug(a), "my-identity", "--field", a)
	}
	for _, a := range []string{"name", "email", "address", "city", "username"} {
		add("empty-identity-field-"+slug(a), "empty-identity", "--field", a)
	}
	for _, a := range []string{"notes", "note", "password", "username"} {
		add("note-field-"+slug(a), "my-note", "--field", a)
	}
	add("empty-note-field-notes", "empty-note", "--field", "notes")
	for _, a := range []string{"fingerprint", "public_key", "private_key", "notes", "password", "username", "name"} {
		add("ssh-field-"+slug(a), "ssh-ed25519", "--field", a)
	}
	for _, a := range []string{"fingerprint", "public_key", "private_key"} {
		add("ssh-rsa-field-"+slug(a), "ssh-rsa3072", "--field", a)
	}

	// Custom fields.
	for _, f := range []string{"text-field", "hidden-field", "bool-true", "bool-false", "linked-username", "linked-password",
		"TEXT-FIELD", "text", "field", "bool", "linked", "", "nosuch", " "} {
		add("custom-field-"+customName(f), "fields-entry", "--field", f)
	}
	add("custom-field-on-card", "my-card", "--field", "text-field")
	add("custom-field-on-itemkey", "itemkey-entry", "--field", "anything")
	add("field-not-found-login", "itemkey-entry", "--field", "bogus")
	add("field-empty-login", "itemkey-entry", "--field", "")
	add("field-missing-value", "itemkey-entry", "--field")

	// The custom field fallback of the types that have no field of their own. The match is a case-insensitive
	// substring of the field name, and the first field wins. A built-in name wins over a custom field.
	for _, e := range []string{"my-card", "my-identity", "my-note", "ssh-ed25519"} {
		for _, f := range []string{"custom-text", "custom-hidden", "CUSTOM-TEXT", "custom", "hidden", "text", "no-such-field"} {
			add("fallback-"+e+"-"+customName(f), e, "--field", f)
		}
	}
	for _, f := range []string{"code", "cvv", "number", "CODE"} {
		add("fallback-my-card-"+customName(f), "my-card", "--field", f)
	}
	for _, f := range []string{"address1", "address", "email", "title", "first_name"} {
		add("fallback-my-identity-"+customName(f), "my-identity", "--field", f)
	}
	for _, e := range []string{"my-card", "my-identity", "my-note", "ssh-ed25519"} {
		add("fallback-"+e+"-list-fields", e, "--list-fields")
		add("fallback-"+e+"-clipboard", e, "--field", "custom-text", "-c")
	}
	add("itemkey-card-field-number", "itemkey-card", "--field", "number")
	add("itemkey-card-field-cvv", "itemkey-card", "--field", "cvv")
	add("itemkey-card-field-exp", "itemkey-card", "--field", "exp")
	add("itemkey-identity-field-email", "itemkey-identity", "--field", "email")
	add("itemkey-identity-field-city", "itemkey-identity", "--field", "city")
	add("itemkey-identity-field-name", "itemkey-identity", "--field", "name")
	add("itemkey-note-field-notes", "itemkey-note", "--field", "notes")
	add("itemkey-card-by-uuid", "<id:alice/itemkey-card>")
	add("itemkey-identity-by-uuid-raw", "<id:alice/itemkey-identity>", "--raw")

	// Precedence of the output flags.
	add("prec-list-fields-raw", "my-card", "--list-fields", "--raw")
	add("prec-list-fields-full", "my-card", "--list-fields", "--full")
	add("prec-list-fields-field", "my-card", "--list-fields", "--field", "number")
	add("prec-raw-full", "my-card", "--raw", "--full")
	add("prec-raw-field", "my-card", "--raw", "--field", "number")
	add("prec-full-field", "my-card", "--full", "--field", "number")
	add("prec-short-flags", "my-card", "-l", "-f", "number")
	add("full-login-folder-user", "github", "foo", "--folder", "work", "--full")
	add("raw-login-folder-user", "github", "foo", "--folder", "work", "--raw")

	// Needles by name, user and folder.
	add("name-exact-prefix-of-others", "git")
	add("name-substring-unique", "gitl")
	add("name-substring-many", "gi")
	add("name-multiple-same", "github")
	add("name-missing", "does-not-exist")
	add("name-empty", "")
	add("name-case-no-flag", "mixed case name")
	add("name-case-flag", "-i", "mixed case name")
	add("name-case-long-flag", "--ignorecase", "mixed case name")
	add("name-case-flag-upper", "-i", "MIXED CASE NAME")
	add("name-case-substring-flag", "-i", "mixed")
	add("name-substring-case-no-flag", "mixed")
	add("name-unicode-ignorecase", "-i", "café ünïcödé 日本語")
	add("name-unicode-no-flag-lower", "café ünïcödé 日本語")
	add("name-unicode-substring", "日本語")
	add("name-double-space", "name with  spaces")
	add("name-single-space", "name with spaces")
	add("name-with-user", "name with  spaces", "spacey")
	add("name-unicode-user", "Café Ünïcödé 日本語", "üser")
	add("user-foo-ambiguous", "github", "foo")
	add("user-bar", "github", "bar")
	add("user-nofolder", "github", "nofolder")
	add("user-org", "github", "orguser")
	add("user-substring", "github", "fo")
	add("user-substring-bar", "github", "ba")
	add("user-case", "github", "FOO")
	add("user-case-flag", "-i", "github", "FOO")
	add("user-unknown", "github", "nobody")
	add("user-given-entry-without-user", "nouser", "x")
	add("user-empty-string", "github", "")
	add("user-on-unique-name", "gitlab", "gluser")
	add("user-on-unique-name-wrong", "gitlab", "wrong")
	add("folder-work", "github", "--folder", "work")
	add("folder-work-foo", "github", "foo", "--folder", "work")
	add("folder-work-bar", "github", "bar", "--folder", "work")
	add("folder-personal", "github", "--folder", "personal")
	add("folder-personal-foo", "github", "foo", "--folder", "personal")
	add("folder-substring", "github", "foo", "--folder", "pers")
	add("folder-case", "github", "foo", "--folder", "Personal")
	add("folder-case-flag", "-i", "github", "foo", "--folder", "PERSONAL")
	add("folder-missing", "github", "--folder", "nope")
	add("folder-empty-string", "github", "--folder", "")
	add("folder-nested", "work-infra-server", "--folder", "work/infra")
	add("folder-parent-of-nested", "work-infra-server", "--folder", "work")
	add("folder-nested-substring", "work-infra-server", "--folder", "infra")
	add("folder-name-without-folder-entry", "git", "--folder", "work")
	add("folder-equals-form", "github", "foo", "--folder=work")
	add("no-folder-strictness", "github", "nofolder")

	// UUID needles.
	add("uuid-lower", "<id:alice/github@nofolder>")
	add("uuid-upper", "<ID:alice/github@nofolder>")
	add("uuid-simple", "<idhex:alice/github@nofolder>")
	add("uuid-simple-upper", "<IDHEX:alice/github@nofolder>")
	add("uuid-ignores-user", "<id:alice/github@nofolder>", "nobody")
	add("uuid-ignores-folder", "<id:alice/github@nofolder>", "--folder", "work")
	add("uuid-full", "<id:alice/github@nofolder>", "--full")
	add("uuid-raw", "<id:alice/work/github@foo>", "--raw")
	add("uuid-of-card", "<id:alice/personal/my-card>")
	add("uuid-unknown", "11111111-2222-4333-8444-555555555555")
	add("uuid-unknown-ignorecase", "-i", "11111111-2222-4333-8444-555555555555")
	add("uuid-unknown-simple", "11111111222243338444555555555555")
	add("uuid-org-entry", "<id:org/org-login@orguser>")
	add("uuid-deleted-entry-missing", "<id:alice/deleted-entry@gone>")
	add("uuid-named-entry-exact", "5f2d8e1a-3b4c-4d6e-8f70-1a2b3c4d5e6f")
	add("uuid-named-entry-upper", "5F2D8E1A-3B4C-4D6E-8F70-1A2B3C4D5E6F")
	add("uuid-named-entry-upper-ignorecase", "-i", "5F2D8E1A-3B4C-4D6E-8F70-1A2B3C4D5E6F")
	add("uuid-named-entry-simple", "5f2d8e1a3b4c4d6e8f701a2b3c4d5e6f")
	add("uuid-named-entry-with-user", "5f2d8e1a-3b4c-4d6e-8f70-1a2b3c4d5e6f", "uuiduser")
	add("uuid-named-entry-with-wrong-user", "5f2d8e1a-3b4c-4d6e-8f70-1a2b3c4d5e6f", "nobody")
	add("uuid-prefix", "5f2d8e1a")
	add("deleted-entry-by-name", "deleted-entry")

	// URI needles for each match type.
	uri := func(name, u string, more ...string) { add("uri-"+name, append([]string{u}, more...)...) }
	uri("default-same-path", "https://default.example.com/path")
	uri("default-other-path", "https://default.example.com/other/deep?x=1#frag")
	uri("default-subdomain", "https://sub.default.example.com/")
	uri("default-wrong-scheme", "http://default.example.com/path")
	uri("default-parent-domain", "https://example.com/")
	uri("default-lookalike", "https://notdefault.example.com/")
	uri("default-port", "https://default.example.com:9000/")
	uri("default-explicit-443", "https://default.example.com:443/")
	uri("default-uppercase-host", "https://DEFAULT.EXAMPLE.COM/")
	uri("domain-subdomain", "https://x.www.domain.example.com/")
	uri("domain-exact-host", "https://www.domain.example.com/zzz")
	uri("domain-parent", "https://domain.example.com/")
	uri("host-same", "https://host.example.com:8443/zzz")
	uri("host-other-port", "https://host.example.com/")
	uri("host-subdomain", "https://sub.host.example.com:8443/")
	uri("startswith-match", "https://start.example.com/prefix/abc")
	uri("startswith-exact-prefix", "https://start.example.com/prefix/")
	uri("startswith-other", "https://start.example.com/other")
	uri("startswith-shorter", "https://start.example.com/prefix")
	uri("exact-match", "https://exact.example.com/exact")
	uri("exact-slash", "https://exact.example.com/exact/")
	uri("exact-query", "https://exact.example.com/exact?x=1")
	uri("regex-match", "https://regex.example.com/anything")
	uri("regex-no-match", "https://regex.example.com")
	uri("regex-other-host", "https://other.example.com/x")
	uri("never", "https://never.example.com")
	uri("multi-a", "https://multi-a.example.com/x")
	uri("multi-b", "https://multi-b.example.com/b")
	uri("multi-b-other-path", "https://multi-b.example.com/c")
	uri("multi-c", "https://multi-c.example.com/c")
	uri("multi-c-other", "https://multi-c.example.com/d")
	uri("androidapp-not-special", "androidapp://com.example.app")
	uri("port-match", "https://port.example.com:8443/login")
	uri("port-missing", "https://port.example.com/login")
	uri("ip-match", "http://192.168.1.10:8080/admin")
	uri("ip-other-port", "http://192.168.1.10:9090/admin")
	uri("ip-https", "https://192.168.1.10:8080/admin")
	uri("schemeless-https", "https://schemeless.example.org/login")
	uri("schemeless-subdomain", "https://sub.schemeless.example.org/")
	uri("ssh-not-special", "ssh://10.0.0.5")
	// Stored URIs without a scheme are not URLs: the match is the host or host:port text, or its ".host" suffix.
	uri("barehost-equal", "https://barehost.example.org/page")
	uri("barehost-equal-http", "http://barehost.example.org")
	uri("barehost-equal-ftp", "ftp://barehost.example.org/")
	uri("barehost-port", "https://barehost.example.org:8443/")
	uri("barehost-subdomain", "https://sub.barehost.example.org/")
	uri("barehost-deep-subdomain", "https://a.b.barehost.example.org/x")
	uri("barehost-lookalike", "https://notbarehost.example.org/")
	uri("barehost-parent", "https://example.org/")
	uri("barehost-uppercase", "https://BAREHOST.EXAMPLE.ORG/")
	uri("hostport-equal", "https://hostport.example.org:8080/")
	uri("hostport-equal-http", "http://hostport.example.org:8080/path")
	uri("hostport-subdomain", "https://sub.hostport.example.org:8080/")
	uri("hostport-no-port", "https://hostport.example.org/")
	uri("hostport-other-port", "https://hostport.example.org:9090/")
	uri("barehost-host-type-equal", "https://barehosthost.example.org/")
	uri("barehost-host-type-http", "http://barehosthost.example.org/x")
	uri("barehost-host-type-subdomain", "https://sub.barehosthost.example.org/")
	uri("barehost-host-type-port", "https://barehosthost.example.org:8443/")
	uri("github-ambiguous", "https://github.com/login")
	uri("github-with-user", "https://github.com/login", "bar")
	uri("github-with-folder", "https://github.com/", "--folder", "work", "foo")
	uri("github-wrong-scheme", "http://github.com/")
	uri("github-bob", "https://github.com")
	uri("gitlab-no-path", "https://gitlab.com")
	uri("gitlab-www", "https://www.gitlab.com/x")
	uri("itemkey", "https://itemkey.example.com/page")
	uri("org", "https://org.example.com/")
	uri("full", "https://org.example.com/", "--full")
	uri("raw", "https://itemkey.example.com/", "--raw")
	uri("ftp-special", "ftp://default.example.com/")
	uri("ws-special", "ws://default.example.com/")
	uri("file-special", "file:///etc/passwd")
	uri("mailto-not-special", "mailto:someone@example.com")
	uri("invalid-port", "https://default.example.com:99999/")
	uri("ignorecase-flag", "-i", "https://DEFAULT.example.com/")
	uri("no-host", "https://")

	// Entries with a reprompt, and the states of the agent.
	add("reprompt-default", "reprompt-entry")
	add("reprompt-full", "reprompt-entry", "--full")
	add("reprompt-raw", "reprompt-entry", "--raw")
	add("reprompt-field-username", "reprompt-entry", "--field", "username")
	add("reprompt-field-password", "reprompt-entry", "--field", "password")
	add("reprompt-list-fields", "reprompt-entry", "--list-fields")
	r := add("reprompt-wrong3", "reprompt-entry")
	r.Pinentry = "wrong3"
	r = add("reprompt-wrong-then-right", "reprompt-entry")
	r.Pinentry = "wrong-then-right"
	r = add("reprompt-cancel", "reprompt-entry")
	r.Pinentry = "cancel"
	r = add("reprompt-no-rule", "reprompt-entry")
	r.Pinentry = "none"
	add("reprompt-by-uuid", "<id:alice/reprompt-entry@careful>")
	add("reprompt-org-default", "org-reprompt-entry")
	add("reprompt-org-full", "org-reprompt-entry", "--full")
	add("reprompt-org-raw", "org-reprompt-entry", "--raw")
	add("reprompt-org-field-username", "org-reprompt-entry", "--field", "username")
	add("reprompt-org-wrong3", "org-reprompt-entry").Pinentry = "wrong3"
	add("reprompt-org-wrong-then-right", "org-reprompt-entry").Pinentry = "wrong-then-right"
	add("reprompt-org-cancel", "org-reprompt-entry").Pinentry = "cancel"
	add("reprompt-org-no-rule", "org-reprompt-entry").Pinentry = "none"
	add("reprompt-org-carol", "org-reprompt-entry").Account = "carol"
	add("reprompt-org-carol-full", "org-reprompt-entry", "--full").Account = "carol"
	add("reprompt-org-carol-cancel", "org-reprompt-entry").Account, out[len(out)-1].Pinentry = "carol", "cancel"
	add("reprompt-crash", "reprompt-entry").Pinentry = "crash"
	add("reprompt-garbage", "reprompt-entry").Pinentry = "garbage"
	add("reprompt-twice-default", "reprompt-entry", "careful")
	add("locked", "gitlab").Setup = SetupLocked
	add("locked-wrong3", "gitlab").Setup, out[len(out)-1].Pinentry = SetupLocked, "wrong3"
	add("locked-cancel", "gitlab").Setup, out[len(out)-1].Pinentry = SetupLocked, "cancel"
	add("locked-full", "gitlab", "--full").Setup = SetupLocked
	add("noagent", "gitlab").Setup = SetupNoAgent
	add("loggedout", "gitlab").Setup = SetupLoggedOut
	add("configured-not-logged-in", "gitlab").Setup = SetupConfigured
	add("no-config", "gitlab").Setup = SetupFresh

	// Clipboard and flags that a headless host cannot serve.
	add("clipboard-default", "gitlab", "--clipboard")
	add("clipboard-short", "gitlab", "-c")
	add("clipboard-full", "gitlab", "--full", "-c")
	add("clipboard-field", "gitlab", "-c", "--field", "username")
	add("clipboard-raw", "gitlab", "-c", "--raw")
	add("clipboard-list-fields", "gitlab", "-c", "--list-fields")

	// Argument errors.
	add("no-args")
	add("three-positionals", "a", "b", "c")
	add("unknown-flag", "--bogus", "x")
	add("short-ignorecase-combined", "-il", "my-card")
	add("double-dash-needle", "--", "-weird")
	add("flags-before-needle", "--full", "my-card")
	add("flags-after-user", "github", "foo", "--folder", "work", "--raw", "-i")

	// Other accounts. Carol sees the organization entries. Bob uses Argon2id.
	acc := func(name, account string, args ...string) *Scenario {
		sc := add(name, args...)
		sc.Account = account
		return sc
	}
	acc("carol-github-org", "carol", "github")
	acc("carol-github-org-full", "carol", "github", "--full")
	acc("carol-github-org-raw", "carol", "github", "--raw")
	acc("carol-org-login", "carol", "org-login")
	acc("carol-org-login-full", "carol", "org-login", "--full")
	acc("carol-org-login-raw", "carol", "org-login", "--raw")
	acc("carol-org-login-uuid", "carol", "<id:org/org-login@orguser>")
	acc("carol-own-entry", "carol", "carol-login")
	acc("carol-own-entry-raw", "carol", "carol-login", "--raw")
	acc("carol-no-alice-entry", "carol", "gitlab")
	acc("carol-uri-org", "carol", "https://org.example.com/")
	acc("carol-itemkey-missing", "carol", "itemkey-entry")
	acc("bob-github", "bob", "github")
	acc("bob-github-full", "bob", "github", "--full")
	acc("bob-github-raw", "bob", "github", "--raw")
	acc("bob-bank", "bob", "bob-bank")
	acc("bob-mail-full", "bob", "bob-mail", "--full")
	acc("bob-mail-user", "bob", "bob-mail", "bob@example.com")
	acc("bob-mail-raw", "bob", "bob-mail", "--raw")
	acc("bob-uri", "bob", "https://mail.example.com/inbox")
	acc("bob-no-alice-entry", "bob", "gitlab")
	acc("bob-substring", "bob", "bob-")
	acc("bob-locked", "bob", "bob-bank").Setup = SetupLocked
	acc("carol-locked", "carol", "carol-login").Setup = SetupLocked
	return out
}

func customName(f string) string {
	switch f {
	case "":
		return "empty"
	case " ":
		return "space"
	}
	if f != strings.ToLower(f) {
		return "upper-" + slug(f)
	}
	return slug(f)
}
