package seed

const (
	orgName        = "gbw-org"
	collectionName = "gbw-collection"
)

func login(name, folder, user, pw string, uris ...URI) Item {
	return Item{Type: TypeLogin, Name: name, Folder: folder, Login: &Login{Username: user, Password: pw, URIs: uris}}
}

func uri(u string, match *int) URI { return URI{URI: u, Match: match} }

func aliceItems() ([]Item, error) {
	ed, err := Ed25519Key()
	if err != nil {
		return nil, err
	}
	rsaKey, err := RSAKey3072()
	if err != nil {
		return nil, err
	}
	items := []Item{
		// Same name, different users and folders.
		login("github", "work", "foo", "pw-github-work-foo", uri("https://github.com/login", nil)),
		login("github", "work", "bar", "pw-github-work-bar", uri("https://github.com/login", nil)),
		login("github", "personal", "foo", "pw-github-personal-foo"),
		login("github", "", "nofolder", "pw-github-nofolder"),
		// Names that are prefixes of other names.
		login("git", "", "gituser", "pw-git"),
		login("gitlab", "", "gluser", "pw-gitlab", uri("https://gitlab.com", nil)),
		login("work-infra-server", "work/infra", "root", "pw-infra", uri("ssh://10.0.0.5", nil)),
		login("nouser", "", "", "pw-nouser"),
		login("5f2d8e1a-3b4c-4d6e-8f70-1a2b3c4d5e6f", "", "uuiduser", "pw-uuid"),
		login("MiXeD CaSe Name", "", "mixed", "pw-mixed"),
		login("name with  spaces", "personal", "spacey", "pw-spaces"),
		login("Café Ünïcödé 日本語", "personal", "üser", "pw-unicode-é"),
		{
			Type: TypeLogin, Name: "notes-entry", Login: &Login{Username: "noter", Password: "pw-notes"},
			Notes: "first line\nsecond line\n\nfourth line after a blank line",
		},
		{
			Type: TypeLogin, Name: "history-entry", Login: &Login{Username: "hist", Password: "pw-history-current"},
			History: []Password{
				{Password: "pw-history-old-2", LastUsedDate: "2024-06-01T12:00:00.000Z"},
				{Password: "pw-history-old-1", LastUsedDate: "2023-01-15T08:30:00.000Z"},
			},
		},
		{
			Type: TypeLogin, Name: "fields-entry", Login: &Login{Username: "fielder", Password: "pw-fields"},
			Fields: []Field{
				{Type: FieldText, Name: "text-field", Value: "text value"},
				{Type: FieldHidden, Name: "hidden-field", Value: "hidden value"},
				{Type: FieldBoolean, Name: "bool-true", Value: "true"},
				{Type: FieldBoolean, Name: "bool-false", Value: "false"},
				{Type: FieldLinked, Name: "linked-username", LinkedID: 100},
				{Type: FieldLinked, Name: "linked-password", LinkedID: 101},
				{Type: FieldText, Name: "", Value: "value of the field without name"},
			},
		},

		// One entry for each URI match type, and special URI shapes.
		login("uri-default", "", "u", "pw-uri", uri("https://default.example.com/path", nil)),
		login("uri-domain", "", "u", "pw-uri", uri("https://www.domain.example.com/a", ptr(MatchDomain))),
		login("uri-host", "", "u", "pw-uri", uri("https://host.example.com:8443/a", ptr(MatchHost))),
		login("uri-startswith", "", "u", "pw-uri", uri("https://start.example.com/prefix/", ptr(MatchStartsWith))),
		login("uri-exact", "", "u", "pw-uri", uri("https://exact.example.com/exact", ptr(MatchExact))),
		login("uri-regex", "", "u", "pw-uri", uri(`^https://regex\.example\.com/.*$`, ptr(MatchRegex))),
		login("uri-never", "", "u", "pw-uri", uri("https://never.example.com", ptr(MatchNever))),
		login("uri-multi", "", "u", "pw-uri",
			uri("https://multi-a.example.com", nil),
			uri("https://multi-b.example.com/b", ptr(MatchHost)),
			uri("https://multi-c.example.com/c", ptr(MatchExact)),
			uri("androidapp://com.example.app", nil)),
		login("uri-port", "", "u", "pw-uri", uri("https://port.example.com:8443/login", nil)),
		login("uri-ip", "", "u", "pw-uri", uri("http://192.168.1.10:8080/admin", nil)),
		login("uri-schemeless", "", "u", "pw-uri", uri("schemeless.example.org/login", nil)),
		login("uri-barehost", "", "u", "pw-uri", uri("barehost.example.org", nil)),
		login("uri-hostport", "", "u", "pw-uri", uri("hostport.example.org:8080", nil)),
		login("uri-barehost-host", "", "u", "pw-uri", uri("barehosthost.example.org", ptr(MatchHost))),

		// TOTP forms.
		totp("totp-bare", "JBSWY3DPEHPK3PXP"),
		totp("totp-spaced", "jbsw y3dp ehpk 3pxp"),
		totp("totp-otpauth", "otpauth://totp/Example:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example&algorithm=SHA256&digits=8&period=60"),
		totp("totp-steam", "steam://JBSWY3DPEHPK3PXP"),

		{Type: TypeLogin, Name: "reprompt-entry", Reprompt: 1, Login: &Login{Username: "careful", Password: "pw-reprompt"}},
		{Type: TypeLogin, Name: "itemkey-entry", ItemKey: true, Login: &Login{Username: "keyed", Password: "pw-itemkey",
			URIs: []URI{uri("https://itemkey.example.com", nil)}}, Notes: "protected by an item key"},
		{Type: TypeLogin, Name: "history-six", Login: &Login{Username: "hist6", Password: "pw-history6-current"},
			History: []Password{
				{Password: "pw-h6-6", LastUsedDate: "2024-06-06T06:06:06.000Z"},
				{Password: "pw-h6-5", LastUsedDate: "2024-05-05T05:05:05.000Z"},
				{Password: "pw-h6-4", LastUsedDate: "2024-04-04T04:04:04.000Z"},
				{Password: "pw-h6-3", LastUsedDate: "2024-03-03T03:03:03.000Z"},
				{Password: "pw-h6-2", LastUsedDate: "2024-02-02T02:02:02.000Z"},
				{Password: "pw-h6-1", LastUsedDate: "2024-01-01T01:01:01.000Z"},
			}},
		{Type: TypeCard, Name: "itemkey-card", ItemKey: true, Notes: "card with item key", Card: &Card{
			CardholderName: "Key Holder", Brand: "Mastercard", Number: "5555555555554444", ExpMonth: "01", ExpYear: "2031", Code: "456"}},
		{Type: TypeIdentity, Name: "itemkey-identity", ItemKey: true, Notes: "identity with item key", Identity: &Identity{
			FirstName: "Key", LastName: "Holder", City: "Keytown", Email: "key@example.com"}},
		{Type: TypeSecureNote, Name: "itemkey-note", ItemKey: true, Notes: "note with item key\nsecond line"},
		{Type: TypeLogin, Name: "nopassword-entry", Login: &Login{Username: "nopw"}},
		{Type: TypeCard, Name: "empty-card", Card: &Card{Brand: "Visa"}},
		{Type: TypeIdentity, Name: "empty-identity", Identity: &Identity{City: "Nowhere"}},
		{Type: TypeSecureNote, Name: "empty-note"},
		{Type: TypeLogin, Name: "deleted-entry", Deleted: true, Login: &Login{Username: "gone", Password: "pw-deleted"}},

		{Type: TypeCard, Name: "my-card", Folder: "personal", Notes: "card notes", Card: &Card{
			CardholderName: "Alice Example", Brand: "Visa", Number: "4111111111111111",
			ExpMonth: "12", ExpYear: "2030", Code: "123"},
			Fields: append(customPair(), Field{Type: FieldText, Name: "code", Value: "custom-code"},
				Field{Type: FieldText, Name: "number", Value: "custom-number-shadowed"})},
		{Type: TypeIdentity, Name: "my-identity", Identity: &Identity{
			Title: "Ms", FirstName: "Alice", MiddleName: "Q", LastName: "Example",
			Address1: "1 Test Street", Address2: "Floor 2", Address3: "Room 3", City: "Testville",
			State: "TS", PostalCode: "12345", Country: "FR", Company: "Example Corp",
			Email: "alice.identity@example.com", Phone: "+33 1 23 45 67 89", SSN: "078-05-1120",
			Username: "alice-id", PassportNumber: "X1234567", LicenseNumber: "D9876543"},
			Fields: append(customPair(), Field{Type: FieldText, Name: "address1", Value: "custom-address1"},
				Field{Type: FieldText, Name: "email", Value: "custom-email-shadowed"})},
		{Type: TypeSecureNote, Name: "my-note", Notes: "secure note line 1\nsecure note line 2", Fields: customPair()},
		{Type: TypeSSHKey, Name: "ssh-ed25519", SSHKey: ed, Fields: customPair()},
		{Type: TypeSSHKey, Name: "ssh-rsa3072", SSHKey: rsaKey},

		// Organization items. Alice owns the organization.
		{Type: TypeLogin, Name: "org-login", Org: orgName, Login: &Login{Username: "orguser", Password: "pw-org",
			URIs: []URI{uri("https://org.example.com", nil)}}, Notes: "organization entry"},
		{Type: TypeLogin, Name: "github", Org: orgName, Login: &Login{Username: "orguser", Password: "pw-github-org"}},
		{Type: TypeLogin, Name: "org-reprompt-entry", Org: orgName, Reprompt: 1, Notes: "org reprompt",
			Login: &Login{Username: "orgcareful", Password: "pw-org-reprompt"}},
	}
	return items, nil
}

// customPair returns one text field and one hidden field for the entry types that have no field of their own.
func customPair() []Field {
	return []Field{
		{Type: FieldText, Name: "custom-text", Value: "custom text value"},
		{Type: FieldHidden, Name: "custom-hidden", Value: "custom hidden value"},
	}
}

func totp(name, secret string) Item {
	return Item{Type: TypeLogin, Name: name, Login: &Login{Username: "totp-user", Password: "pw-totp", TOTP: secret}}
}

func bobItems() []Item {
	return []Item{
		login("github", "", "bobuser", "pw-bob-github", uri("https://github.com", nil)),
		login("bob-bank", "", "bob", "pw-bob-bank"),
		login("bob-mail", "", "bob@example.com", "pw-bob-mail", uri("https://mail.example.com", nil)),
	}
}

func carolItems() []Item {
	return []Item{
		login("carol-login", "", "carol", "pw-carol"),
	}
}

func daveItems() []Item {
	return []Item{
		login("dave-login", "", "dave", "pw-dave-login", uri("https://dave.example.com", nil)),
		login("dave-second", "", "dave2", "pw-dave-second"),
	}
}
