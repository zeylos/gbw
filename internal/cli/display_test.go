package cli

import (
	"bytes"
	"errors"
	"strings"
	"syscall"
	"testing"
)

func sp(s string) *string { return &s }
func ip(i int) *int       { return &i }

func TestMarshalPrettyEscaping(t *testing.T) {
	cases := map[string]string{
		"plain":        `"plain"`,
		"a\"b":         `"a\"b"`,
		`a\b`:          `"a\\b"`,
		"\n\t\r\b\f":   `"\n\t\r\b\f"`,
		"\x00\x01\x1f": `"\u0000\u0001\u001f"`,
		"<>&":          `"<>&"`,
		"  ":           "\"  \"",
		"日本語é":         `"日本語é"`,
		"\x7f":         "\"\x7f\"",
		"/":            `"/"`,
	}
	for in, want := range cases {
		if got := string(marshalPretty(in)); got != want {
			t.Errorf("%q: got %s, want %s", in, got, want)
		}
	}
}

func TestMarshalPrettyLayout(t *testing.T) {
	v := jobject{
		{"a", nil}, {"b", []any{}}, {"c", jobject{}}, {"d", []any{"x", jobject{{"k", ip(3)}}}},
		{"e", (*string)(nil)}, {"f", sp("v")}, {"g", []string{"p", "q"}},
	}
	want := `{
  "a": null,
  "b": [],
  "c": {},
  "d": [
    "x",
    {
      "k": 3
    }
  ],
  "e": null,
  "f": "v",
  "g": [
    "p",
    "q"
  ]
}`
	if got := string(marshalPretty(v)); got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

func TestFieldAliases(t *testing.T) {
	table := map[string]fieldName{
		"notes": fieldNotes, "note": fieldNotes, "NOTE": fieldNotes, "username": fieldUsername, "user": fieldUsername,
		"password": fieldPassword, "totp": fieldTotp, "code": fieldTotp, "uris": fieldUris, "urls": fieldUris,
		"sites": fieldUris, "identityname": fieldIdentity, "city": fieldCity, "state": fieldState,
		"postcode": fieldPostcode, "zipcode": fieldPostcode, "zip": fieldPostcode, "country": fieldCountry,
		"phone": fieldPhone, "ssn": fieldSsn, "license": fieldLicense, "passport": fieldPassport,
		"number": fieldNumber, "card": fieldNumber, "exp": fieldExp, "exp_month": fieldExpMonth,
		"month": fieldExpMonth, "exp_year": fieldExpYear, "year": fieldExpYear, "cvv": fieldCvv,
		"cardholder": fieldCardholder, "cardholder_name": fieldCardholder, "brand": fieldBrand, "type": fieldBrand,
		"name": fieldName_, "email": fieldEmail, "address1": fieldAddress1, "address2": fieldAddress2,
		"address3": fieldAddress3, "address": fieldAddress, "fingerprint": fieldFingerp,
		"public_key": fieldPublicKey, "private_key": fieldPrivateKey, "title": fieldTitle,
		"first_name": fieldFirstName, "middle_name": fieldMiddleName, "last_name": fieldLastName,
	}
	for in, want := range table {
		if got, ok := parseField(in); !ok || got != want {
			t.Errorf("%q: got %q %v, want %q", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "bogus", "passwordx"} {
		if _, ok := parseField(bad); ok {
			t.Errorf("%q must be unknown", bad)
		}
	}
}

type outRec struct {
	out, errb bytes.Buffer
	stored    []string
}

func (r *outRec) printer(clipboard bool) *printer {
	return &printer{out: &r.out, errw: &r.errb, clipboard: clipboard, store: func(s string) error {
		r.stored = append(r.stored, s)
		return nil
	}}
}

func loginCipher() *decCipher {
	uris := []decURI{{URI: "https://a.example", MatchType: ip(1)}, {URI: "b.example"}}
	return &decCipher{
		ID: "id1", Name: "n", Notes: sp("line1\nline2"),
		Data: decData{Kind: "login", Username: sp("u"), Password: sp("p"), TOTP: sp("SECRET"), URIs: &uris},
		Fields: []decField{
			{Name: sp("Pin"), Value: sp("1234"), Type: ip(0)},
			{Name: sp("Tok"), Value: sp("zz"), Type: ip(1)},
			{Value: nil},
		},
	}
}

func totpStub(s string) (string, error) {
	if s == "bad" {
		return "", errors.New("totp secret was not valid base32")
	}
	return "123456", nil
}

func TestDisplayShort(t *testing.T) {
	ident := &decCipher{Data: decData{Kind: "identity", FirstName: sp("Ann"), LastName: sp("Lee"), Title: sp("Dr")}}
	cases := []struct {
		name   string
		c      *decCipher
		out    string
		errOut string
	}{
		{"login", loginCipher(), "p\n", ""},
		{"login no password", &decCipher{Data: decData{Kind: "login"}}, "", "entry for 'D' had no password\n"},
		{"card", &decCipher{Data: decData{Kind: "card", Number: sp("4111")}}, "4111\n", ""},
		{"card none", &decCipher{Data: decData{Kind: "card"}}, "", "entry for 'D' had no card number\n"},
		{"identity", ident, "Dr Ann Lee\n", ""},
		{"identity none", &decCipher{Data: decData{Kind: "identity"}}, "", "entry for 'D' had no name\n"},
		{"note", &decCipher{Data: decData{Kind: "secure_note"}, Notes: sp("N")}, "N\n", ""},
		{"note none", &decCipher{Data: decData{Kind: "secure_note"}}, "", "entry for 'D' had no notes\n"},
		{"ssh", &decCipher{Data: decData{Kind: "ssh_key", PublicKey: sp("ssh-ed25519 A")}}, "ssh-ed25519 A\n", ""},
		{"ssh none", &decCipher{Data: decData{Kind: "ssh_key"}}, "", "entry for 'D' had no public key\n"},
	}
	for _, c := range cases {
		var r outRec
		c.c.displayShort(r.printer(false), "D")
		if r.out.String() != c.out || r.errb.String() != c.errOut {
			t.Errorf("%s: out %q err %q", c.name, r.out.String(), r.errb.String())
		}
	}
}

func TestDisplayLongLogin(t *testing.T) {
	var r outRec
	loginCipher().displayLong(r.printer(false), "D")
	want := "p\nUsername: u\nTOTP Secret: SECRET\nURI: https://a.example\nMatch type: host\nURI: b.example\n" +
		"Pin: 1234\nTok: zz\n(null): \n\nline1\nline2\n"
	if r.out.String() != want {
		t.Fatalf("got %q\nwant %q", r.out.String(), want)
	}
}

func TestDisplayLongOthers(t *testing.T) {
	var r outRec
	(&decCipher{Data: decData{Kind: "card", Number: sp("4111"), ExpMonth: sp("01"), ExpYear: sp("2030"), Code: sp("123"),
		Cardholder: sp("A B"), Brand: sp("Visa")}, Notes: sp("n")}).displayLong(r.printer(false), "D")
	if want := "4111\nExpiration: 01/2030\nCVV: 123\nName: A B\nBrand: Visa\n\nn\n"; r.out.String() != want {
		t.Errorf("card %q", r.out.String())
	}
	r = outRec{}
	(&decCipher{Data: decData{Kind: "identity", FirstName: sp("A"), Address1: sp("x"), Address3: sp("z"), City: sp("c"),
		PostalCode: sp("1"), SSN: sp("s")}}).displayLong(r.printer(false), "D")
	if want := "A\nAddress: x\nAddress: z\nCity: c\nPostcode: 1\nSSN: s\n"; r.out.String() != want {
		t.Errorf("identity %q", r.out.String())
	}
	r = outRec{}
	(&decCipher{Data: decData{Kind: "secure_note"}, Notes: sp("only")}).displayLong(r.printer(false), "D")
	if r.out.String() != "only\n" {
		t.Errorf("note %q", r.out.String())
	}
	r = outRec{}
	(&decCipher{Data: decData{Kind: "ssh_key", PublicKey: sp("pub"), Fingerprint: sp("SHA256:x"), PrivateKey: sp("priv")},
		Fields: []decField{{Name: sp("f"), Value: sp("v")}}}).displayLong(r.printer(false), "D")
	if want := "pub\nFingerprint: SHA256:x\nf: v\n"; r.out.String() != want {
		t.Errorf("ssh %q", r.out.String())
	}
}

func TestDisplayFieldTable(t *testing.T) {
	login := loginCipher()
	card := &decCipher{Data: decData{Kind: "card", Number: sp("4111"), ExpMonth: sp("01"), ExpYear: sp("2030"), Code: sp("123"),
		Cardholder: sp("A B"), Brand: sp("Visa")}, Notes: sp("cn"), Fields: []decField{{Name: sp("My Card Number"), Value: sp("custom")}}}
	ident := &decCipher{Data: decData{Kind: "identity", FirstName: sp("A"), LastName: sp("B"), Address1: sp("x"), Address2: sp("y"),
		City: sp("c"), State: sp("s"), PostalCode: sp("1"), Country: sp("k"), Phone: sp("p"), Email: sp("e"), SSN: sp("n"),
		LicenseNumber: sp("l"), PassportNumber: sp("pp"), Username: sp("iu")}}
	note := &decCipher{Data: decData{Kind: "secure_note"}, Notes: sp("nn"), Fields: []decField{{Name: sp("Alpha"), Value: sp("1")}}}
	ssh := &decCipher{Data: decData{Kind: "ssh_key", PublicKey: sp("pub"), Fingerprint: sp("fp"), PrivateKey: sp("priv")}, Notes: sp("sn")}
	cases := []struct {
		c     *decCipher
		field string
		want  string
	}{
		{login, "username", "u\n"}, {login, "USER", "u\n"}, {login, "password", "p\n"}, {login, "totp", "123456\n"},
		{login, "code", "123456\n"}, {login, "uris", "https://a.example\nb.example\n"}, {login, "sites", "https://a.example\nb.example\n"},
		{login, "notes", "line1\nline2\n"}, {login, "pin", "1234\n"}, {login, "", "1234\n"}, {login, "tok", "zz\n"},
		{login, "city", ""}, {login, "number", ""},
		{card, "number", "4111\n"}, {card, "exp", "01/2030\n"}, {card, "month", "01\n"}, {card, "year", "2030\n"},
		{card, "cvv", "123\n"}, {card, "code", "custom\n"[:0]}, {card, "name", "A B\n"}, {card, "cardholder_name", "A B\n"},
		{card, "type", "Visa\n"}, {card, "note", "cn\n"}, {card, "my card", "custom\n"},
		{ident, "name", "A B\n"}, {ident, "email", "e\n"}, {ident, "address", "x\ny\n"}, {ident, "zip", "1\n"},
		{ident, "ssn", "n\n"}, {ident, "license", "l\n"}, {ident, "passport", "pp\n"}, {ident, "user", "iu\n"},
		{ident, "address1", ""}, {ident, "title", ""}, {ident, "first_name", ""},
		{note, "notes", "nn\n"}, {note, "alpha", "1\n"}, {note, "password", ""},
		{ssh, "fingerprint", "fp\n"}, {ssh, "public_key", "pub\n"}, {ssh, "private_key", "priv\n"}, {ssh, "notes", "sn\n"},
		{ssh, "password", ""},
	}
	for _, c := range cases {
		var r outRec
		c.c.displayField(r.printer(false), "D", c.field, totpStub)
		if r.out.String() != c.want {
			t.Errorf("%s %q: got %q, want %q", c.c.Data.Kind, c.field, r.out.String(), c.want)
		}
	}
}

func TestDisplayFieldTOTPError(t *testing.T) {
	var r outRec
	c := &decCipher{Data: decData{Kind: "login", TOTP: sp("bad")}}
	c.displayField(r.printer(false), "D", "totp", totpStub)
	if r.out.Len() != 0 || r.errb.String() != "totp secret was not valid base32\n" {
		t.Fatalf("out %q err %q", r.out.String(), r.errb.String())
	}
}

func TestDisplayFieldsList(t *testing.T) {
	var r outRec
	loginCipher().displayFieldsList(r.printer(false))
	if want := "username\ntotp\nuris\npassword\nnotes\nPin\nTok\n"; r.out.String() != want {
		t.Fatalf("login %q", r.out.String())
	}
	r = outRec{}
	(&decCipher{Data: decData{Kind: "identity", FirstName: sp("a"), Address2: sp("x"), Email: sp("e")}}).displayFieldsList(r.printer(false))
	if want := "name\nemail\naddress\n"; r.out.String() != want {
		t.Fatalf("identity %q", r.out.String())
	}
}

func TestClipboardStoresEachLine(t *testing.T) {
	var r outRec
	loginCipher().displayLong(r.printer(true), "D")
	// rbw prints the notes with println! also in clipboard mode.
	if r.out.String() != "\nline1\nline2\n" {
		t.Fatalf("stdout %q", r.out.String())
	}
	if len(r.stored) == 0 || r.stored[len(r.stored)-1] != "(null): " {
		t.Fatalf("stored %q", r.stored)
	}
	if r.stored[0] != "p" || r.stored[1] != "Username: u" {
		t.Fatalf("stored %q", r.stored)
	}
}

func TestCipherJSON(t *testing.T) {
	c := &decCipher{ID: "i", Name: "n", Data: decData{Kind: "secure_note"}, Fields: []decField{}, History: []decHistory{{"d", "p"}}}
	want := `{
  "id": "i",
  "folder": null,
  "name": "n",
  "data": null,
  "fields": [],
  "notes": null,
  "history": [
    {
      "last_used_date": "d",
      "password": "p"
    }
  ]
}`
	if got := string(marshalPretty(c.json())); got != want {
		t.Fatalf("got\n%s", got)
	}
	empty := []decURI{}
	l := &decCipher{ID: "i", Name: "n", Data: decData{Kind: "login", URIs: &empty}, Fields: []decField{{Name: sp("a"), Value: sp("b"), Type: ip(2)}}}
	got := string(marshalPretty(l.json()))
	for _, frag := range []string{`"uris": []`, `"type": "boolean"`, `"totp": null`} {
		if !strings.Contains(got, frag) {
			t.Errorf("missing %s in\n%s", frag, got)
		}
	}
}

type epipeWriter struct{ n int }

func (w *epipeWriter) Write(p []byte) (int, error) { w.n++; return 0, &wrapErr{syscall.EPIPE} }

type wrapErr struct{ error }

func (w *wrapErr) Unwrap() error { return w.error }

func TestPrintListBrokenPipe(t *testing.T) {
	items := []listItem{{ID: "1", Name: sp("a")}, {ID: "2", Name: sp("b")}}
	if err := printList(&epipeWriter{}, items, []string{"name"}, false, false); err != nil {
		t.Fatalf("broken pipe must be silent: %v", err)
	}
	if err := printList(&epipeWriter{}, items, []string{"name"}, true, false); err == nil {
		t.Fatal("raw output reports the error as rbw does")
	}
}

func TestPrintListSortAndProfile(t *testing.T) {
	items := []listItem{
		{Profile: "b", ID: "1", Name: sp("github")}, {Profile: "a", ID: "2", Name: sp("github")},
		{Profile: "a", ID: "3", Name: sp("Zed")}, {Profile: "a", ID: "4"},
	}
	var out bytes.Buffer
	if err := printList(&out, items, []string{"id", "name"}, false, true); err != nil {
		t.Fatal(err)
	}
	if want := "a\t4\t\na\t3\tZed\nb\t1\tgithub\na\t2\tgithub\n"; out.String() != want {
		t.Fatalf("got %q", out.String())
	}
}

func TestParseListFields(t *testing.T) {
	if _, err := parseListFields([]string{"name", "bogus"}, false); err == nil || err.Error() != "unknown field bogus" {
		t.Fatalf("err %v", err)
	}
	if _, err := parseListFields([]string{"uris"}, false); err == nil {
		t.Fatal("uris is not allowed")
	}
	if _, err := parseListFields([]string{"NAME"}, false); err == nil {
		t.Fatal("case sensitive")
	}
	if f, err := parseListFields([]string{"bogus"}, true); err != nil || len(f) != 6 {
		t.Fatalf("raw: %v %v", f, err)
	}
}
