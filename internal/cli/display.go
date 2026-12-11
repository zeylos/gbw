package cli

import (
	"bytes"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/zeylos/gbw/internal/match"
	"github.com/zeylos/gbw/internal/sanitize"
)

// fieldName is the Field enum of rbw: the names of the fields that decrypt and display code use.
type fieldName string

const (
	fieldNotes      fieldName = "notes"
	fieldUsername   fieldName = "username"
	fieldPassword   fieldName = "password"
	fieldTotp       fieldName = "totp"
	fieldUris       fieldName = "uris"
	fieldIdentity   fieldName = "identityname"
	fieldCity       fieldName = "city"
	fieldState      fieldName = "state"
	fieldPostcode   fieldName = "postcode"
	fieldCountry    fieldName = "country"
	fieldPhone      fieldName = "phone"
	fieldSsn        fieldName = "ssn"
	fieldLicense    fieldName = "license"
	fieldPassport   fieldName = "passport"
	fieldNumber     fieldName = "number"
	fieldExp        fieldName = "exp"
	fieldExpMonth   fieldName = "exp_month"
	fieldExpYear    fieldName = "exp_year"
	fieldCvv        fieldName = "cvv"
	fieldCardholder fieldName = "cardholder"
	fieldBrand      fieldName = "brand"
	fieldName_      fieldName = "name"
	fieldEmail      fieldName = "email"
	fieldAddress1   fieldName = "address1"
	fieldAddress2   fieldName = "address2"
	fieldAddress3   fieldName = "address3"
	fieldAddress    fieldName = "address"
	fieldFingerp    fieldName = "fingerprint"
	fieldPublicKey  fieldName = "public_key"
	fieldPrivateKey fieldName = "private_key"
	fieldTitle      fieldName = "title"
	fieldFirstName  fieldName = "first_name"
	fieldMiddleName fieldName = "middle_name"
	fieldLastName   fieldName = "last_name"
)

// fieldAliases is the FromStr table of the Field enum. The key is the lowercase alias.
var fieldAliases = map[string]fieldName{
	"notes": fieldNotes, "note": fieldNotes,
	"username": fieldUsername, "user": fieldUsername,
	"password": fieldPassword,
	"totp":     fieldTotp, "code": fieldTotp,
	"uris": fieldUris, "urls": fieldUris, "sites": fieldUris,
	"identityname": fieldIdentity,
	"city":         fieldCity,
	"state":        fieldState,
	"postcode":     fieldPostcode, "zipcode": fieldPostcode, "zip": fieldPostcode,
	"country":  fieldCountry,
	"phone":    fieldPhone,
	"ssn":      fieldSsn,
	"license":  fieldLicense,
	"passport": fieldPassport,
	"number":   fieldNumber, "card": fieldNumber,
	"exp":       fieldExp,
	"exp_month": fieldExpMonth, "month": fieldExpMonth,
	"exp_year": fieldExpYear, "year": fieldExpYear,
	"cvv":        fieldCvv,
	"cardholder": fieldCardholder, "cardholder_name": fieldCardholder,
	"brand": fieldBrand, "type": fieldBrand,
	"name":        fieldName_,
	"email":       fieldEmail,
	"address1":    fieldAddress1,
	"address2":    fieldAddress2,
	"address3":    fieldAddress3,
	"address":     fieldAddress,
	"fingerprint": fieldFingerp,
	"public_key":  fieldPublicKey,
	"private_key": fieldPrivateKey,
	"title":       fieldTitle,
	"first_name":  fieldFirstName,
	"middle_name": fieldMiddleName,
	"last_name":   fieldLastName,
}

// parseField is Field::from_str: ok is false for an unknown name.
func parseField(s string) (fieldName, bool) {
	f, ok := fieldAliases[match.Lower(s)]
	return f, ok
}

type decField struct {
	Name, Value *string
	Type        *int
}

type decURI struct {
	URI       string
	MatchType *int
}

type decHistory struct{ LastUsedDate, Password string }

// decData is DecryptedData: Kind selects the used fields.
type decData struct {
	Kind string // a db entry type

	Username, Password, TOTP *string
	URIs                     *[]decURI

	Cardholder, Number, Brand, ExpMonth, ExpYear, Code *string

	Title, FirstName, MiddleName, LastName    *string
	Address1, Address2, Address3, City, State *string
	PostalCode, Country, Phone, Email, SSN    *string
	LicenseNumber, PassportNumber             *string
	PublicKey, Fingerprint, PrivateKey        *string
}

// decCipher is DecryptedCipher.
type decCipher struct {
	ID      string
	Folder  *string
	Name    string
	Data    decData
	Fields  []decField
	Notes   *string
	History []decHistory
}

var matchTypeNames = []string{"domain", "host", "starts_with", "exact", "regular_expression", "never"}

// printer is the output side of val_display_or_store: stdout, or the clipboard of the agent.
// A single value stays raw when stdout is a pipe. The layout mode (get --full) and a terminal escape control
// characters.
type printer struct {
	out, errw io.Writer
	clipboard bool
	store     func(string) error
	tty       bool
	layout    bool
}

// emit prints a value. multi says that the value can hold line feeds; notes (keepTab) can hold tabs too.
func (p *printer) emit(s string, multi, keepTab bool) bool {
	if p.clipboard {
		if err := p.store(s); err != nil {
			fmt.Fprintln(p.errw, err)
			return false
		}
		return true
	}
	switch {
	case p.layout && !multi:
		s = sanitize.Row(s)
	case p.layout || p.tty:
		s = sanitize.Text(s, keepTab)
	}
	fmt.Fprintln(p.out, s)
	return true
}

func (p *printer) val(s string) bool { return p.emit(s, false, false) }

// valText is val for a value that can span lines.
func (p *printer) valText(s string, keepTab bool) bool { return p.emit(s, true, keepTab) }

func (p *printer) field(name string, v *string) bool {
	if v == nil {
		return false
	}
	return p.val(name + ": " + *v)
}

// fieldText is field for a custom field. A line feed in the value must not forge a line of the layout.
func (p *printer) fieldText(name string, v *string) bool {
	if v == nil {
		return false
	}
	return p.val(name + ": " + *v)
}

func (p *printer) line(s string) { fmt.Fprintln(p.out, sanitize.Row(s)) }

func (c *decCipher) displayShort(p *printer, desc string) bool {
	d := &c.Data
	missing := func(what string) bool {
		fmt.Fprintf(p.errw, "entry for '%s' had no %s\n", sanitize.Row(desc), what)
		return false
	}
	switch d.Kind {
	case "login":
		if d.Password == nil {
			return missing("password")
		}
		return p.val(*d.Password)
	case "card":
		if d.Number == nil {
			return missing("card number")
		}
		return p.val(*d.Number)
	case "identity":
		var names []string
		for _, n := range []*string{d.Title, d.FirstName, d.MiddleName, d.LastName} {
			if n != nil {
				names = append(names, *n)
			}
		}
		if len(names) == 0 {
			return missing("name")
		}
		return p.val(strings.Join(names, " "))
	case "secure_note":
		if c.Notes == nil {
			return missing("notes")
		}
		return p.valText(*c.Notes, true)
	default:
		if d.PublicKey == nil {
			return missing("public key")
		}
		return p.val(*d.PublicKey)
	}
}

func (c *decCipher) customField(p *printer, field string) {
	for _, f := range c.Fields {
		if f.Name != nil && strings.Contains(match.Lower(*f.Name), field) {
			v := ""
			if f.Value != nil {
				v = *f.Value
			}
			p.valText(v, false)
			return
		}
	}
}

// displayField is display_field of rbw. generateTOTP makes the code of a secret.
func (c *decCipher) displayField(p *printer, desc, field string, generateTOTP func(string) (string, error)) {
	field = match.Lower(field)
	f, known := parseField(field)
	d := &c.Data
	one := func(v *string) {
		if v != nil {
			p.val(*v)
		}
	}
	notes := func(v *string) {
		if v != nil {
			p.valText(*v, true)
		}
	}
	switch d.Kind {
	case "login":
		switch {
		case !known:
		case f == fieldNotes:
			notes(c.Notes)
			return
		case f == fieldUsername:
			one(d.Username)
			return
		case f == fieldTotp:
			if d.TOTP != nil {
				code, err := generateTOTP(*d.TOTP)
				if err != nil {
					fmt.Fprintln(p.errw, err)
				} else {
					p.val(code)
				}
			}
			return
		case f == fieldUris:
			if d.URIs != nil {
				strs := make([]string, len(*d.URIs))
				for i, u := range *d.URIs {
					strs[i] = u.URI
				}
				p.valText(strings.Join(strs, "\n"), false)
			}
			return
		case f == fieldPassword:
			c.displayShort(p, desc)
			return
		}
	case "card":
		if known {
			switch f {
			case fieldNumber:
				c.displayShort(p, desc)
				return
			case fieldExp:
				if d.ExpMonth != nil && d.ExpYear != nil {
					p.val(*d.ExpMonth + "/" + *d.ExpYear)
				}
				return
			case fieldExpMonth:
				one(d.ExpMonth)
				return
			case fieldExpYear:
				one(d.ExpYear)
				return
			case fieldCvv:
				one(d.Code)
				return
			case fieldName_, fieldCardholder:
				one(d.Cardholder)
				return
			case fieldBrand:
				one(d.Brand)
				return
			case fieldNotes:
				notes(c.Notes)
				return
			}
		}
	case "identity":
		if known {
			switch f {
			case fieldName_:
				c.displayShort(p, desc)
				return
			case fieldEmail:
				one(d.Email)
				return
			case fieldAddress:
				var strs []string
				for _, a := range []*string{d.Address1, d.Address2, d.Address3} {
					if a != nil {
						strs = append(strs, *a)
					}
				}
				if len(strs) > 0 {
					p.valText(strings.Join(strs, "\n"), false)
				}
				return
			case fieldCity:
				one(d.City)
				return
			case fieldState:
				one(d.State)
				return
			case fieldPostcode:
				one(d.PostalCode)
				return
			case fieldCountry:
				one(d.Country)
				return
			case fieldPhone:
				one(d.Phone)
				return
			case fieldSsn:
				one(d.SSN)
				return
			case fieldLicense:
				one(d.LicenseNumber)
				return
			case fieldPassport:
				one(d.PassportNumber)
				return
			case fieldUsername:
				one(d.Username)
				return
			case fieldNotes:
				notes(c.Notes)
				return
			}
		}
	case "secure_note":
		if known && f == fieldNotes {
			c.displayShort(p, desc)
			return
		}
	default:
		if known {
			switch f {
			case fieldFingerp:
				one(d.Fingerprint)
				return
			case fieldPublicKey:
				c.displayShort(p, desc)
				return
			case fieldPrivateKey:
				one(d.PrivateKey)
				return
			case fieldNotes:
				notes(c.Notes)
				return
			}
		}
	}
	c.customField(p, field)
}

func (c *decCipher) printNotes(p *printer, displayed bool) {
	if c.Notes == nil {
		return
	}
	if displayed {
		p.line("")
	}
	fmt.Fprintln(p.out, sanitize.Text(*c.Notes, true))
}

func (c *decCipher) customFields(p *printer) bool {
	displayed := false
	for _, f := range c.Fields {
		name := "(null)"
		if f.Name != nil {
			name = *f.Name
		}
		v := ""
		if f.Value != nil {
			v = *f.Value
		}
		displayed = p.fieldText(name, &v) || displayed
	}
	return displayed
}

// displayLong is display_long of rbw (get --full).
func (c *decCipher) displayLong(p *printer, desc string) {
	p.layout = true
	d := &c.Data
	switch d.Kind {
	case "login":
		displayed := c.displayShort(p, desc)
		displayed = p.field("Username", d.Username) || displayed
		displayed = p.field("TOTP Secret", d.TOTP) || displayed
		if d.URIs != nil {
			for _, u := range *d.URIs {
				uri := u.URI
				displayed = p.field("URI", &uri) || displayed
				var mt *string
				if u.MatchType != nil && *u.MatchType >= 0 && *u.MatchType < len(matchTypeNames) {
					mt = &matchTypeNames[*u.MatchType]
				}
				displayed = p.field("Match type", mt) || displayed
			}
		}
		displayed = c.customFields(p) || displayed
		c.printNotes(p, displayed)
	case "card":
		displayed := c.displayShort(p, desc)
		if d.ExpMonth != nil && d.ExpYear != nil {
			p.line("Expiration: " + *d.ExpMonth + "/" + *d.ExpYear)
			displayed = true
		}
		displayed = p.field("CVV", d.Code) || displayed
		displayed = p.field("Name", d.Cardholder) || displayed
		displayed = p.field("Brand", d.Brand) || displayed
		c.printNotes(p, displayed)
	case "identity":
		displayed := c.displayShort(p, desc)
		for _, kv := range []struct {
			n string
			v *string
		}{
			{"Address", d.Address1}, {"Address", d.Address2}, {"Address", d.Address3}, {"City", d.City},
			{"State", d.State}, {"Postcode", d.PostalCode}, {"Country", d.Country}, {"Phone", d.Phone},
			{"Email", d.Email}, {"SSN", d.SSN}, {"License", d.LicenseNumber}, {"Passport", d.PassportNumber},
			{"Username", d.Username},
		} {
			displayed = p.field(kv.n, kv.v) || displayed
		}
		c.printNotes(p, displayed)
	case "secure_note":
		c.displayShort(p, desc)
	default:
		displayed := c.displayShort(p, desc)
		displayed = p.field("Fingerprint", d.Fingerprint) || displayed
		displayed = c.customFields(p) || displayed
		c.printNotes(p, displayed)
	}
}

// displayFieldsList is display_fields_list of rbw (get --list-fields).
func (c *decCipher) displayFieldsList(p *printer) {
	d := &c.Data
	emit := func(cond bool, f fieldName) {
		if cond {
			p.line(string(f))
		}
	}
	any := func(vs ...*string) bool {
		for _, v := range vs {
			if v != nil {
				return true
			}
		}
		return false
	}
	switch d.Kind {
	case "login":
		emit(d.Username != nil, fieldUsername)
		emit(d.TOTP != nil, fieldTotp)
		emit(d.URIs != nil, fieldUris)
		emit(d.Password != nil, fieldPassword)
	case "card":
		emit(d.Number != nil, fieldNumber)
		emit(d.ExpMonth != nil, fieldExpMonth)
		emit(d.ExpYear != nil, fieldExpYear)
		emit(d.Code != nil, fieldCvv)
		emit(d.Cardholder != nil, fieldCardholder)
		emit(d.Brand != nil, fieldBrand)
	case "identity":
		emit(any(d.Title, d.FirstName, d.MiddleName, d.LastName), fieldName_)
		emit(d.Email != nil, fieldEmail)
		emit(any(d.Address1, d.Address2, d.Address3), fieldAddress)
		emit(d.City != nil, fieldCity)
		emit(d.State != nil, fieldState)
		emit(d.PostalCode != nil, fieldPostcode)
		emit(d.Country != nil, fieldCountry)
		emit(d.Phone != nil, fieldPhone)
		emit(d.SSN != nil, fieldSsn)
		emit(d.LicenseNumber != nil, fieldLicense)
		emit(d.PassportNumber != nil, fieldPassport)
		emit(d.Username != nil, fieldUsername)
	case "ssh_key":
		emit(d.Fingerprint != nil, fieldFingerp)
		emit(d.PublicKey != nil, fieldPublicKey)
	}
	emit(c.Notes != nil, fieldNotes)
	for _, f := range c.Fields {
		if f.Name != nil {
			p.line(*f.Name)
		}
	}
}

var fieldTypeNames = []string{"text", "hidden", "boolean", "linked"}

// json builds the serde value of DecryptedCipher (key order of the struct).
func (c *decCipher) json() jobject {
	fields := make([]any, 0, len(c.Fields))
	for _, f := range c.Fields {
		var ty any
		if f.Type != nil && *f.Type >= 0 && *f.Type < len(fieldTypeNames) {
			ty = fieldTypeNames[*f.Type]
		}
		fields = append(fields, jobject{{"name", f.Name}, {"value", f.Value}, {"type", ty}})
	}
	hist := make([]any, 0, len(c.History))
	for _, h := range c.History {
		hist = append(hist, jobject{{"last_used_date", h.LastUsedDate}, {"password", h.Password}})
	}
	return jobject{
		{"id", c.ID}, {"folder", c.Folder}, {"name", c.Name}, {"data", c.Data.json()},
		{"fields", fields}, {"notes", c.Notes}, {"history", hist},
	}
}

func (d *decData) json() any {
	switch d.Kind {
	case "login":
		var uris any
		if d.URIs != nil {
			arr := make([]any, 0, len(*d.URIs))
			for _, u := range *d.URIs {
				arr = append(arr, jobject{{"uri", u.URI}, {"match_type", u.MatchType}})
			}
			uris = arr
		}
		return jobject{{"username", d.Username}, {"password", d.Password}, {"totp", d.TOTP}, {"uris", uris}}
	case "card":
		return jobject{{"cardholder_name", d.Cardholder}, {"number", d.Number}, {"brand", d.Brand},
			{"exp_month", d.ExpMonth}, {"exp_year", d.ExpYear}, {"code", d.Code}}
	case "identity":
		return jobject{
			{"title", d.Title}, {"first_name", d.FirstName}, {"middle_name", d.MiddleName}, {"last_name", d.LastName},
			{"address1", d.Address1}, {"address2", d.Address2}, {"address3", d.Address3}, {"city", d.City},
			{"state", d.State}, {"postal_code", d.PostalCode}, {"country", d.Country}, {"phone", d.Phone},
			{"email", d.Email}, {"ssn", d.SSN}, {"license_number", d.LicenseNumber},
			{"passport_number", d.PassportNumber}, {"username", d.Username},
		}
	case "secure_note":
		return nil
	}
	return jobject{{"public_key", d.PublicKey}, {"fingerprint", d.Fingerprint}, {"private_key", d.PrivateKey}}
}

type jkv struct {
	K string
	V any
}

// jobject is a JSON object that keeps the order of its keys, as a serde struct does.
type jobject []jkv

// marshalPretty writes a value like serde_json::to_writer_pretty: two spaces, `": "`, `[]` and `{}` for empty
// containers, no escaping beyond `"`, `\` and the control characters below 0x20. Supported values are nil,
// string, *string, int, *int, bool, []string, []any and jobject.
func marshalPretty(v any) []byte {
	var b bytes.Buffer
	writeJSON(&b, v, 0)
	return b.Bytes()
}

func writeJSON(b *bytes.Buffer, v any, depth int) {
	indent := func(n int) {
		for i := 0; i < n; i++ {
			b.WriteString("  ")
		}
	}
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case string:
		writeJSONString(b, x)
	case *string:
		if x == nil {
			b.WriteString("null")
		} else {
			writeJSONString(b, *x)
		}
	case int:
		b.WriteString(strconv.Itoa(x))
	case *int:
		if x == nil {
			b.WriteString("null")
		} else {
			b.WriteString(strconv.Itoa(*x))
		}
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case []string:
		arr := make([]any, len(x))
		for i, s := range x {
			arr[i] = s
		}
		writeJSON(b, arr, depth)
	case []any:
		if len(x) == 0 {
			b.WriteString("[]")
			return
		}
		b.WriteString("[\n")
		for i, e := range x {
			indent(depth + 1)
			writeJSON(b, e, depth+1)
			if i < len(x)-1 {
				b.WriteByte(',')
			}
			b.WriteByte('\n')
		}
		indent(depth)
		b.WriteByte(']')
	case jobject:
		if len(x) == 0 {
			b.WriteString("{}")
			return
		}
		b.WriteString("{\n")
		for i, kv := range x {
			indent(depth + 1)
			writeJSONString(b, kv.K)
			b.WriteString(": ")
			writeJSON(b, kv.V, depth+1)
			if i < len(x)-1 {
				b.WriteByte(',')
			}
			b.WriteByte('\n')
		}
		indent(depth)
		b.WriteByte('}')
	default:
		panic(fmt.Sprintf("marshalPretty: unsupported type %T", v))
	}
}

const hexDigits = "0123456789abcdef"

func writeJSONString(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for i := 0; i < len(s); {
		c := s[i]
		if c >= utf8.RuneSelf {
			r, n := utf8.DecodeRuneInString(s[i:])
			if r == utf8.RuneError && n == 1 {
				b.WriteString("�")
			} else {
				b.WriteString(s[i : i+n])
			}
			i += n
			continue
		}
		switch c {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			if c < 0x20 {
				b.WriteString(`\u00`)
				b.WriteByte(hexDigits[c>>4])
				b.WriteByte(hexDigits[c&0xf])
			} else {
				b.WriteByte(c)
			}
		}
		i++
	}
	b.WriteByte('"')
}
