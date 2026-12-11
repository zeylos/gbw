package cli

import (
	"context"
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/zeylos/gbw/internal/agentproc"
	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/match"
	"github.com/zeylos/gbw/internal/profile"
)

// cmdEnv is the context of one entry command on one profile: the session, the agent connection, and the config.
// All decrypt requests of the command use the one connection, because the agent keeps the approvals for each connection.
type cmdEnv struct {
	S      *Session
	A      *Agent
	Config config.Config

	// quiet makes the decrypts of list and search send no_prompt: those commands never ask for the master password
	// for an entry.
	quiet bool
	// strict is the all-profiles mode: the command never asks for a password of a profile it did not start.
	strict bool
	// mainProfile is the profile that the command would use without --all-profiles; only all-profiles mode sets it.
	mainProfile string
	// folders caches the plaintext of folder cipherstrings: an equal cipherstring has an equal plaintext.
	folders map[string]string
}

// openEnv is unlock() of rbw: ensure the agent, log in, unlock. It returns the context for the profile of cmd.
func openEnv(cmd *cobra.Command) (*cmdEnv, error) {
	s, err := NewSession(cmd)
	if err != nil {
		return nil, err
	}
	return openEnvFor(s)
}

// openEnvFor is openEnv for a resolved session.
func openEnvFor(s *Session) (*cmdEnv, error) {
	c, err := s.CheckConfig()
	if err != nil {
		return nil, err
	}
	a, err := s.ensureRunning()
	if err != nil {
		return nil, err
	}
	if err := a.Login(); err != nil {
		a.Close()
		return nil, err
	}
	if err := a.Unlock(); err != nil {
		a.Close()
		return nil, err
	}
	return &cmdEnv{S: s, A: a, Config: c}, nil
}

// Close ends the agent connection.
func (v *cmdEnv) Close() { v.A.Close() }

// loadDB reads the profile db (after the agent synced when needed).
func loadDB(env *cmdEnv) (*db.DB, error) {
	path, err := env.S.DBPath(env.Config)
	if err != nil {
		return nil, err
	}
	return db.Load(path)
}

func entryOptions(e *db.Entry) DecryptOptions {
	o := DecryptOptions{EntryID: e.ID}
	if e.Key != nil {
		o.EntryKey = *e.Key
	}
	if e.OrgID != nil {
		o.OrgID = *e.OrgID
	}
	return o
}

// decryptOpt returns the plaintext of one cipherstring of an entry, or (nil, nil) for an absent value.
func decryptOpt(ctx context.Context, env *cmdEnv, e *db.Entry, cipherstring *string) (*string, error) {
	_ = ctx
	if cipherstring == nil {
		return nil, nil
	}
	pt, err := env.A.Decrypt(*cipherstring, entryOptions(e))
	if err != nil {
		return nil, err
	}
	return &pt, nil
}

// decryptFree decrypts a role that the agent never protects with a reprompt (name, folder, user, URI).
func (v *cmdEnv) decryptFree(e *db.Entry, cipherstring string) (string, error) {
	o := entryOptions(e)
	o.NoPrompt = v.quiet || v.strict
	return v.A.Decrypt(cipherstring, o)
}

// decryptName decrypts the name of an entry.
func (v *cmdEnv) decryptName(e *db.Entry) (string, error) { return v.decryptFree(e, e.Name) }

// decryptFolder decrypts a folder name. Folders use the user key: no entry key, no organization.
func (v *cmdEnv) decryptFolder(cipherstring *string) (*string, error) {
	if cipherstring == nil {
		return nil, nil
	}
	if p, ok := v.folders[*cipherstring]; ok {
		return &p, nil
	}
	pt, err := v.A.Decrypt(*cipherstring, DecryptOptions{NoPrompt: v.quiet || v.strict})
	if err != nil {
		return nil, err
	}
	if v.folders == nil {
		v.folders = map[string]string{}
	}
	v.folders[*cipherstring] = pt
	return &pt, nil
}

// decryptWarn is decrypt_field of rbw: a failure is a WARN line and a nil result.
func (v *cmdEnv) decryptWarn(name fieldName, e *db.Entry, cipherstring *string) *string {
	if cipherstring == nil {
		return nil
	}
	var pt string
	var err error
	if name == fieldUsername || name == fieldUris {
		pt, err = v.decryptFree(e, *cipherstring)
	} else {
		pt, err = v.A.Decrypt(*cipherstring, entryOptions(e))
	}
	if err != nil {
		v.S.Log.Warn("failed to decrypt %s: %v", name, err)
		return nil
	}
	return &pt
}

// decryptedLogin holds the fields that find_entry needs.
func (v *cmdEnv) matchEntry(e *db.Entry) (match.Entry, error) {
	name, err := v.decryptName(e)
	if err != nil {
		return match.Entry{}, err
	}
	me := match.Entry{ID: e.ID, Type: entryTypeName(e), Name: name}
	if e.Type == db.TypeLogin && e.Login != nil {
		me.User = v.decryptWarn(fieldUsername, e, e.Login.Username)
	}
	if me.Folder, err = v.decryptFolder(e.Folder); err != nil {
		return match.Entry{}, err
	}
	if e.Type == db.TypeLogin && e.Login != nil {
		for _, u := range e.Login.URIs {
			if p := v.decryptWarn(fieldUris, e, u.URI); p != nil {
				mu := match.URI{URI: *p}
				if u.MatchType != nil {
					t := match.MatchType(*u.MatchType)
					mu.MatchType = &t
				}
				me.URIs = append(me.URIs, mu)
			}
		}
	}
	return me, nil
}

// findEntry is find_entry of rbw: it decrypts the name, user, folder and URIs of all entries through the agent and
// selects with internal/match. A UUID needle returns the entry with that id first, without any decrypt.
// The error is the plain rbw error: the caller adds the context with notFoundError.
func findEntry(ctx context.Context, env *cmdEnv, d *db.DB, needle match.Needle, user, folder *string, ignoreCase bool) (*db.Entry, error) {
	_ = ctx
	if needle.Kind == match.NeedleUUID {
		for i := range d.Entries {
			if id, ok := match.ParseUUID(d.Entries[i].ID); ok && id == needle.UUID {
				return &d.Entries[i], nil
			}
		}
		needle = match.Needle{Kind: match.NeedleName, Raw: needle.Raw}
	}
	idx, err := env.findIndex(d, needle, user, folder, ignoreCase)
	if err != nil {
		return nil, err
	}
	return &d.Entries[idx], nil
}

func (v *cmdEnv) findIndex(d *db.DB, needle match.Needle, user, folder *string, ignoreCase bool) (int, error) {
	entries := make([]match.Entry, len(d.Entries))
	for i := range d.Entries {
		me, err := v.matchEntry(&d.Entries[i])
		if err != nil {
			return 0, err
		}
		me.Notes = nil
		entries[i] = me
	}
	// FindEntryRaw returns a copy: the position comes from the unique ID of the copy.
	got, err := match.FindEntryRaw(entries, needle, user, folder, ignoreCase)
	if err != nil {
		return 0, err
	}
	for i := range entries {
		if entries[i].ID == got.ID {
			return i, nil
		}
	}
	return 0, errors.New("no entry found")
}

// notFoundError adds the rbw context `couldn't find entry for 'user@needle'` to a findEntry error.
func notFoundError(user *string, needle match.Needle, err error) error {
	return &match.NotFoundError{Desc: match.Describe(user, needle), Err: err}
}

func entryTypeName(e *db.Entry) string {
	switch e.Type {
	case db.TypeLogin:
		return "Login"
	case db.TypeIdentity:
		return "Identity"
	case db.TypeSSHKey:
		return "SSH Key"
	case db.TypeSecureNote:
		return "Note"
	case db.TypeCard:
		return "Card"
	}
	return fmt.Sprintf("%s", e.Type)
}

// decryptCipher is decrypt_cipher of rbw. The order of the decrypts is the order of rbw: it decides which
// dialogue and which WARN line a failed reprompt gives.
func (v *cmdEnv) decryptCipher(e *db.Entry) (*decCipher, error) {
	c := &decCipher{ID: e.ID, Fields: []decField{}, History: []decHistory{}}
	folder, err := v.decryptFolder(e.Folder)
	if err != nil {
		v.S.Log.Warn("failed to decrypt folder name: %v", err)
		folder = nil
	}
	c.Folder = folder
	opt := func(cs *string) (*string, error) { return decryptOpt(v.S.Ctx, v, e, cs) }
	for _, f := range e.Fields {
		df := decField{Type: f.Type}
		if df.Name, err = opt(f.Name); err != nil {
			return nil, err
		}
		if df.Value, err = opt(f.Value); err != nil {
			return nil, err
		}
		c.Fields = append(c.Fields, df)
	}
	if c.Notes, err = opt(e.Notes); err != nil {
		v.S.Log.Warn("failed to decrypt notes: %v", err)
		c.Notes = nil
	}
	for _, h := range e.History {
		pw, err := v.A.Decrypt(h.Password, entryOptions(e))
		if err != nil {
			return nil, err
		}
		c.History = append(c.History, decHistory{LastUsedDate: h.LastUsedDate, Password: pw})
	}
	c.Data = v.decryptData(e)
	if c.Name, err = v.decryptName(e); err != nil {
		return nil, err
	}
	return c, nil
}

func (v *cmdEnv) decryptData(e *db.Entry) decData {
	d := decData{Kind: e.Type}
	w := func(name fieldName, cs *string) *string { return v.decryptWarn(name, e, cs) }
	switch e.Type {
	case db.TypeLogin:
		l := e.Login
		if l == nil {
			l = &db.Login{}
		}
		d.Username = w(fieldUsername, l.Username)
		d.Password = w(fieldPassword, l.Password)
		d.TOTP = w(fieldTotp, l.TOTP)
		uris := make([]decURI, 0, len(l.URIs))
		ok := true
		for _, u := range l.URIs {
			p := w(fieldUris, u.URI)
			if p == nil {
				ok = false
				break
			}
			uris = append(uris, decURI{URI: *p, MatchType: u.MatchType})
		}
		if ok {
			d.URIs = &uris
		}
	case db.TypeCard:
		c := e.Card
		if c == nil {
			c = &db.Card{}
		}
		d.Cardholder = w(fieldCardholder, c.CardholderName)
		d.Number = w(fieldNumber, c.Number)
		d.Brand = w(fieldBrand, c.Brand)
		d.ExpMonth = w(fieldExpMonth, c.ExpMonth)
		d.ExpYear = w(fieldExpYear, c.ExpYear)
		d.Code = w(fieldCvv, c.Code)
	case db.TypeIdentity:
		i := e.Identity
		if i == nil {
			i = &db.Identity{}
		}
		d.Title = w(fieldTitle, i.Title)
		d.FirstName = w(fieldFirstName, i.FirstName)
		d.MiddleName = w(fieldMiddleName, i.MiddleName)
		d.LastName = w(fieldLastName, i.LastName)
		d.Address1 = w(fieldAddress1, i.Address1)
		d.Address2 = w(fieldAddress2, i.Address2)
		d.Address3 = w(fieldAddress3, i.Address3)
		d.City = w(fieldCity, i.City)
		d.State = w(fieldState, i.State)
		d.PostalCode = w(fieldPostcode, i.PostalCode)
		d.Country = w(fieldCountry, i.Country)
		d.Phone = w(fieldPhone, i.Phone)
		d.Email = w(fieldEmail, i.Email)
		d.SSN = w(fieldSsn, i.SSN)
		d.LicenseNumber = w(fieldLicense, i.LicenseNumber)
		d.PassportNumber = w(fieldPassport, i.PassportNumber)
		d.Username = w(fieldUsername, i.Username)
	case db.TypeSSHKey:
		k := e.SSHKey
		if k == nil {
			k = &db.SSHKey{}
		}
		d.PublicKey = w(fieldPublicKey, k.PublicKey)
		d.Fingerprint = w(fieldFingerp, k.Fingerprint)
		d.PrivateKey = w(fieldPrivateKey, k.PrivateKey)
	}
	return d
}

// readEnvs opens the environments of a read command (list, search, get, code). For one profile it is unlock()
// of rbw. For all profiles it dials only the agents that run and are unlocked: it never starts an agent and never asks
// for a password.
func readEnvs(cmd *cobra.Command) ([]*cmdEnv, bool, error) {
	names, all, err := ReadProfiles(cmd)
	if err != nil {
		return nil, false, err
	}
	if !all {
		s, err := NewSessionFor(cmd, names[0])
		if err != nil {
			return nil, false, err
		}
		env, err := openEnvFor(s)
		if err != nil {
			return nil, false, err
		}
		return []*cmdEnv{env}, false, nil
	}
	var envs []*cmdEnv
	mainProfile, _ := profile.Resolve("")
	for _, name := range names {
		s, err := NewSessionFor(cmd, name)
		if err != nil {
			continue
		}
		env, reason := openRunningEnv(s)
		if env == nil {
			if reason != "" {
				s.Log.Warn("profile %s was not searched: %s", name, reason)
			}
			continue
		}
		env.mainProfile = mainProfile
		envs = append(envs, env)
	}
	return envs, true, nil
}

// openRunningEnv opens a profile for an all-profiles command. It returns no environment and a reason when the
// profile cannot be searched. An empty reason means that the profile has no config with an email: it is not in use.
func openRunningEnv(s *Session) (*cmdEnv, string) {
	c, _, err := config.Load(s.Paths)
	switch {
	case errors.Is(err, config.ErrNotFound):
		return nil, ""
	case err != nil:
		return nil, "its config is unreadable"
	case c.Email == nil || *c.Email == "":
		return nil, ""
	}
	if !agentproc.Running(s.Paths) {
		return nil, "its agent is stopped"
	}
	a, err := s.DialAgent()
	if err != nil {
		return nil, "its agent is not reachable"
	}
	st, err := a.Status()
	switch {
	case err != nil:
		a.Close()
		return nil, "its agent status is unreadable"
	case !st.LoggedIn:
		a.Close()
		return nil, "it is not logged in"
	case st.Locked:
		a.Close()
		return nil, "it is locked"
	case st.Unverified:
		a.Close()
		return nil, "its local cache is not verified"
	}
	cfg, err := s.LoadConfig()
	if err != nil {
		a.Close()
		return nil, "its config is unreadable"
	}
	return &cmdEnv{S: s, A: a, Config: cfg, strict: true}, ""
}

func closeEnvs(envs []*cmdEnv) {
	for _, e := range envs {
		e.Close()
	}
}

// found is the result of the lookup of one entry for get, code and history.
type found struct {
	env   *cmdEnv
	entry *db.Entry
	desc  string
}

// lookupEntry is the shared start of get, code and history: unlock, read the db, find the entry. With several
// environments (all profiles) it needs exactly one match in all of them. The caller closes the other
// environments through closeEnvs(envs); the environment of the match stays open until then.
func lookupEntry(ctx context.Context, envs []*cmdEnv, all bool, o FindOptions) (*found, error) {
	needle := match.ParseNeedle(o.Needle)
	var user, folder *string
	if o.HasUser {
		user = &o.User
	}
	if o.HasFolder {
		folder = &o.Folder
	}
	desc := match.Describe(user, needle)
	if !all {
		env := envs[0]
		d, err := loadDB(env)
		if err != nil {
			return nil, err
		}
		e, err := findEntry(ctx, env, d, needle, user, folder, o.IgnoreCase)
		if err != nil {
			return nil, notFoundError(user, needle, err)
		}
		return &found{env: env, entry: e, desc: desc}, nil
	}
	var hits []*found
	var names []string
	matches := 0
	for _, env := range envs {
		d, err := loadDB(env)
		if err != nil {
			return nil, fmt.Errorf("profile %s: %w", env.S.Profile, err)
		}
		e, err := findEntry(ctx, env, d, needle, user, folder, o.IgnoreCase)
		var multi *match.MultipleError
		switch {
		case err == nil:
			hits = append(hits, &found{env: env, entry: e, desc: desc})
			matches++
			names = append(names, env.S.Profile+":"+env.displayName(e))
		case errors.Is(err, match.ErrNoEntry):
		case errors.As(err, &multi):
			for _, n := range multi.Names {
				names = append(names, env.S.Profile+":"+n)
			}
			matches += len(multi.Names)
		case errors.Is(err, ErrRepromptKeyRequired):
			env.S.Log.Warn("profile %s: skipped, it needs the security key", env.S.Profile)
		case errors.Is(err, ErrRepromptRequired):
			env.S.Log.Warn("profile %s: skipped, it needs the master password", env.S.Profile)
		default:
			return nil, notFoundError(user, needle, fmt.Errorf("profile %s: %w", env.S.Profile, err))
		}
	}
	switch {
	case matches == 1:
		h := hits[0]
		h.env.strict = false
		if h.env.mainProfile != "" && h.env.S.Profile != h.env.mainProfile {
			h.env.S.Log.Info("the entry comes from profile %s, not from profile %s", h.env.S.Profile, h.env.mainProfile)
		}
		return h, nil
	case matches == 0:
		return nil, notFoundError(user, needle, match.ErrNoEntry)
	}
	return nil, notFoundError(user, needle, &match.MultipleError{Names: names})
}

// displayName is user@name of an entry, with the plaintext that a decrypt gives. It decrypts again, but only for
// the one matching entry of a profile.
func (v *cmdEnv) displayName(e *db.Entry) string {
	me, err := v.matchEntry(e)
	if err != nil {
		return e.ID
	}
	return me.DisplayName()
}
