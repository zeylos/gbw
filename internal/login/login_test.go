package login_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/api"
	"github.com/zeylos/gbw/internal/cipherstring"
	"github.com/zeylos/gbw/internal/kdf"
	"github.com/zeylos/gbw/internal/keys"
	"github.com/zeylos/gbw/internal/login"
	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/testutil/seed"
)

func TestLoginSyncUnlock(t *testing.T) {
	for name, k := range map[string]seed.KDF{
		"pbkdf2":   fastKDF,
		"argon2id": {Type: seed.KDFArgon2id, Iterations: 2, Memory: 16, Parallelism: 2},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{KDF: k})
			id := e.acct.AddLogin("github", "octo", "s3cret", "https://github.com")
			d, sess := seedDB(t, e)
			if sess.AccessToken == "" || sess.RefreshToken == "" || sess.ProtectedKey == "" || sess.KDF.Iterations != uint32(k.Iterations) {
				t.Fatalf("session: %+v", sess)
			}
			vault, warns, err := login.Establish(context.Background(), e.deps, d, testEmail, pw(t, testPassword))
			if err != nil || len(warns) != 0 {
				t.Fatalf("establish: %v %v", err, warns)
			}
			defer vault.Destroy()
			if d.NeedsLogin() || d.Verify(vault) != nil || len(d.Entries) != 1 || d.Entries[0].ID != id {
				t.Fatalf("db not ready: %+v", d)
			}
			pt, err := vault.Decrypt(d.Entries[0].Name, d.Entries[0].Key, "")
			if err != nil || string(pt) != "github" {
				t.Fatalf("decrypt: %q %v", pt, err)
			}
			v2, err := login.Unlock(d, e.cfg, testEmail, pw(t, testPassword))
			if err != nil {
				t.Fatal(err)
			}
			v2.Destroy()
		})
	}
}

func TestWrongPassword(t *testing.T) {
	e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{})
	_, err := e.login("wrong")
	ip := mustAs[*api.ErrIncorrectPassword](t, err)
	if ip.Message == "" {
		t.Fatal("no message")
	}
}

func TestKDFRefusal(t *testing.T) {
	big := uint64(1) << 31
	type tc struct {
		name  string
		acct  seed.KDF
		fault mockserver.Fault
		weak  bool // weak but valid: allow_weak_kdf lets it proceed
	}
	argon := seed.KDF{Type: seed.KDFArgon2id, Iterations: 2, Memory: 16, Parallelism: 2}
	tests := []tc{
		{name: "pbkdf2 0", fault: mockserver.KDFPBKDF2(0)},
		{name: "pbkdf2 1", fault: mockserver.KDFPBKDF2(1), weak: true},
		{name: "pbkdf2 4999", fault: mockserver.KDFPBKDF2(4999), weak: true},
		{name: "pbkdf2 huge", fault: mockserver.KDFPBKDF2(big)},
		{name: "pbkdf2 uint32 max", fault: mockserver.KDFPBKDF2(uint64(1<<32 - 1))},
		{name: "pbkdf2 negative", fault: mockserver.KDFPBKDF2(-5)},
		{name: "pbkdf2 string number", fault: mockserver.KDFPBKDF2("0")},
		{name: "argon memory absent", acct: argon, fault: mockserver.KDFArgon2(mockserver.Absent, 2, 2)},
		{name: "argon memory null", acct: argon, fault: mockserver.KDFArgon2(mockserver.Null, 2, 2)},
		{name: "argon memory 0", acct: argon, fault: mockserver.KDFArgon2(0, 2, 2)},
		{name: "argon memory huge", acct: argon, fault: mockserver.KDFArgon2(big, 2, 2)},
		{name: "argon memory 8 MiB", acct: argon, fault: mockserver.KDFArgon2(8, 2, 2), weak: true},
		{name: "argon parallelism absent", acct: argon, fault: mockserver.KDFArgon2(16, 2, mockserver.Absent)},
		{name: "argon parallelism 0", acct: argon, fault: mockserver.KDFArgon2(16, 2, 0)},
		{name: "argon parallelism huge", acct: argon, fault: mockserver.KDFArgon2(16, 2, 100000)},
		{name: "argon iterations 0", acct: argon, fault: mockserver.KDFArgon2(16, 0, 2)},
		{name: "argon iterations huge", acct: argon, fault: mockserver.KDFArgon2(16, 4_000_000_000, 2)},
		{name: "unknown type 7", fault: mockserver.KDFUnknownType(7)},
		{name: "unknown type word", fault: mockserver.KDFUnknownType("x")},
	}
	for _, c := range tests {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{KDF: c.acct})
			e.srv.Fault(c.fault)
			start, hangs := time.Now(), hangCount.Load()
			_, err := e.login(testPassword)
			if err == nil {
				t.Fatal("login must be refused")
			}
			if d := time.Since(start); d > 2*time.Second && hangCount.Load() == hangs {
				t.Fatalf("refusal took %v", d)
			}
			if n := tokenRequests(e.srv); n != 0 {
				t.Fatalf("%d token requests: a password derivative left the client", n)
			}
			if c.weak {
				if !errors.Is(err, kdf.ErrWeakKDF) || !strings.Contains(err.Error(), "allow_weak_kdf") {
					t.Fatalf("error must name allow_weak_kdf: %v", err)
				}
				e.cfg.AllowWeakKDF = true
				_, err := e.login(testPassword)
				// The server hash belongs to the real parameters, so it refuses: the request went out.
				mustAs[*api.ErrIncorrectPassword](t, err)
				if tokenRequests(e.srv) == 0 {
					t.Fatal("with allow_weak_kdf the login must proceed")
				}
			} else {
				e.cfg.AllowWeakKDF = true
				start, hangs = time.Now(), hangCount.Load()
				before := tokenRequests(e.srv)
				if _, err := e.login(testPassword); err == nil || tokenRequests(e.srv) != before {
					t.Fatalf("allow_weak_kdf must not admit this case: %v", err)
				}
				if time.Since(start) > 2*time.Second && hangCount.Load() == hangs {
					t.Fatal("too slow")
				}
			}
		})
	}
}

func TestWeakAccountNeedsOptIn(t *testing.T) {
	for name, k := range map[string]seed.KDF{
		"pbkdf2 1000":  {Type: seed.KDFPBKDF2, Iterations: 1000},
		"argon 8 MiB":  {Type: seed.KDFArgon2id, Iterations: 2, Memory: 8, Parallelism: 1},
		"pbkdf2 4999":  {Type: seed.KDFPBKDF2, Iterations: 4999},
		"argon 14 MiB": {Type: seed.KDFArgon2id, Iterations: 2, Memory: 14, Parallelism: 1},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{KDF: k})
			if _, err := e.login(testPassword); !errors.Is(err, kdf.ErrWeakKDF) || tokenRequests(e.srv) != 0 {
				t.Fatalf("err %v, token requests %d", err, tokenRequests(e.srv))
			}
			e.cfg.AllowWeakKDF = true
			d, _ := seedDB(t, e)
			if d.KDF == nil {
				t.Fatal("no kdf")
			}
		})
	}
}

func TestProtectedKeyAttacks(t *testing.T) {
	faults := map[string]mockserver.Fault{
		"mac stripped": mockserver.ProtectedKeyStripMAC(),
		"wrong type":   mockserver.ProtectedKeyWrongType(),
		"truncated":    mockserver.ProtectedKeyTruncated(),
		"empty":        mockserver.ProtectedKeyEmpty(),
		"not base64":   mockserver.ProtectedKeyNotBase64(),
		"garbage":      mockserver.ProtectedKey(func(string) string { return "garbage" }),
		"flipped byte": mockserver.ProtectedKey(func(s string) string {
			// Change the last base64 character of the MAC part: a valid cipherstring with a wrong MAC.
			c := byte('A')
			if s[len(s)-2] == 'A' {
				c = 'B'
			}
			return s[:len(s)-2] + string(c) + s[len(s)-1:]
		}),
		"other key": mockserver.ProtectedKey(func(string) string {
			k, _ := seed.NewKey()
			other, _ := seed.NewKey()
			s, _ := seed.EncryptBytes(other, k.Bytes())
			return s
		}),
	}
	for name, f := range faults {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{})
			e.srv.Fault(f)
			sess, err := e.login(testPassword)
			if err == nil || sess != nil {
				t.Fatalf("a bad protected key must fail the login: %v", err)
			}
			if !errors.Is(err, login.ErrProtectedKey) && !errors.Is(err, api.ErrBadResponse) {
				t.Fatalf("unexpected error type: %v", err)
			}
			var ip *api.ErrIncorrectPassword
			if errors.As(err, &ip) || errors.Is(err, keys.ErrIncorrectPassword) {
				t.Fatalf("must not look like a wrong password: %v", err)
			}
		})
	}
	t.Run("mac stripped has no MAC error class", func(t *testing.T) {
		e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{})
		e.srv.Fault(mockserver.ProtectedKeyStripMAC())
		_, err := e.login(testPassword)
		if !errors.Is(err, cipherstring.ErrInvalid) {
			t.Fatalf("got %v", err)
		}
	})
}

func TestPinentryInjectionMaterial(t *testing.T) {
	faults := map[string]mockserver.Fault{
		"assuan":      mockserver.LoginErrorAssuan(),
		"crlf":        mockserver.LoginErrorCRLF(),
		"control":     mockserver.LoginErrorControlChars(),
		"invalid utf": mockserver.LoginErrorInvalidUTF8(),
		"long 100k":   mockserver.LoginErrorLong(100 << 10),
		"long 1MiB":   mockserver.LoginErrorLong(1 << 20),
	}
	for name, f := range faults {
		for _, flavor := range []mockserver.Flavor{mockserver.Vaultwarden, mockserver.Official} {
			t.Run(name+"/"+map[mockserver.Flavor]string{mockserver.Vaultwarden: "vw", mockserver.Official: "official"}[flavor], func(t *testing.T) {
				e := newEnv(t, mockserver.Options{Flavor: flavor}, mockserver.AccountConfig{TwoFactor: mockserver.TwoFactor{TOTPSecret: "JBSWY3DPEHPK3PXP"}})
				e.srv.Fault(f.Where(func(r *mockserver.Request) bool { return r.Form.Get("two_factor_token") != "" }))
				e.prompt.codes = fixedCode("123456")
				_, err := e.login(testPassword)
				if err == nil {
					t.Fatal("must fail")
				}
				calls, warns := e.prompt.snapshot()
				for _, c := range calls {
					checkClean(t, c.Last)
				}
				for _, w := range warns {
					checkClean(t, w)
				}
				checkClean(t, err.Error())
				if name != "long 1MiB" && len(calls) != 3 {
					t.Fatalf("want 3 prompts, got %d", len(calls))
				}
			})
		}
	}
}

func checkClean(t *testing.T, s string) {
	t.Helper()
	if len(s) > login.MaxPromptMessage+64 {
		t.Errorf("text of %d bytes reaches the prompt", len(s))
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0xFFFD && false {
			t.Errorf("control character %U in %q", r, s)
		}
	}
	if !validUTF8(s) {
		t.Errorf("invalid UTF-8 in %q", s)
	}
}

func validUTF8(s string) bool { return strings.ToValidUTF8(s, "") == s }

func TestWeakKDFErrorNamesTheConfigKeyOnce(t *testing.T) {
	for name, k := range map[string]seed.KDF{
		"argon iterations 1": {Type: seed.KDFArgon2id, Iterations: 1, Memory: 64, Parallelism: 4},
		"argon memory 8 MiB": {Type: seed.KDFArgon2id, Iterations: 2, Memory: 8, Parallelism: 1},
		"pbkdf2 1000":        {Type: seed.KDFPBKDF2, Iterations: 1000},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, mockserver.Options{}, mockserver.AccountConfig{KDF: k})
			_, err := e.login(testPassword)
			if !errors.Is(err, kdf.ErrWeakKDF) {
				t.Fatalf("%v", err)
			}
			if n := strings.Count(err.Error(), "allow_weak_kdf"); n != 1 {
				t.Fatalf("the text names allow_weak_kdf %d times: %v", n, err)
			}
		})
	}
}
