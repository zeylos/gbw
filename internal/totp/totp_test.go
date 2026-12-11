package totp

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func at(secs int64) time.Time { return time.Unix(secs, 0) }

// Port of test_decode_totp_secret of rbw.
func TestDecodeSecretPort(t *testing.T) {
	got, err := DecodeSecret("NBSW Y3DP EB3W 64TM MQQQ")
	if err != nil || !bytes.Equal(got, []byte("hello world!")) {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestDecodeSecret(t *testing.T) {
	bad := "totp secret was not valid base32"
	cases := []struct {
		in   string
		want string
		err  string
	}{
		{"", "", ""},
		{"  NBSWY3DP  ", "hello", ""},
		{"nbswy3dp", "hello", ""},
		{"nbsw y3dp", "hello", ""},
		{"NBSWY3DPEE======", "hello!", ""},
		{"nbswy3dpee======", "hello!", ""},
		{"NBSWY3DPEE", "hello!", ""},
		{"NBSWY3DPEE=", "hello!", ""},
		{"NBSWY3DP=", "hello", ""},
		{"NBSWY3D=EE", "hell`!", ""}, // padded tables map "=" to 0 in any place
		{"NbSWY3DP", "", bad},        // mixed case
		{"NBSWY3D1", "", bad},        // '1' is not in the alphabet
		{"NBSWY3Dé", "", bad},        // not ASCII
		{"NBSW-Y3DP", "", bad},
		{"NBSW\tY3DP", "", bad}, // only plain spaces are removed inside
		{"A", "", ""},           // lengths and trailing bits are not checked
	}
	for _, c := range cases {
		got, err := DecodeSecret(c.in)
		if c.err != "" {
			if err == nil || err.Error() != c.err {
				t.Errorf("%q: error %v, want %q", c.in, err, c.err)
			}
			continue
		}
		if err != nil || string(got) != c.want {
			t.Errorf("%q: got %q, %v; want %q", c.in, got, err, c.want)
		}
	}
}

const (
	errScheme = "totp secret url must have 'otpauth' or 'steam' scheme"
	errHost   = "totp secret url must have totp host"
	errNoSec  = "totp secret url must have secret"
	errBase32 = "totp secret was not valid base32"
	errDigits = "digits parameter in totp url must be a valid integer."
	errPeriod = "period parameter in totp url must be a valid integer."
)

func TestParse(t *testing.T) {
	cases := []struct {
		in     string
		alg    string
		digits uint64
		period uint64
		secret string
		err    string
	}{
		{in: "NBSWY3DP", alg: "SHA1", digits: 6, period: 30, secret: "hello"},
		{in: "jbsw y3dp ehpk 3pxp", alg: "SHA1", digits: 6, period: 30, secret: "Hello!\xde\xad\xbe\xef"},
		{in: "otpauth://totp/x?secret=NBSWY3DP", alg: "SHA1", digits: 6, period: 30, secret: "hello"},
		{in: "otpauth://totp?secret=NBSWY3DP", alg: "SHA1", digits: 6, period: 30, secret: "hello"},
		{in: "OTPAUTH://totp/x?secret=NBSWY3DP", alg: "SHA1", digits: 6, period: 30, secret: "hello"},
		{in: "  otpauth://totp/x?secret=NBSWY3DP\n", alg: "SHA1", digits: 6, period: 30, secret: "hello"},
		{in: "otpauth://totp:99/x?secret=NBSWY3DP", alg: "SHA1", digits: 6, period: 30, secret: "hello"},
		{in: "otpauth://u:p@totp/x?secret=NBSWY3DP#frag", alg: "SHA1", digits: 6, period: 30, secret: "hello"},
		{in: "otpauth://totp/x?issuer=A&secret=nbsw%20y3dp&algorithm=SHA512&digits=7&period=45", alg: "SHA512", digits: 7, period: 45, secret: "hello"},
		{in: "otpauth://totp/x?secret=nbsw+y3dp&digits=%2B8&period=%2B9", alg: "SHA1", digits: 8, period: 9, secret: "hello"},
		{in: "otpauth://totp/x?secret=AAAA&secret=NBSWY3DP", alg: "SHA1", digits: 6, period: 30, secret: "hello"},
		{in: "otpauth://totp/x?&&secret=NBSWY3DP&", alg: "SHA1", digits: 6, period: 30, secret: "hello"},
		{in: "otpauth://totp/x?secret=NBSWY3DP&algorithm=md5", alg: "md5", digits: 6, period: 30, secret: "hello"},
		{in: "otpauth://totp/x?secret=NBSWY3DP&algorithm=STEAM", alg: "STEAM", digits: 6, period: 30, secret: "hello"},
		{in: "steam://NBSWY3DP", alg: "STEAM", digits: 5, period: 30, secret: "hello"},
		{in: "steam://nbswy3dp", alg: "STEAM", digits: 5, period: 30, secret: "hello"},
		{in: "STEAM://NBSWY3DP/x?y#z", alg: "STEAM", digits: 5, period: 30, secret: "hello"},

		{in: "otpauth://TOTP/x?secret=NBSWY3DP", err: errHost},
		{in: "otpauth://hotp/x?secret=NBSWY3DP", err: errHost},
		{in: "otpauth:totp?secret=NBSWY3DP", err: errHost},
		{in: "otpauth:///x?secret=NBSWY3DP", err: errHost},
		{in: "otpauth://totp/x", err: errNoSec},
		{in: "otpauth://totp/x?issuer=a", err: errNoSec},
		{in: "otpauth://totp/x?secret=!!&digits=x", err: errBase32},
		{in: "otpauth://totp/x?secret=NBSWY3DP&digits=x", err: errDigits},
		{in: "otpauth://totp/x?secret=NBSWY3DP&digits=-1", err: errDigits},
		{in: "otpauth://totp/x?secret=NBSWY3DP&digits=", err: errDigits},
		{in: "otpauth://totp/x?secret=NBSWY3DP&digits=+", err: errDigits},
		{in: "otpauth://totp/x?secret=NBSWY3DP&digits=99999999999999999999", err: errDigits},
		{in: "otpauth://totp/x?secret=NBSWY3DP&digits=6.0&period=x", err: errDigits},
		{in: "otpauth://totp/x?secret=NBSWY3DP&period=3.5", err: errPeriod},
		{in: "otpauth://totp/x?secret=NBSWY3DP&period=-30", err: errPeriod},
		{in: "http://example.com/x", err: errScheme},
		{in: "https://totp/x?secret=NBSWY3DP", err: errScheme},
		{in: "file:///x", err: errScheme},
		{in: "mailto:a@b.c", err: errScheme},
		{in: "ABCD:EFGH", err: errScheme},
		{in: "a:", err: errScheme},
		{in: "abc+d.e-f:xyz", err: errScheme},
		{in: "steam:NBSWY3DP", err: "called `Option::unwrap()` on a `None` value"},
		{in: "steam:///NBSWY3DP", err: "called `Option::unwrap()` on a `None` value"},
		{in: "steam://!!", err: errBase32},
		{in: "steam://NBSW Y3DP", err: errBase32},

		// Not a URL: no valid scheme, or the URL parser fails.
		{in: "1abc:NBSWY3DP", err: errBase32},
		{in: ":NBSWY3DP", err: errBase32},
		{in: "NB SWY3DP:", err: errBase32},
		{in: "otpauth://totp:port/x?secret=NBSWY3DP", err: errBase32},
		{in: "otpauth://totp:70000/x?secret=NBSWY3DP", err: errBase32},
		{in: "otpauth://to tp/x?secret=NBSWY3DP", err: errBase32},
		{in: "otpauth://user@/x?secret=NBSWY3DP", err: errBase32},
		{in: "otpauth://[::1/x?secret=NBSWY3DP", err: errBase32},
		{in: "http:", err: errBase32},
		{in: "http://", err: errBase32},
		{in: "https://a b/", err: errBase32},
		{in: "otpauth://[::1]/x?secret=NBSWY3DP", err: errHost},
		{in: "!!!", err: errBase32},
	}
	for _, c := range cases {
		p, err := Parse(c.in)
		if c.err != "" {
			if err == nil || err.Error() != c.err {
				t.Errorf("%q: error %v, want %q", c.in, err, c.err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", c.in, err)
			continue
		}
		if p.Algorithm != c.alg || p.Period != c.period || string(p.Secret) != c.secret {
			t.Errorf("%q: got %+v", c.in, p)
		}
		if c.alg != "STEAM" || strings.HasPrefix(strings.ToLower(c.in), "otpauth") {
			if p.Digits != c.digits {
				t.Errorf("%q: digits %d, want %d", c.in, p.Digits, c.digits)
			}
		} else if p.Digits != 5 {
			t.Errorf("%q: digits %d", c.in, p.Digits)
		}
	}
}

func TestGenerateRFC6238(t *testing.T) {
	// RFC 6238 appendix B, 8 digits.
	keys := map[string]string{
		"SHA1":   "12345678901234567890",
		"SHA256": "12345678901234567890123456789012",
		"SHA512": "1234567890123456789012345678901234567890123456789012345678901234",
	}
	times := []int64{59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000}
	want := map[string][]string{
		"SHA1":   {"94287082", "07081804", "14050471", "89005924", "69279037", "65353130"},
		"SHA256": {"46119246", "68084774", "67062674", "91819424", "90698825", "77737706"},
		"SHA512": {"90693936", "25091201", "99943326", "93441116", "38618901", "47863826"},
	}
	for alg, key := range keys {
		for i, ts := range times {
			got, err := Generate(Params{Secret: []byte(key), Algorithm: alg, Digits: 8, Period: 30}, at(ts))
			if err != nil || got != want[alg][i] {
				t.Errorf("%s t=%d: got %q, %v; want %s", alg, ts, got, err, want[alg][i])
			}
		}
	}
}

func TestGenerateRFC4226(t *testing.T) {
	want := []string{"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"}
	p := Params{Secret: []byte("12345678901234567890"), Algorithm: "SHA1", Digits: 6, Period: 30}
	for counter, w := range want {
		got, err := Generate(p, at(int64(counter)*30+7))
		if err != nil || got != w {
			t.Errorf("counter %d: got %q, %v; want %s", counter, got, err, w)
		}
	}
}

// Expected values come from an independent Python computation (hmac and
// hashlib) with the algorithm of totp-rs 5.7.0, time 1700000000.
func TestGenerateIndependent(t *testing.T) {
	const ts = 1700000000
	cases := []struct {
		secret string
		time   int64
		want   string
	}{
		{"JBSWY3DPEHPK3PXP", ts, "324550"},
		{"jbsw y3dp ehpk 3pxp", ts, "324550"},
		{"JBSWY3DPEHPK3PXP", ts + 29, "367665"},
		{"JBSWY3DPEHPK3PXP", ts + 30, "367665"},
		{"otpauth://totp/Example:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example&algorithm=SHA256&digits=8&period=60", ts, "34855935"},
		{"steam://JBSWY3DPEHPK3PXP", ts, "2KM2P"},
		{"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=STEAM&digits=8&period=60", ts, "2KM2P"},
		{"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=7", ts, "2324550"},
		{"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=9", ts, "802324550"},
		{"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=1", ts, "0"},
		{"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=0", ts, "0"},
		{"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=10", ts, "0392259142"}, // 10^10 wraps in u32
		{"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA512&period=45", ts, "957458"},
	}
	for _, c := range cases {
		got, err := Code(c.secret, at(c.time))
		if err != nil || got != c.want {
			t.Errorf("%q t=%d: got %q, %v; want %s", c.secret, c.time, got, err, c.want)
		}
	}
}

func TestGenerateErrors(t *testing.T) {
	key := []byte("12345678901234567890")
	cases := []struct {
		p   Params
		err string
	}{
		{Params{Secret: key, Algorithm: "md5", Digits: 6, Period: 30}, "md5 is not a valid totp algorithm"},
		{Params{Secret: key, Algorithm: "sha1", Digits: 6, Period: 30}, "sha1 is not a valid totp algorithm"},
		{Params{Secret: key, Algorithm: "SHA1", Digits: 6, Period: 0}, "totp period must not be zero"},
		{Params{Secret: key, Algorithm: "SHA1", Digits: 32, Period: 30}, "totp digits must be less than 32"},
	}
	for _, c := range cases {
		if _, err := Generate(c.p, at(1)); err == nil || err.Error() != c.err {
			t.Errorf("%+v: error %v, want %q", c.p, err, c.err)
		}
	}
	if _, err := Generate(Params{Secret: key, Algorithm: "SHA1", Digits: 6, Period: 30}, at(-1)); err == nil {
		t.Error("negative time must fail")
	}
	// Steam ignores digits and period of the parameters.
	if got, err := Generate(Params{Secret: key, Algorithm: "STEAM", Period: 0}, at(1)); err != nil || len(got) != 5 {
		t.Errorf("steam: %q, %v", got, err)
	}
	// An empty key is valid for HMAC.
	if _, err := Generate(Params{Algorithm: "SHA1", Digits: 6, Period: 30}, at(1)); err != nil {
		t.Error(err)
	}
}

func TestCodeWipesKey(t *testing.T) {
	p, err := Parse("NBSWY3DP")
	if err != nil {
		t.Fatal(err)
	}
	key := p.Secret
	p.Wipe()
	if !bytes.Equal(key, make([]byte, len(key))) {
		t.Error("key not wiped")
	}
	if _, err := Code("!!!", at(1)); err == nil {
		t.Error("Code must return the parse error")
	}
}

func TestSteamAlphabet(t *testing.T) {
	if steamChars != "23456789BCDFGHJKMNPQRTVWXY" || len(steamChars) != 26 {
		t.Fatal("wrong Steam alphabet")
	}
	for ts := int64(0); ts < 3000; ts += 30 {
		got, _ := Code("steam://JBSWY3DPEHPK3PXP", at(ts))
		if len(got) != 5 || strings.Trim(got, steamChars) != "" {
			t.Fatalf("t=%d: %q", ts, got)
		}
	}
}

func TestSeedFixture(t *testing.T) {
	raw, err := os.ReadFile("../../test/fixture/seed.json")
	if err != nil {
		t.Skip("seed fixture not found")
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	found := map[string]string{}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if name, ok := x["name"].(string); ok && strings.HasPrefix(name, "totp-") {
				if l, ok := x["login"].(map[string]any); ok {
					if s, ok := l["totp"].(string); ok {
						found[name] = s
					}
				}
			}
			for _, e := range x {
				walk(e)
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(doc)
	// Time 1700000000, values from the independent Python computation.
	want := map[string]string{"totp-bare": "324550", "totp-spaced": "324550", "totp-otpauth": "34855935", "totp-steam": "2KM2P"}
	for name, code := range want {
		secret, ok := found[name]
		if !ok {
			t.Errorf("%s missing in the seed", name)
			continue
		}
		got, err := Code(secret, at(1700000000))
		if err != nil || got != code {
			t.Errorf("%s: got %q, %v; want %s", name, got, err, code)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"JBSWY3DPEHPK3PXP",
		"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=8&period=60&algorithm=SHA256",
		"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=99&period=0",
		"steam://JBSWY3DPEHPK3PXP",
		"steam://",
		"otpauth://hotp/x?secret=%4A%42&digits=+7",
		"https://x/?secret=AA",
		"",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		p, err := Parse(s)
		if err != nil {
			return
		}
		when := at(1_700_000_000)
		c1, err := Generate(p, when)
		if err != nil {
			return
		}
		c2, err := Generate(p, when)
		if err != nil || c1 != c2 {
			t.Fatalf("Generate is not deterministic for %q: %q, %q, %v", s, c1, c2, err)
		}
		if p.Algorithm != "STEAM" && uint64(len(c1)) != max(p.Digits, 1) {
			t.Fatalf("%q: code %q has %d digits, want %d", s, c1, len(c1), p.Digits)
		}
		for _, r := range c1 {
			if p.Algorithm != "STEAM" && (r < '0' || r > '9') {
				t.Fatalf("%q: non-digit in %q", s, c1)
			}
		}
		p.Wipe()
	})
}
