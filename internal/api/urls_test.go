package api

import "testing"

func TestNotificationsHubURL(t *testing.T) {
	for _, c := range []struct{ base, token, want string }{
		{"https://notifications.bitwarden.com", "abc", "wss://notifications.bitwarden.com/hub?access_token=abc"},
		{"http://127.0.0.1:8000/notifications", "abc", "ws://127.0.0.1:8000/notifications/hub?access_token=abc"},
		{"https://h.example/notifications/", "a b&c=d#e/+=", "wss://h.example/notifications/hub?access_token=a+b%26c%3Dd%23e%2F%2B%3D"},
		{"https://h.example", "eyJ.a-b_c.d", "wss://h.example/hub?access_token=eyJ.a-b_c.d"},
	} {
		got, err := NotificationsHubURL(c.base, c.token)
		if err != nil || got != c.want {
			t.Errorf("%s: got %q %v, want %q", c.base, got, err, c.want)
		}
	}
	for _, bad := range []string{"", "ftp://x", "ws://x", "notaurl", "https://"} {
		if _, err := NotificationsHubURL(bad, "t"); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestSSOURL(t *testing.T) {
	got := SSOURL("https://vault.example", "my org", "STATE", "CH_-x", "http://localhost:8065")
	want := "https://vault.example/#/sso?clientId=cli&redirectUri=http%3A%2F%2Flocalhost%3A8065&state=STATE&codeChallenge=CH_-x&identifier=my%20org"
	if got != want {
		t.Fatalf("got %s", got)
	}
}

func TestSSOChallenge(t *testing.T) {
	// RFC 7636 appendix B.
	if got := SSOChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"); got != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Fatal(got)
	}
}

func TestSubjectFromToken(t *testing.T) {
	for in, want := range map[string]string{"": "", "a.b.c": "", "a.e30.c": "", "a.eyJzdWIiOiJ1LTEifQ.c": "u-1", "a.eyJzdWIiOiIuLi8ifQ.c": ""} {
		if got := SubjectFromToken(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}
