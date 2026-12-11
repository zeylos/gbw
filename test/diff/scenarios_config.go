package diff

import "strings"

// slug makes a golden file name from free text.
func slug(parts ...string) string {
	s := strings.ToLower(strings.Join(parts, "-"))
	var b strings.Builder
	dash := false
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' && b.Len() > 0 {
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	return strings.TrimRight(b.String(), "-")
}

func init() { register("config", configScenarios()) }

func configScenarios() []Scenario {
	var out []Scenario
	add := func(s Scenario) { out = append(out, s) }
	add(Scenario{Name: "show-missing", Args: []string{"config", "show"}, Setup: SetupFresh})
	add(Scenario{Name: "show-configured", Args: []string{"config", "show"}, Setup: SetupConfigured})
	add(Scenario{Name: "show-extra-arg", Args: []string{"config", "show", "extra"}, Setup: SetupConfigured})
	add(Scenario{Name: "show-profile", Args: []string{"config", "show"}, Setup: SetupConfigured, Env: []string{"@PROFILE=work"},
		Notes: "a profile has its own config tree"})
	add(Scenario{Name: "set-email-profile", Args: []string{"config", "set", "email", "profile@example.com"}, Setup: SetupConfigured,
		Env: []string{"@PROFILE=work"}})
	add(Scenario{Name: "none", Args: []string{"config"}, Setup: SetupConfigured})
	add(Scenario{Name: "help", Args: []string{"config", "--help"}, Setup: SetupFresh})

	sets := [][2]string{
		{"email", "new@example.com"}, {"sso_id", "myorg"}, {"base_url", "https://vault.example.com/"},
		{"base_url", "https://api.bitwarden.eu"}, {"identity_url", "https://id.example.com"},
		{"ui_url", "https://ui.example.com"}, {"notifications_url", "https://notif.example.com"},
		{"client_cert_path", "/tmp/cert.pem"}, {"lock_timeout", "7200"}, {"lock_timeout", "0"},
		{"lock_timeout", "abc"}, {"lock_timeout", "-5"}, {"sync_interval", "600"}, {"sync_interval", "0"},
		{"sync_interval", "x"}, {"pinentry", "/usr/bin/pinentry-curses"},
	}
	for _, kv := range sets {
		n := slug(kv[0], kv[1])
		add(Scenario{Name: "set-" + n, Args: []string{"config", "set", kv[0], kv[1]}, Setup: SetupConfigured})
		if kv[1] == "abc" || kv[1] == "-5" || kv[1] == "x" {
			continue
		}
		add(Scenario{Name: "show-after-set-" + n, Args: []string{"config", "show"}, Setup: SetupConfigured,
			Prep: [][]string{{"config", "set", kv[0], kv[1]}}})
	}
	add(Scenario{Name: "set-email-fresh", Args: []string{"config", "set", "email", "first@example.com"}, Setup: SetupFresh})
	add(Scenario{Name: "show-after-set-email-fresh", Args: []string{"config", "show"}, Setup: SetupFresh,
		Prep: [][]string{{"config", "set", "email", "first@example.com"}}, Notes: "defaults of an almost empty config"})
	add(Scenario{Name: "set-lock-timeout-zero-fresh", Args: []string{"config", "set", "lock_timeout", "0"}, Setup: SetupFresh})
	add(Scenario{Name: "set-bogus-key", Args: []string{"config", "set", "bogus", "x"}, Setup: SetupConfigured})
	add(Scenario{Name: "set-device-id", Args: []string{"config", "set", "device_id", "x"}, Setup: SetupConfigured})
	add(Scenario{Name: "set-missing-value", Args: []string{"config", "set", "email"}, Setup: SetupConfigured})
	add(Scenario{Name: "set-missing-all", Args: []string{"config", "set"}, Setup: SetupConfigured})
	add(Scenario{Name: "set-extra-arg", Args: []string{"config", "set", "email", "a", "b"}, Setup: SetupConfigured})

	for _, k := range []string{"email", "sso_id", "base_url", "identity_url", "ui_url", "notifications_url", "client_cert_path", "lock_timeout", "pinentry"} {
		prep := [][]string{{"config", "set", k, "9999"}}
		if k != "lock_timeout" {
			prep = [][]string{{"config", "set", k, "value-" + slug(k)}}
		}
		add(Scenario{Name: "unset-" + slug(k), Args: []string{"config", "unset", k}, Setup: SetupConfigured, Prep: prep})
		add(Scenario{Name: "show-after-unset-" + slug(k), Args: []string{"config", "show"}, Setup: SetupConfigured,
			Prep: append(append([][]string{}, prep...), []string{"config", "unset", k})})
	}
	add(Scenario{Name: "unset-sync-interval", Args: []string{"config", "unset", "sync_interval"}, Setup: SetupConfigured,
		Prep: [][]string{{"config", "set", "sync_interval", "10"}}, Notes: "sync_interval cannot be unset"})
	add(Scenario{Name: "unset-bogus-key", Args: []string{"config", "unset", "bogus"}, Setup: SetupConfigured})
	add(Scenario{Name: "unset-missing-key", Args: []string{"config", "unset"}, Setup: SetupConfigured})
	add(Scenario{Name: "unset-fresh", Args: []string{"config", "unset", "email"}, Setup: SetupFresh})
	return out
}
