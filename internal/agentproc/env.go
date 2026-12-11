package agentproc

import "strings"

var envAllowed = map[string]bool{
	"HOME": true, "USER": true, "LOGNAME": true, "PATH": true, "LANG": true,
	"TZ": true, "TMPDIR": true, "TERM": true, "DISPLAY": true,
	"WAYLAND_DISPLAY": true, "XAUTHORITY": true, "DBUS_SESSION_BUS_ADDRESS": true,
	"GNUPGHOME": true, "GPG_TTY": true, "SSL_CERT_FILE": true, "SSL_CERT_DIR": true,
	"HTTP_PROXY": true, "HTTPS_PROXY": true, "NO_PROXY": true,
	"http_proxy": true, "https_proxy": true, "no_proxy": true,
}

var envAllowedPrefix = []string{"LC_", "XDG_", "GBW_"}

// CleanEnv returns the entries of environ that the agent can inherit.
// All other entries, such as LD_PRELOAD and SSH_AUTH_SOCK, are dropped.
func CleanEnv(environ []string) []string {
	out := make([]string, 0, len(environ))
	for _, kv := range environ {
		key, _, ok := strings.Cut(kv, "=")
		if !ok || key == "" {
			continue
		}
		if envAllowed[key] {
			out = append(out, kv)
			continue
		}
		for _, p := range envAllowedPrefix {
			if strings.HasPrefix(key, p) {
				out = append(out, kv)
				break
			}
		}
	}
	return out
}
