package ipc

import (
	"os"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// EnvFromProcess returns the whitelisted variables of the current process
// that the protocol accepts.
func EnvFromProcess() map[string]string {
	var env map[string]string
	set := func(k, v string) {
		if len(v) > MaxValueLen || !utf8.ValidString(v) || strings.ContainsRune(v, 0) {
			return
		}
		if env == nil {
			env = map[string]string{}
		}
		env[k] = v
	}
	for _, k := range EnvironmentVariables {
		if k == LocaleKey {
			continue
		}
		if v, ok := os.LookupEnv(k); ok {
			set(k, v)
		}
	}
	if v := LocaleName(); v != "" {
		set(LocaleKey, v)
	}
	return env
}

// LocaleName returns the effective LC_CTYPE locale name: the first non-empty of LC_ALL, LC_CTYPE and LANG.
func LocaleName() string {
	for _, k := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return ""
}

// TTYName returns $GBW_TTY, else the terminal name of standard input. It
// returns "" when standard input is not a terminal or the name is unknown.
// On darwin the name comes from a readlink of /dev/fd/0, which often fails;
// the result is then empty.
func TTYName() string {
	if v := os.Getenv("GBW_TTY"); v != "" {
		return v
	}
	if ttyLinkPath == "" {
		return ""
	}
	if _, err := unix.IoctlGetTermios(0, termiosRequest()); err != nil {
		return ""
	}
	name, err := os.Readlink(ttyLinkPath)
	if err != nil || len(name) > MaxValueLen || !utf8.ValidString(name) || strings.ContainsRune(name, 0) {
		return ""
	}
	return name
}

// NewRequest returns a request that carries the terminal and the
// environment of the current process.
func NewRequest(a Action) Request {
	return Request{TTY: TTYName(), Env: EnvFromProcess(), Action: a}
}
