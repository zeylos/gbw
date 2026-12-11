// Package dirs resolves the gbw directories and does safe file operations in them.
package dirs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

var (
	ErrProfileName = errors.New("invalid profile name")
	ErrNotPrivate  = errors.New("path is not a private directory")
	ErrSymlink     = errors.New("path is a symbolic link")
	ErrOwner       = errors.New("path has a wrong owner")
	ErrTooLarge    = errors.New("file is too large")
	ErrExists      = errors.New("already exists")
	ErrNotFound    = errors.New("not found")
	ErrSocketPath  = errors.New("socket path is too long")
	ErrNotRegular  = errors.New("path is not a regular file")
)

// Paths holds the four directories of one scope (the gbw roots, or one profile).
type Paths struct{ Config, Cache, Data, Runtime string }

var profileNameRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// ValidateProfileName returns ErrProfileName when name is not a valid profile name.
func ValidateProfileName(name string) error {
	// The regexp $ matches before a final newline, so test the length first.
	if len(name) > 64 || !profileNameRE.MatchString(name) {
		return fmt.Errorf("%w: %q", ErrProfileName, name)
	}
	return nil
}

// Roots returns the gbw root directories. It creates nothing.
func Roots() (Paths, error) {
	r, _, err := RootsWarn()
	return r, err
}

// RootsWarn works as Roots. When XDG_RUNTIME_DIR fails the owner and mode
// check, the function ignores it and returns a warning for the caller to log.
func RootsWarn() (Paths, string, error) {
	home, _ := os.UserHomeDir()
	env := os.Getenv
	warning := ""
	if v := os.Getenv("XDG_RUNTIME_DIR"); v != "" && filepath.IsAbs(v) {
		if err := checkXDGRuntimeDir(v); err != nil && !errors.Is(err, fs.ErrNotExist) {
			warning = fmt.Sprintf("XDG_RUNTIME_DIR is ignored: %v", err)
			env = func(k string) string {
				if k == "XDG_RUNTIME_DIR" {
					return ""
				}
				return os.Getenv(k)
			}
		}
	}
	r, err := resolveRoots(runtime.GOOS, env, home, os.Geteuid(), os.TempDir())
	return r, warning, err
}

// IsTempRuntimeRoot reports whether root is the fallback runtime root under the system temp directory.
func IsTempRuntimeRoot(root string) bool {
	return filepath.Clean(root) == FallbackRuntimeRoot()
}

// FallbackRuntimeRoot returns the per-user runtime root under the system temp directory.
func FallbackRuntimeRoot() string {
	return filepath.Join(os.TempDir(), "gbw-"+strconv.Itoa(os.Geteuid()))
}

func checkXDGRuntimeDir(path string) error {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("%w: %s: not a directory", ErrNotPrivate, path)
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%w: %s: owner uid %d, expected %d", ErrOwner, path, st.Uid, os.Geteuid())
	}
	if st.Mode&0o022 != 0 {
		return fmt.Errorf("%w: %s: mode %04o is writable by group or others", ErrNotPrivate, path, st.Mode&0o7777)
	}
	return nil
}

// ForProfile returns the directories of the profile name.
func ForProfile(name string) (Paths, error) {
	if err := ValidateProfileName(name); err != nil {
		return Paths{}, err
	}
	r, err := Roots()
	if err != nil {
		return Paths{}, err
	}
	j := func(d string) string { return filepath.Join(d, "profiles", name) }
	return Paths{Config: j(r.Config), Cache: j(r.Cache), Data: j(r.Data), Runtime: j(r.Runtime)}, nil
}

// GlobalConfigFile returns the path of gbw.json.
func GlobalConfigFile() (string, error) {
	r, err := Roots()
	if err != nil {
		return "", err
	}
	return filepath.Join(r.Config, "gbw.json"), nil
}

func (p Paths) ConfigFile() string { return filepath.Join(p.Config, "config.json") }
func (p Paths) DBFile(server, email string) string {
	if server == "" {
		server = "default"
	}
	return filepath.Join(p.Cache, safeWith(server, true)+"_"+safe(strings.ToLower(email))+".json")
}
func (p Paths) DeviceIDFile() string { return filepath.Join(p.Data, "device_id") }
func (p Paths) AgentStdout() string  { return filepath.Join(p.Data, "agent.out") }
func (p Paths) AgentStderr() string  { return filepath.Join(p.Data, "agent.err") }
func (p Paths) PIDFile() string      { return filepath.Join(p.Runtime, "pidfile") }
func (p Paths) Socket() string       { return filepath.Join(p.Runtime, "socket") }
func (p Paths) SSHSocket() string    { return filepath.Join(p.Runtime, "ssh-agent-socket") }

// CheckSocketPaths returns ErrSocketPath when a socket path does not fit in sockaddr_un.
func (p Paths) CheckSocketPaths() error {
	limit := 108
	if runtime.GOOS == "darwin" {
		limit = 104
	}
	for _, s := range []string{p.Socket(), p.SSHSocket()} {
		if len(s) >= limit {
			return fmt.Errorf("%w: %s (%d bytes, limit %d)", ErrSocketPath, s, len(s), limit-1)
		}
	}
	return nil
}

func resolveRoots(goos string, env func(string) string, home string, uid int, tmp string) (Paths, error) {
	runtimeDir := filepath.Join(tmp, "gbw-"+strconv.Itoa(uid))
	if goos == "darwin" {
		if !filepath.IsAbs(home) {
			return Paths{}, errors.New("home directory is not an absolute path")
		}
		support := filepath.Join(home, "Library", "Application Support", "gbw")
		return Paths{
			Config:  support,
			Cache:   filepath.Join(home, "Library", "Caches", "gbw"),
			Data:    support,
			Runtime: runtimeDir,
		}, nil
	}
	xdg := func(key, fallback string) (string, error) {
		if v := env(key); filepath.IsAbs(v) {
			return filepath.Join(v, "gbw"), nil
		}
		if !filepath.IsAbs(home) {
			return "", fmt.Errorf("%s is not set and the home directory is not an absolute path", key)
		}
		return filepath.Join(home, fallback, "gbw"), nil
	}
	var p Paths
	var err error
	if p.Config, err = xdg("XDG_CONFIG_HOME", ".config"); err != nil {
		return Paths{}, err
	}
	if p.Cache, err = xdg("XDG_CACHE_HOME", ".cache"); err != nil {
		return Paths{}, err
	}
	if p.Data, err = xdg("XDG_DATA_HOME", ".local/share"); err != nil {
		return Paths{}, err
	}
	p.Runtime = runtimeDir
	if v := env("XDG_RUNTIME_DIR"); filepath.IsAbs(v) {
		p.Runtime = filepath.Join(v, "gbw")
	}
	return p, nil
}
