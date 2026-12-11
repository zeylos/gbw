// Package importrbw copies the rbw config and device id into gbw profiles.
// It never copies the rbw db and never writes into an rbw directory.
package importrbw

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"

	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/dirs"
	"github.com/zeylos/gbw/internal/profile"
)

const maxFileSize = 1 << 20

// ErrTargetExists means that the gbw profile already has a config file.
var ErrTargetExists = errors.New("gbw profile already has a config file (use force to replace it)")

// Source is one rbw profile that Discover found.
type Source struct {
	// RBWProfile is the rbw profile name. It is empty for the rbw profile without a name.
	RBWProfile string
	ConfigPath string
	// DeviceIDPath is empty when the rbw data directory has no device_id file.
	DeviceIDPath  string
	DefaultTarget string
	// NeedsRename is true when RBWProfile is not a valid gbw profile name.
	NeedsRename bool
}

// Options controls Import.
type Options struct {
	// Force replaces an existing gbw config and device id.
	Force bool
}

// Report describes what Import did.
type Report struct {
	Target          string
	ConfigWritten   string
	DeviceIDWritten string
	Warnings        []string
}

// Discover lists the rbw profiles of the current user.
func Discover() ([]Source, error) {
	cfgRoot, dataRoot, err := rbwRoots()
	if err != nil {
		return nil, err
	}
	return discover(cfgRoot, dataRoot)
}

func rbwRoots() (cfgRoot, dataRoot string, err error) {
	home, _ := os.UserHomeDir()
	if runtime.GOOS == "darwin" {
		if !filepath.IsAbs(home) {
			return "", "", errors.New("home directory is not an absolute path")
		}
		support := filepath.Join(home, "Library", "Application Support")
		return support, support, nil
	}
	pick := func(env, fallback string) (string, error) {
		if v := os.Getenv(env); filepath.IsAbs(v) {
			return v, nil
		}
		if !filepath.IsAbs(home) {
			return "", fmt.Errorf("%s is not set and the home directory is not an absolute path", env)
		}
		return filepath.Join(home, fallback), nil
	}
	if cfgRoot, err = pick("XDG_CONFIG_HOME", ".config"); err != nil {
		return "", "", err
	}
	dataRoot, err = pick("XDG_DATA_HOME", ".local/share")
	return cfgRoot, dataRoot, err
}

func discover(cfgRoot, dataRoot string) ([]Source, error) {
	ents, err := os.ReadDir(cfgRoot)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []Source
	for _, e := range ents {
		name := e.Name()
		rp, ok := rbwProfileName(name)
		if !ok || e.Type()&fs.ModeSymlink != 0 || !e.IsDir() {
			continue
		}
		cfgPath := filepath.Join(cfgRoot, name, "config.json")
		if st, err := os.Lstat(cfgPath); err != nil || !st.Mode().IsRegular() {
			continue
		}
		s := Source{RBWProfile: rp, ConfigPath: cfgPath}
		idPath := filepath.Join(dataRoot, name, "device_id")
		if st, err := os.Lstat(idPath); err == nil && st.Mode().IsRegular() {
			s.DeviceIDPath = idPath
		}
		s.DefaultTarget = rp
		if rp == "" {
			s.DefaultTarget = profile.Default
		} else if dirs.ValidateProfileName(rp) != nil {
			s.NeedsRename = true
			s.DefaultTarget = Sanitize(rp)
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RBWProfile < out[j].RBWProfile })
	return out, nil
}

func rbwProfileName(dir string) (string, bool) {
	if dir == "rbw" {
		return "", true
	}
	if p, ok := strings.CutPrefix(dir, "rbw-"); ok && p != "" {
		return p, true
	}
	return "", false
}

// Sanitize turns any text into a valid gbw profile name.
func Sanitize(name string) string {
	var b strings.Builder
	for _, r := range name {
		if r < 0x80 && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
		if b.Len() >= 64 {
			break
		}
	}
	if b.Len() == 0 {
		return "imported"
	}
	return b.String()
}

func readSafe(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%w: %s", dirs.ErrSymlink, path)
		}
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", dirs.ErrNotRegular, path)
	}
	if st.Size() > limit {
		return nil, fmt.Errorf("%w: %s", dirs.ErrTooLarge, path)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: %s", dirs.ErrTooLarge, path)
	}
	return data, nil
}

func exists(path string) (bool, error) {
	_, err := os.Lstat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return false, err
}

// Import copies the config and the device id of src into the gbw profile target.
func Import(src Source, target string, opts Options) (Report, error) {
	rep := Report{Target: target}
	p, err := dirs.ForProfile(target)
	if err != nil {
		return rep, err
	}
	data, err := readSafe(src.ConfigPath, maxFileSize)
	if err != nil {
		return rep, fmt.Errorf("read rbw config: %w", err)
	}
	rc, warns, err := config.Parse(data)
	if err != nil {
		return rep, fmt.Errorf("parse rbw config %s: %w", src.ConfigPath, err)
	}
	var legacy struct {
		DeviceID *string `json:"device_id"`
	}
	_ = json.Unmarshal(data, &legacy)
	rep.Warnings = append(rep.Warnings, warns...)

	// Only the rbw keys carry over: a crafted rbw file must not set a gbw override key.
	cfg := config.Default()
	cfg.Email, cfg.SSOID = rc.Email, rc.SSOID
	cfg.BaseURLRaw, cfg.IdentityURLRaw, cfg.UIURLRaw, cfg.NotificationsRaw = rc.BaseURLRaw, rc.IdentityURLRaw, rc.UIURLRaw, rc.NotificationsRaw
	cfg.LockTimeout, cfg.SyncInterval, cfg.Pinentry, cfg.ClientCertPath = rc.LockTimeout, rc.SyncInterval, rc.Pinentry, rc.ClientCertPath
	for _, is := range cfg.Issues() {
		rep.Warnings = append(rep.Warnings, issueWarning(is))
	}
	if cfg.Pinentry != config.DefaultPinentry {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("pinentry is %q, not the default %q: check that you trust this program", cfg.Pinentry, config.DefaultPinentry))
	}

	cfgFile := p.ConfigFile()
	if has, err := exists(cfgFile); err != nil {
		return rep, err
	} else if has && !opts.Force {
		return rep, fmt.Errorf("%w: %s", ErrTargetExists, cfgFile)
	}

	id := ""
	if src.DeviceIDPath != "" {
		b, err := readSafe(src.DeviceIDPath, 256)
		switch {
		case err != nil:
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("device id not copied: %v", err))
		case config.IsUUID(strings.TrimSpace(string(b))):
			id = strings.TrimSpace(string(b))
		default:
			rep.Warnings = append(rep.Warnings, "device id not copied: the rbw device_id file does not hold a UUID")
		}
	}
	if id == "" && legacy.DeviceID != nil {
		if config.IsUUID(*legacy.DeviceID) {
			id = *legacy.DeviceID
		} else {
			rep.Warnings = append(rep.Warnings, "device id not copied: the device_id key of the rbw config is not a UUID")
		}
	}

	idFile := p.DeviceIDFile()
	writeID := id != ""
	if writeID {
		if has, err := exists(idFile); err != nil {
			return rep, err
		} else if has && !opts.Force {
			writeID = false
			rep.Warnings = append(rep.Warnings, "device id not copied: the gbw profile already has one")
		}
	}
	if id == "" {
		rep.Warnings = append(rep.Warnings, "no device id found: gbw creates a new one at first use")
	}

	if opts.Force {
		if err := config.Save(p, cfg); err != nil {
			return rep, err
		}
	} else {
		text, err := config.Show(cfg)
		if err != nil {
			return rep, err
		}
		if err := dirs.EnsurePrivateDir(filepath.Dir(cfgFile)); err != nil {
			return rep, err
		}
		if err := createExclusive(cfgFile, text); err != nil {
			if errors.Is(err, fs.ErrExist) {
				return rep, fmt.Errorf("%w: %s", ErrTargetExists, cfgFile)
			}
			return rep, err
		}
	}
	rep.ConfigWritten = cfgFile
	if writeID {
		if err := dirs.EnsurePrivateDir(p.Data); err != nil {
			return rep, err
		}
		if opts.Force {
			err = dirs.WriteFileAtomic(idFile, []byte(id))
		} else {
			err = createExclusive(idFile, []byte(id))
			if errors.Is(err, fs.ErrExist) {
				rep.Warnings = append(rep.Warnings, "device id not copied: the gbw profile already has one")
				return rep, nil
			}
		}
		if err != nil {
			return rep, err
		}
		rep.DeviceIDWritten = idFile
	}
	return rep, nil
}

func issueWarning(is config.Issue) string {
	switch {
	case is.Warning:
		return fmt.Sprintf("imported, but gbw will not run it: %v", is.Err)
	case errors.Is(is.Err, config.ErrNoEmail):
		return "email is not set: run `gbw config set email <email>`"
	case errors.Is(is.Err, config.ErrInsecureURL):
		return fmt.Sprintf("imported, but gbw refuses it until you run `gbw config set allow_insecure_http true`: %v", is.Err)
	}
	return fmt.Sprintf("imported, but gbw refuses it: %v", is.Err)
}

// createExclusive creates path with O_EXCL, so that two concurrent imports cannot both pass an exists check.
func createExclusive(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
		return err
	}
	// The file exists now: a failed directory sync must not remove it.
	if d, e := os.Open(filepath.Dir(path)); e == nil {
		d.Sync()
		d.Close()
	}
	return nil
}
