// Package profile selects and manages gbw profiles.
package profile

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"

	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/dirs"
)

const (
	Default = "default"
	EnvVar  = "GBW_PROFILE"

	maxGlobalSize = 64 << 10
)

var (
	ErrExists   = dirs.ErrExists
	ErrNotFound = dirs.ErrNotFound
)

// Global is the content of gbw.json.
type Global struct {
	DefaultProfile string `json:"default_profile,omitempty"`
	AllProfiles    bool   `json:"all_profiles,omitempty"`
}

// GlobalKeys returns the keys of gbw.json.
func GlobalKeys() []string { return []string{"default_profile", "all_profiles"} }

// LoadGlobal reads gbw.json. A missing file gives the zero value.
func LoadGlobal() (Global, error) {
	path, err := dirs.GlobalConfigFile()
	if err != nil {
		return Global{}, err
	}
	data, err := dirs.ReadFile(path, maxGlobalSize)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Global{}, nil
		}
		return Global{}, err
	}
	var g Global
	if err := config.CheckKeys(data, GlobalKeys()); err != nil {
		return Global{}, fmt.Errorf("%s: %w", path, err)
	}
	if err := json.Unmarshal(data, &g); err != nil {
		return Global{}, fmt.Errorf("%s: %w", path, err)
	}
	return g, nil
}

// SaveGlobal writes gbw.json.
func SaveGlobal(g Global) error {
	path, err := dirs.GlobalConfigFile()
	if err != nil {
		return err
	}
	if err := dirs.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return err
	}
	data, err := json.MarshalIndent(g, "", "  ")
	if err != nil {
		return err
	}
	return dirs.WriteFileAtomic(path, append(data, '\n'))
}

// Resolve returns the profile name: the flag, then $GBW_PROFILE, then the
// global default, then "default". The first non-empty source must be valid.
// A variable that is set to the empty string is an error.
func Resolve(flagValue string) (string, error) {
	name := flagValue
	if name == "" {
		env, set := os.LookupEnv(EnvVar)
		if set && env == "" {
			return "", fmt.Errorf("%s is set to an empty string; unset it or give a profile name", EnvVar)
		}
		name = env
	}
	if name == "" {
		g, err := LoadGlobal()
		if err != nil {
			return "", err
		}
		name = g.DefaultProfile
	}
	if name == "" {
		name = Default
	}
	if err := dirs.ValidateProfileName(name); err != nil {
		return "", err
	}
	return name, nil
}

func profilesDir() (string, error) {
	r, err := dirs.Roots()
	if err != nil {
		return "", err
	}
	return filepath.Join(r.Config, "profiles"), nil
}

// List returns the sorted names of the profiles that have a config directory.
func List() ([]string, error) {
	dir, err := profilesDir()
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsDir() && dirs.ValidateProfileName(e.Name()) == nil {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}

// Exists reports whether the profile has a config directory.
func Exists(name string) (bool, error) {
	p, err := dirs.ForProfile(name)
	if err != nil {
		return false, err
	}
	st, err := os.Lstat(p.Config)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if st.Mode()&fs.ModeSymlink != 0 {
		return false, fmt.Errorf("%w: %s", dirs.ErrSymlink, p.Config)
	}
	return st.IsDir(), nil
}

// Add creates the config directory of a new profile.
func Add(name string) error {
	p, err := dirs.ForProfile(name)
	if err != nil {
		return err
	}
	if ok, err := Exists(name); err != nil {
		return err
	} else if ok {
		return fmt.Errorf("%w: profile %q", ErrExists, name)
	}
	return dirs.EnsurePrivateDir(p.Config)
}

// Remove deletes the config, cache, data, and runtime directories of a profile.
// It verifies the four gbw roots first and deletes nothing when one check fails.
func Remove(name string) error {
	if err := dirs.ValidateProfileName(name); err != nil {
		return err
	}
	r, err := dirs.Roots()
	if err != nil {
		return err
	}
	var trees []*dirs.Tree
	defer func() {
		for _, t := range trees {
			t.Close()
		}
	}()
	found := false
	for _, root := range []string{r.Config, r.Cache, r.Data, r.Runtime} {
		t, err := dirs.OpenTree(root, root == r.Runtime && dirs.IsTempRuntimeRoot(root))
		if err != nil {
			return err
		}
		trees = append(trees, t)
		ok, err := t.HasProfile(name)
		if err != nil {
			return err
		}
		found = found || ok
	}
	if !found {
		return fmt.Errorf("%w: profile %q", ErrNotFound, name)
	}
	for _, t := range trees {
		if err := t.RemoveProfile(name); err != nil {
			return err
		}
	}
	g, err := LoadGlobal()
	if err == nil && g.DefaultProfile == name {
		g.DefaultProfile = ""
		return SaveGlobal(g)
	}
	return nil
}

// SetDefault stores name as the default profile. The profile must exist.
func SetDefault(name string) error {
	ok, err := Exists(name)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: profile %q", ErrNotFound, name)
	}
	g, err := LoadGlobal()
	if err != nil {
		return err
	}
	g.DefaultProfile = name
	return SaveGlobal(g)
}
