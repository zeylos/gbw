// Package session keeps the state file of the automatic logout. The file holds times only, never a secret.
package session

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/zeylos/gbw/internal/dirs"
)

const (
	// FileName is the name of the state file in the cache directory of a profile.
	FileName = "session.json"
	// Version is the version of the file format.
	Version = 1
	// MaxFileSize is the size limit of the state file.
	MaxFileSize = 4096
	// ClockSkew is the time that the clock can go back before the session counts as expired.
	ClockSkew = 120 * time.Second

	// maxUnix keeps the sums of Expired far from an int64 overflow.
	maxUnix = 1 << 40
)

var (
	// ErrNotFound means that the state file does not exist.
	ErrNotFound = errors.New("session file not found")
	// ErrInvalid means that the state file is damaged.
	ErrInvalid = errors.New("session file is not valid")
)

// State is the content of the state file. All times are Unix seconds.
type State struct {
	Version      int   `json:"version"`
	LastUseUnix  int64 `json:"last_use_unix"`
	DeadlineUnix int64 `json:"deadline_unix"`
	WrittenUnix  int64 `json:"written_unix"`
}

// Path returns the path of the state file.
func Path(cacheDir string) string { return filepath.Join(cacheDir, FileName) }

// Valid reports whether the values of s can be used.
func (s State) Valid() bool {
	in := func(v int64) bool { return v > 0 && v < maxUnix }
	return s.Version == Version && in(s.LastUseUnix) && in(s.DeadlineUnix) && in(s.WrittenUnix)
}

// Parse decodes a state file. It refuses unknown keys, a repeated value, and values that are out of range.
func Parse(data []byte) (State, error) {
	var s State
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return State{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return State{}, fmt.Errorf("%w: data after the object", ErrInvalid)
	}
	if !s.Valid() {
		return State{}, fmt.Errorf("%w: value out of range", ErrInvalid)
	}
	return s, nil
}

// Load reads the state file. It returns ErrNotFound when the file is missing and ErrInvalid when it is damaged.
func Load(cacheDir string) (State, error) {
	data, err := dirs.ReadFile(Path(cacheDir), MaxFileSize)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return State{}, ErrNotFound
		}
		if errors.Is(err, dirs.ErrTooLarge) || errors.Is(err, dirs.ErrNotRegular) || errors.Is(err, dirs.ErrSymlink) || errors.Is(err, dirs.ErrOwner) {
			return State{}, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		return State{}, err
	}
	return Parse(data)
}

// Save writes the state file. It refuses a state with values that Load would refuse.
func Save(cacheDir string, s State) error {
	s.Version = Version
	if !s.Valid() {
		return fmt.Errorf("%w: value out of range", ErrInvalid)
	}
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := dirs.EnsurePrivateDir(cacheDir); err != nil {
		return err
	}
	return dirs.WriteFileAtomic(Path(cacheDir), append(data, '\n'))
}

// Remove deletes the state file. A missing file is not an error.
func Remove(cacheDir string) error { return dirs.RemoveFile(Path(cacheDir)) }

// EffectiveDeadline returns min(deadline, last use + timeout) in Unix seconds. A timeout of 0 or less uses the
// stored deadline only.
func (s State) EffectiveDeadline(timeout time.Duration) int64 {
	d := s.DeadlineUnix
	if timeout > 0 {
		secs := int64(timeout / time.Second)
		if secs > maxUnix {
			secs = maxUnix
		}
		if l := s.LastUseUnix + secs; l < d {
			d = l
		}
	}
	return d
}

// Expired reports whether the session ended at now. A clock that went back more than ClockSkew before the write
// time counts as expired.
func (s State) Expired(now time.Time, timeout time.Duration) bool {
	n := now.Unix()
	if n < s.WrittenUnix-int64(ClockSkew/time.Second) {
		return true
	}
	return n >= s.EffectiveDeadline(timeout)
}

var tmpRE = regexp.MustCompile(`^\.(.+\.json)\.tmp-[0-9a-f]{16}$`)

// isDBName reports whether name is a db file name of dirs.Paths.DBFile: "<server>_<email>.json". The encoder of
// the server and the email never writes an underscore inside a part, so every db name has one.
func isDBName(name string) bool {
	return name != FileName && !strings.HasPrefix(name, ".") && strings.HasSuffix(name, ".json") && strings.Contains(name, "_")
}

func isDBRelated(name string) bool {
	if m := tmpRE.FindStringSubmatch(name); m != nil {
		return isDBName(m[1])
	}
	return isDBName(name)
}

// DBFiles lists the paths of every db file and every temporary db file in cacheDir. It skips the ".lock" files: they
// hold no data, and a removal would let two processes hold two different locks.
// It does not enter a directory and does not follow a symbolic link: a link is listed by its own name, so that
// removing it never touches its target.
func DBFiles(cacheDir string) ([]string, error) {
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() || !isDBRelated(e.Name()) {
			continue
		}
		out = append(out, filepath.Join(cacheDir, e.Name()))
	}
	return out, nil
}

// DBExists reports whether cacheDir holds a db file. A ".lock" file or a temporary file does not count.
func DBExists(cacheDir string) (bool, error) {
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	for _, e := range entries {
		if !e.IsDir() && isDBName(e.Name()) {
			return true, nil
		}
	}
	return false, nil
}
