package config

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/zeylos/gbw/internal/dirs"
)

// ErrBadDeviceID means that the device id file does not hold a UUID.
var ErrBadDeviceID = errors.New("device id is not a UUID")

// IsUUID reports whether s is a lowercase or uppercase UUID in the 8-4-4-4-12 form.
func IsUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		switch {
		case i == 8 || i == 13 || i == 18 || i == 23:
			if c != '-' {
				return false
			}
		case !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'):
			return false
		}
	}
	return true
}

// NewUUID returns a random UUID version 4.
func NewUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	const hex = "0123456789abcdef"
	var sb strings.Builder
	for i, v := range b {
		if i == 4 || i == 6 || i == 8 || i == 10 {
			sb.WriteByte('-')
		}
		sb.WriteByte(hex[v>>4])
		sb.WriteByte(hex[v&15])
	}
	return sb.String(), nil
}

// DeviceID returns the device id of the profile. It creates the id on first use.
// Concurrent callers get the same id: the first creator wins.
func DeviceID(p dirs.Paths) (string, error) {
	file := p.DeviceIDFile()
	id, err := readDeviceID(file)
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		return id, err
	}
	id, err = NewUUID()
	if err != nil {
		return "", err
	}
	if err := dirs.EnsurePrivateDir(filepath.Dir(file)); err != nil {
		return "", err
	}
	if err := linkNew(file, []byte(id)); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return readDeviceID(file)
		}
		return "", err
	}
	return id, nil
}

func readDeviceID(file string) (string, error) {
	data, err := dirs.ReadFile(file, 256)
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(data))
	if !IsUUID(id) {
		return "", fmt.Errorf("%w: %s", ErrBadDeviceID, file)
	}
	return id, nil
}

// linkNew writes a temporary file and links it to path. link(2) fails when path exists, and a reader never sees a partial file.
func linkNew(path string, data []byte) error {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".new-"+hex.EncodeToString(rnd[:]))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Link(tmp, path); err != nil {
		return err
	}
	if d, e := os.Open(filepath.Dir(path)); e == nil {
		d.Sync()
		d.Close()
	}
	return nil
}
