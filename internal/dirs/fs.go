package dirs

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const dirFlags = unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

// EnsurePrivateDir creates path and its missing parents. Each component
// from the gbw root down (or the final one, outside a gbw root) must be a
// real directory that the effective user owns. The function sets mode 0700.
func EnsurePrivateDir(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%w: %s: path is not absolute", ErrNotPrivate, path)
	}
	path = filepath.Clean(path)
	trusted := filepath.Dir(path)
	if r, err := Roots(); err == nil {
		for _, root := range []string{r.Config, r.Cache, r.Data, r.Runtime} {
			if isUnder(path, root) {
				trusted = filepath.Dir(root)
				break
			}
		}
	}
	if err := os.MkdirAll(trusted, 0o700); err != nil {
		return err
	}
	fd, err := unix.Open(trusted, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return &fs.PathError{Op: "open", Path: trusted, Err: err}
	}
	cur := trusted
	rel := strings.TrimPrefix(strings.TrimPrefix(path, trusted), string(filepath.Separator))
	for _, comp := range strings.Split(rel, string(filepath.Separator)) {
		next, err := openOrCreateDir(fd, cur, comp)
		unix.Close(fd)
		if err != nil {
			return err
		}
		fd = next
		cur = filepath.Join(cur, comp)
		if err := fixDir(fd, cur); err != nil {
			unix.Close(fd)
			return err
		}
	}
	return unix.Close(fd)
}

func isUnder(path, root string) bool {
	return path == root || strings.HasPrefix(path, root+string(filepath.Separator))
}

func openOrCreateDir(parent int, parentPath, name string) (int, error) {
	full := filepath.Join(parentPath, name)
	for range 2 {
		fd, err := unix.Openat(parent, name, unix.O_RDONLY|dirFlags, 0)
		if err == nil {
			return fd, nil
		}
		switch err {
		case unix.ENOENT:
			if err := unix.Mkdirat(parent, name, 0o700); err != nil && err != unix.EEXIST {
				return -1, &fs.PathError{Op: "mkdir", Path: full, Err: err}
			}
			continue
		case unix.ELOOP, unix.ENOTDIR:
			var st unix.Stat_t
			if e := unix.Fstatat(parent, name, &st, unix.AT_SYMLINK_NOFOLLOW); e == nil {
				if st.Mode&unix.S_IFMT == unix.S_IFLNK {
					return -1, fmt.Errorf("%w: %s", ErrSymlink, full)
				}
				return -1, fmt.Errorf("%w: %s: not a directory", ErrNotPrivate, full)
			}
		}
		return -1, &fs.PathError{Op: "open", Path: full, Err: err}
	}
	return -1, &fs.PathError{Op: "open", Path: full, Err: unix.EAGAIN}
}

func fixDir(fd int, path string) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return &fs.PathError{Op: "fstat", Path: path, Err: err}
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%w: %s: owner uid %d, expected %d", ErrOwner, path, st.Uid, os.Geteuid())
	}
	if st.Mode&0o7777 != 0o700 {
		if err := unix.Fchmod(fd, 0o700); err != nil {
			return &fs.PathError{Op: "chmod", Path: path, Err: err}
		}
	}
	return nil
}

// CheckPrivateDir verifies that path is a real directory, owned by the
// effective user, with mode 0700. From the gbw root down, every component
// must be a real directory that the effective user owns and that group and
// others cannot write. It never changes a directory.
func CheckPrivateDir(path string) error {
	path = filepath.Clean(path)
	if !filepath.IsAbs(path) {
		fd, err := openDirNoFollow(unix.AT_FDCWD, path, path)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return checkDirFd(fd, path, true)
	}
	trusted := filepath.Dir(path)
	if r, err := Roots(); err == nil {
		for _, root := range []string{r.Config, r.Cache, r.Data, r.Runtime} {
			if isUnder(path, root) {
				trusted = filepath.Dir(root)
				break
			}
		}
	}
	fd, err := unix.Open(trusted, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return &fs.PathError{Op: "open", Path: trusted, Err: err}
	}
	cur := trusted
	comps := strings.Split(strings.TrimPrefix(strings.TrimPrefix(path, trusted), string(filepath.Separator)), string(filepath.Separator))
	for i, comp := range comps {
		cur = filepath.Join(cur, comp)
		next, err := openDirNoFollow(fd, comp, cur)
		unix.Close(fd)
		if err != nil {
			return err
		}
		fd = next
		if err := checkDirFd(fd, cur, i == len(comps)-1); err != nil {
			unix.Close(fd)
			return err
		}
	}
	return unix.Close(fd)
}

// openDirNoFollow opens name below parent without a symbolic link at the last component.
func openDirNoFollow(parent int, name, full string) (int, error) {
	fd, err := unix.Openat(parent, name, unix.O_RDONLY|dirFlags, 0)
	if err == nil {
		return fd, nil
	}
	if err == unix.ELOOP || err == unix.ENOTDIR {
		var st unix.Stat_t
		if e := unix.Fstatat(parent, name, &st, unix.AT_SYMLINK_NOFOLLOW); e == nil {
			if st.Mode&unix.S_IFMT == unix.S_IFLNK {
				return -1, fmt.Errorf("%w: %s", ErrSymlink, full)
			}
			return -1, fmt.Errorf("%w: %s: not a directory", ErrNotPrivate, full)
		}
	}
	return -1, &fs.PathError{Op: "open", Path: full, Err: err}
}

// checkDirFd checks the owner and the mode of an open directory. With exact0700
// the mode must be 0700; else group and others must not be able to write.
func checkDirFd(fd int, path string, exact0700 bool) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return &fs.PathError{Op: "fstat", Path: path, Err: err}
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%w: %s: owner uid %d, expected %d", ErrOwner, path, st.Uid, os.Geteuid())
	}
	m := st.Mode & 0o7777
	if exact0700 && m != 0o700 {
		return fmt.Errorf("%w: %s: mode %04o, expected 0700", ErrNotPrivate, path, m)
	}
	if m&0o022 != 0 {
		return fmt.Errorf("%w: %s: mode %04o is writable by group or others", ErrNotPrivate, path, m)
	}
	return nil
}

// WriteFileAtomic writes data to path with mode 0600. A reader sees the old
// or the new content, never a partial file.
func WriteFileAtomic(path string, data []byte) (err error) {
	path = filepath.Clean(path)
	if st, e := os.Lstat(path); e == nil {
		if st.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", ErrSymlink, path)
		}
		if !st.Mode().IsRegular() {
			return fmt.Errorf("%w: %s", ErrNotRegular, path)
		}
	} else if !errors.Is(e, fs.ErrNotExist) {
		return e
	}
	dir := filepath.Dir(path)
	var rnd [8]byte
	if _, e := rand.Read(rnd[:]); e != nil {
		return e
	}
	tmp := filepath.Join(dir, "."+filepath.Base(path)+".tmp-"+hex.EncodeToString(rnd[:]))
	f, e := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if e != nil {
		return e
	}
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if err = f.Chmod(0o600); err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	// The rename is done: a failed directory sync must not remove the new file.
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	if e := d.Sync(); e != nil {
		return e
	}
	return nil
}

// ReadFile reads a regular file that the effective user owns. It does not
// follow a symbolic link and it never blocks on a FIFO.
func ReadFile(path string, maxSize int64) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if err == unix.ELOOP {
			return nil, fmt.Errorf("%w: %s", ErrSymlink, path)
		}
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, &fs.PathError{Op: "fstat", Path: path, Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, fmt.Errorf("%w: %s", ErrNotRegular, path)
	}
	if int(st.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("%w: %s: owner uid %d, expected %d", ErrOwner, path, st.Uid, os.Geteuid())
	}
	if st.Size > maxSize {
		return nil, fmt.Errorf("%w: %s: %d bytes, limit %d", ErrTooLarge, path, st.Size, maxSize)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxSize {
		return nil, fmt.Errorf("%w: %s: limit %d", ErrTooLarge, path, maxSize)
	}
	return data, nil
}

// RemoveFile removes a file. A missing file is not an error. It refuses a directory.
func RemoveFile(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	if st.IsDir() {
		return fmt.Errorf("%w: %s: is a directory", ErrNotRegular, path)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
