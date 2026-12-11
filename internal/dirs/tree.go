package dirs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const maxRemoveDepth = 64

// Tree is a verified gbw root directory and its profiles directory, held as open descriptors.
type Tree struct {
	path     string
	root     int
	profiles int
}

// OpenTree opens root and its profiles directory without following a symbolic link and verifies both on the
// open descriptors: real directory, owned by the effective user, not writable by group or others (exactly 0700
// when exact0700 is set). It returns nil and no error when root does not exist.
func OpenTree(root string, exact0700 bool) (*Tree, error) {
	root = filepath.Clean(root)
	fd, err := openDirNoFollow(unix.AT_FDCWD, root, root)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if err := checkDirFd(fd, root, exact0700); err != nil {
		unix.Close(fd)
		return nil, err
	}
	t := &Tree{path: root, root: fd, profiles: -1}
	pdir := filepath.Join(root, "profiles")
	pfd, err := openDirNoFollow(fd, "profiles", pdir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return t, nil
		}
		t.Close()
		return nil, err
	}
	if err := checkDirFd(pfd, pdir, exact0700); err != nil {
		unix.Close(pfd)
		t.Close()
		return nil, err
	}
	t.profiles = pfd
	return t, nil
}

// Close releases the descriptors. It is safe on a nil Tree.
func (t *Tree) Close() {
	if t == nil {
		return
	}
	unix.Close(t.root)
	if t.profiles >= 0 {
		unix.Close(t.profiles)
	}
}

// HasProfile reports whether the profiles directory holds a directory name.
// A symbolic link or another file type with that name is an error.
func (t *Tree) HasProfile(name string) (bool, error) {
	if t == nil || t.profiles < 0 {
		return false, nil
	}
	var st unix.Stat_t
	full := filepath.Join(t.path, "profiles", name)
	if err := unix.Fstatat(t.profiles, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if err == unix.ENOENT {
			return false, nil
		}
		return false, &fs.PathError{Op: "stat", Path: full, Err: err}
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		return true, nil
	case unix.S_IFLNK:
		return false, fmt.Errorf("%w: %s", ErrSymlink, full)
	}
	return false, fmt.Errorf("%w: %s", ErrNotPrivate, full)
}

// RemoveProfile deletes the profile directory name with everything below it. It uses descriptor-relative
// calls only and never follows a symbolic link. A missing profile is not an error.
func (t *Tree) RemoveProfile(name string) error {
	if t == nil || t.profiles < 0 {
		return nil
	}
	err := removeAt(t.profiles, name, filepath.Join(t.path, "profiles", name), 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

func removeAt(parent int, name, full string, depth int) error {
	var st unix.Stat_t
	if err := unix.Fstatat(parent, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return &fs.PathError{Op: "stat", Path: full, Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		if err := unix.Unlinkat(parent, name, 0); err != nil {
			return &fs.PathError{Op: "unlink", Path: full, Err: err}
		}
		return nil
	}
	if depth >= maxRemoveDepth {
		return fmt.Errorf("%w: %s: directory tree is too deep", ErrNotPrivate, full)
	}
	fd, err := unix.Openat(parent, name, unix.O_RDONLY|dirFlags, 0)
	if err != nil {
		return &fs.PathError{Op: "open", Path: full, Err: err}
	}
	f := os.NewFile(uintptr(fd), full)
	names, err := f.Readdirnames(-1)
	if err == nil {
		for _, n := range names {
			if err = removeAt(fd, n, filepath.Join(full, n), depth+1); err != nil {
				break
			}
		}
	}
	f.Close()
	if err != nil {
		return err
	}
	if err := unix.Unlinkat(parent, name, unix.AT_REMOVEDIR); err != nil {
		return &fs.PathError{Op: "rmdir", Path: full, Err: err}
	}
	return nil
}
