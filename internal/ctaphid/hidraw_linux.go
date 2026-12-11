package ctaphid

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Roots of the sysfs and device trees. Tests point them at a fake tree.
var (
	sysfsRoot = "/sys"
	devRoot   = "/dev"
)

const (
	maxDescriptorSize = 4096
	maxUeventSize     = 16 << 10
	pollSlice         = 25 * time.Millisecond
	writeTimeout      = 5 * time.Second
)

var hidrawName = regexp.MustCompile(`^hidraw[0-9]{1,6}$`)

// SystemEnumerator lists FIDO devices through /sys/class/hidraw.
func SystemEnumerator() Enumerator { return hidrawEnumerator{} }

type hidrawEnumerator struct{}

func (hidrawEnumerator) Devices() ([]DeviceInfo, error) {
	class := filepath.Join(sysfsRoot, "class", "hidraw")
	entries, err := os.ReadDir(class)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	root, err := filepath.EvalSymlinks(sysfsRoot)
	if err != nil {
		return nil, err
	}
	var out []DeviceInfo
	for _, e := range entries {
		if !hidrawName.MatchString(e.Name()) {
			continue
		}
		dir, err := confinedPath(root, filepath.Join(class, e.Name()))
		if err != nil {
			continue
		}
		desc, err := readConfined(root, filepath.Join(dir, "device", "report_descriptor"), maxDescriptorSize)
		if err != nil || !IsFIDODescriptor(desc) {
			continue
		}
		info := DeviceInfo{Path: filepath.Join(devRoot, e.Name())}
		if uev, err := readConfined(root, filepath.Join(dir, "device", "uevent"), maxUeventSize); err == nil {
			info.Name, info.VendorID, info.ProductID = parseUevent(string(uev))
		}
		path := info.Path
		info.Open = func() (Device, error) { return openHidraw(path) }
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

// confinedPath resolves symlinks and refuses a result outside root.
func confinedPath(root, p string) (string, error) {
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", err
	}
	if r != root && !strings.HasPrefix(r, root+string(filepath.Separator)) {
		return "", fmt.Errorf("%s resolves outside %s", p, root)
	}
	return r, nil
}

func readConfined(root, p string, limit int64) ([]byte, error) {
	r, err := confinedPath(root, p)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(r)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}

// parseUevent reads HID_NAME and HID_ID (BUS:VENDOR:PRODUCT in hexadecimal).
func parseUevent(s string) (name string, vid, pid uint16) {
	for _, line := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "HID_NAME":
			name = strings.Map(func(r rune) rune {
				if r < 0x20 || r == 0x7F {
					return -1
				}
				return r
			}, v)
			if len(name) > 128 {
				name = name[:128]
			}
		case "HID_ID":
			parts := strings.Split(v, ":")
			if len(parts) == 3 {
				if x, err := strconv.ParseUint(parts[1], 16, 32); err == nil && x <= 0xFFFF {
					vid = uint16(x)
				}
				if x, err := strconv.ParseUint(parts[2], 16, 32); err == nil && x <= 0xFFFF {
					pid = uint16(x)
				}
			}
		}
	}
	return
}

type hidrawDevice struct {
	path string
	mu   sync.Mutex
	fd   int
}

// nodeInfo describes an opened device node.
type nodeInfo struct {
	isChar       bool
	major, minor uint32
}

// nodeProbe reads the state of an opened device node. Tests replace it; the real one needs a hidraw device.
type nodeProbe interface {
	Info() (nodeInfo, error)
	Descriptor() ([]byte, error)
}

type fdProbe struct{ fd int }

func (p fdProbe) Info() (nodeInfo, error) {
	var st unix.Stat_t
	if err := unix.Fstat(p.fd, &st); err != nil {
		return nodeInfo{}, err
	}
	return nodeInfo{isChar: st.Mode&unix.S_IFMT == unix.S_IFCHR, major: unix.Major(uint64(st.Rdev)), minor: unix.Minor(uint64(st.Rdev))}, nil
}

func (p fdProbe) Descriptor() ([]byte, error) {
	n, err := unix.IoctlGetInt(p.fd, unix.HIDIOCGRDESCSIZE)
	if err != nil {
		return nil, fmt.Errorf("HIDIOCGRDESCSIZE: %w", err)
	}
	if n <= 0 || n > maxDescriptorSize {
		return nil, fmt.Errorf("report descriptor size %d", n)
	}
	rd := unix.HIDRawReportDescriptor{Size: uint32(n)}
	if err := unix.IoctlHIDGetDesc(p.fd, &rd); err != nil {
		return nil, fmt.Errorf("HIDIOCGRDESC: %w", err)
	}
	return append([]byte(nil), rd.Value[:n]...), nil
}

// verifyNode checks that the opened node is the device that the enumeration saw: a character device with the
// number from sysfs (wantDev is "major:minor"), and a FIDO report descriptor. Without it, a node that changed
// between the enumeration and the open could get CTAPHID_INIT.
func verifyNode(p nodeProbe, wantDev string) error {
	info, err := p.Info()
	if err != nil {
		return err
	}
	if !info.isChar {
		return errors.New("not a character device")
	}
	if got := fmt.Sprintf("%d:%d", info.major, info.minor); got != strings.TrimSpace(wantDev) {
		return fmt.Errorf("device number %s differs from sysfs (%s)", got, strings.TrimSpace(wantDev))
	}
	desc, err := p.Descriptor()
	if err != nil {
		return err
	}
	if !IsFIDODescriptor(desc) {
		return errors.New("the opened node has no FIDO report descriptor")
	}
	return nil
}

func sysDevNumber(path string) (string, error) {
	root, err := filepath.EvalSymlinks(sysfsRoot)
	if err != nil {
		return "", err
	}
	b, err := readConfined(root, filepath.Join(sysfsRoot, "class", "hidraw", filepath.Base(path), "dev"), 64)
	return string(b), err
}

func openHidraw(path string) (Device, error) {
	return openNode(path, func(fd int) error {
		want, err := sysDevNumber(path)
		if err != nil {
			return err
		}
		return verifyNode(fdProbe{fd}, want)
	})
}

// openNode opens a device node without a symbolic link and calls verify before the caller can write to it.
func openNode(path string, verify func(fd int) error) (Device, error) {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			return nil, &ErrPermission{Path: path, Err: err}
		}
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	info, err := fdProbe{fd}.Info()
	if err == nil && !info.isChar {
		err = errors.New("not a character device")
	}
	if err == nil && verify != nil {
		err = verify(fd)
	}
	if err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &hidrawDevice{path: path, fd: fd}, nil
}

func (d *hidrawDevice) Path() string { return d.path }

func (d *hidrawDevice) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.fd < 0 {
		return nil
	}
	err := unix.Close(d.fd)
	d.fd = -1
	return err
}

func (d *hidrawDevice) WriteReport(p []byte) error {
	if len(p) != ReportSize {
		return fmt.Errorf("report has %d bytes", len(p))
	}
	buf := make([]byte, ReportSize+1) // report id 0 for an unnumbered report
	copy(buf[1:], p)
	deadline := time.Now().Add(writeTimeout)
	for {
		d.mu.Lock()
		fd := d.fd
		var n int
		var err error
		if fd >= 0 {
			n, err = unix.Write(fd, buf)
		}
		d.mu.Unlock()
		switch {
		case fd < 0:
			return os.ErrClosed
		case err == nil:
			if n != len(buf) {
				return io.ErrShortWrite
			}
			return nil
		case errors.Is(err, unix.EINTR):
		case errors.Is(err, unix.EAGAIN):
			if time.Now().After(deadline) {
				return ErrTimeout
			}
			time.Sleep(time.Millisecond)
		default:
			return fmt.Errorf("write %s: %w", d.path, err)
		}
	}
}

func (d *hidrawDevice) ReadReport(ctx context.Context) ([]byte, error) {
	buf := make([]byte, 256)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		d.mu.Lock()
		fd := d.fd
		var n int
		var err error
		if fd >= 0 {
			n, err = unix.Read(fd, buf)
		}
		d.mu.Unlock()
		switch {
		case fd < 0:
			return nil, os.ErrClosed
		case err == nil:
			return buf[:n:n], nil
		case errors.Is(err, unix.EINTR):
			continue
		case !errors.Is(err, unix.EAGAIN):
			return nil, fmt.Errorf("read %s: %w", d.path, err)
		}
		wait := pollSlice
		if dl, ok := ctx.Deadline(); ok {
			wait = max(0, min(wait, time.Until(dl)))
		}
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		if _, err := unix.Poll(fds, int(wait.Milliseconds())+1); err != nil && !errors.Is(err, unix.EINTR) {
			return nil, fmt.Errorf("poll %s: %w", d.path, err)
		}
		if fds[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return nil, fmt.Errorf("device %s is gone", d.path)
		}
	}
}
