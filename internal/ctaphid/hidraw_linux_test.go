package ctaphid

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type fakeDev struct {
	name, desc, uevent string
	symlinkClass       bool
}

func setupTree(t *testing.T, devs map[string]fakeDev) string {
	t.Helper()
	root := t.TempDir()
	sysfsRoot, devRoot = filepath.Join(root, "sys"), filepath.Join(root, "dev")
	t.Cleanup(func() { sysfsRoot, devRoot = "/sys", "/dev" })
	class := filepath.Join(sysfsRoot, "class", "hidraw")
	must(t, os.MkdirAll(class, 0o755))
	must(t, os.MkdirAll(devRoot, 0o755))
	for name, d := range devs {
		real := filepath.Join(sysfsRoot, "devices", "usb", name)
		must(t, os.MkdirAll(filepath.Join(real, "hidraw", name), 0o755))
		hid := filepath.Join(real, "hid")
		must(t, os.MkdirAll(hid, 0o755))
		if d.desc != "" {
			must(t, os.WriteFile(filepath.Join(hid, "report_descriptor"), []byte(d.desc), 0o444))
		}
		if d.uevent != "" {
			must(t, os.WriteFile(filepath.Join(hid, "uevent"), []byte(d.uevent), 0o444))
		}
		// Like the real tree: class entry -> devices/..., and "device" -> the HID parent.
		must(t, os.MkdirAll(filepath.Join(real, "hidraw", name), 0o755))
		must(t, os.Symlink(hid, filepath.Join(real, "hidraw", name, "device")))
		must(t, os.Symlink(filepath.Join(real, "hidraw", name), filepath.Join(class, name)))
		must(t, os.WriteFile(filepath.Join(devRoot, name), nil, 0o600))
	}
	return root
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestEnumerateFindsOnlyFIDO(t *testing.T) {
	setupTree(t, map[string]fakeDev{
		"hidraw0":  {desc: string(descKeyboard), uevent: "HID_ID=0003:0000046D:0000C31C\nHID_NAME=Keyboard\n"},
		"hidraw1":  {desc: string(descYubiKeyFIDO), uevent: "DRIVER=hid-generic\nHID_ID=0003:00001050:00000407\nHID_NAME=Yubico YubiKey OTP+FIDO+CCID\n"},
		"hidraw2":  {desc: string(descKeyboard), uevent: "HID_ID=0003:00001050:00000407\nHID_NAME=Yubico YubiKey OTP+FIDO+CCID\n"},
		"hidraw3":  {desc: string(descSoloKey), uevent: "HID_ID=0003:00000483:0000A2CA\nHID_NAME=SoloKeys Solo 2\n"},
		"hidraw10": {desc: string(descMouse)},
		"hidraw4":  {desc: string(descYubiKeyFIDO)},
		"hidrawX":  {desc: string(descYubiKeyFIDO)},
	})
	got, err := SystemEnumerator().Devices()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2+1 {
		t.Fatalf("%d devices: %+v", len(got), got)
	}
	byPath := map[string]DeviceInfo{}
	for _, d := range got {
		byPath[filepath.Base(d.Path)] = d
	}
	y := byPath["hidraw1"]
	if y.VendorID != 0x1050 || y.ProductID != 0x0407 || y.Name != "Yubico YubiKey OTP+FIDO+CCID" || y.Open == nil {
		t.Fatalf("%+v", y)
	}
	if s := byPath["hidraw3"]; s.VendorID != 0x0483 || s.ProductID != 0xA2CA {
		t.Fatalf("%+v", s)
	}
	if byPath["hidraw4"].Path == "" || byPath["hidraw4"].Name != "" {
		t.Fatalf("device without uevent: %+v", byPath["hidraw4"])
	}
	if _, ok := byPath["hidrawX"]; ok {
		t.Fatal("bad name accepted")
	}
}

func TestEnumerateIgnoresOutsideSymlinks(t *testing.T) {
	root := setupTree(t, map[string]fakeDev{"hidraw0": {desc: string(descYubiKeyFIDO)}})
	outside := filepath.Join(root, "outside")
	must(t, os.MkdirAll(filepath.Join(outside, "device"), 0o755))
	must(t, os.WriteFile(filepath.Join(outside, "device", "report_descriptor"), descYubiKeyFIDO, 0o444))
	class := filepath.Join(sysfsRoot, "class", "hidraw")
	must(t, os.Symlink(outside, filepath.Join(class, "hidraw1")))
	// A file symlink that leaves the tree inside a good entry.
	real := filepath.Join(sysfsRoot, "devices", "usb", "hidraw2")
	must(t, os.MkdirAll(filepath.Join(real, "device"), 0o755))
	must(t, os.Symlink(filepath.Join(outside, "device", "report_descriptor"), filepath.Join(real, "device", "report_descriptor")))
	must(t, os.Symlink(real, filepath.Join(class, "hidraw2")))
	// A dangling link.
	must(t, os.Symlink("/nonexistent", filepath.Join(class, "hidraw3")))
	got, err := SystemEnumerator().Devices()
	if err != nil || len(got) != 1 || filepath.Base(got[0].Path) != "hidraw0" {
		t.Fatalf("%v %+v", err, got)
	}
}

func TestEnumerateUnreadableAndMissing(t *testing.T) {
	setupTree(t, map[string]fakeDev{"hidraw0": {desc: string(descYubiKeyFIDO)}, "hidraw1": {}})
	if os.Geteuid() != 0 {
		p := filepath.Join(sysfsRoot, "devices", "usb", "hidraw0", "hid", "report_descriptor")
		must(t, os.Chmod(p, 0))
		if got, err := SystemEnumerator().Devices(); err != nil || len(got) != 0 {
			t.Fatalf("%v %v", err, got)
		}
		must(t, os.Chmod(p, 0o444))
	}
	if got, err := SystemEnumerator().Devices(); err != nil || len(got) != 1 {
		t.Fatalf("%v %v", err, got)
	}
	sysfsRoot = filepath.Join(t.TempDir(), "none")
	if got, err := SystemEnumerator().Devices(); err != nil || len(got) != 0 {
		t.Fatalf("no sysfs: %v %v", err, got)
	}
}

func TestEnumerateBigDescriptorIsCut(t *testing.T) {
	big := make([]byte, 3*maxDescriptorSize)
	copy(big, descYubiKeyFIDO)
	setupTree(t, map[string]fakeDev{"hidraw0": {desc: string(big)}})
	if got, _ := SystemEnumerator().Devices(); len(got) != 1 {
		// The first maxDescriptorSize bytes hold a closed collection and then zero items; zero is a valid short item.
		t.Fatalf("%v", got)
	}
}

func TestOpenRefusesNonCharacterDevice(t *testing.T) {
	setupTree(t, map[string]fakeDev{"hidraw0": {desc: string(descYubiKeyFIDO)}})
	got, _ := SystemEnumerator().Devices()
	if len(got) != 1 {
		t.Fatal("no device")
	}
	if _, err := got[0].Open(); err == nil {
		t.Fatal("regular file accepted")
	}
}

func TestOpenRefusesSymlink(t *testing.T) {
	root := setupTree(t, map[string]fakeDev{"hidraw0": {desc: string(descYubiKeyFIDO)}})
	node := filepath.Join(devRoot, "hidraw0")
	must(t, os.Remove(node))
	must(t, os.Symlink("/dev/null", node))
	_ = root
	got, _ := SystemEnumerator().Devices()
	if _, err := got[0].Open(); err == nil {
		t.Fatal("symlink node accepted")
	}
}

func TestOpenMissingAndPermission(t *testing.T) {
	setupTree(t, nil)
	if _, err := openHidraw(filepath.Join(devRoot, "hidraw9")); err == nil || errors.As(err, new(*ErrPermission)) {
		t.Fatalf("missing: %v", err)
	}
	if os.Geteuid() == 0 {
		return
	}
	p := filepath.Join(devRoot, "hidraw0")
	must(t, os.WriteFile(p, nil, 0))
	var pe *ErrPermission
	if _, err := openHidraw(p); !errors.As(err, &pe) || pe.Path != p || !errors.Is(err, os.ErrPermission) {
		t.Fatal(err)
	}
}

// devnull opens /dev/null as a character device; reads return end of file at once, so it only checks open and close.
func TestOpenCharacterDevice(t *testing.T) {
	var st unix.Stat_t
	if err := unix.Stat("/dev/null", &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFCHR {
		t.Skip("no /dev/null")
	}
	d, err := openNode("/dev/null", nil)
	if err != nil {
		t.Fatal(err)
	}
	if d.Path() != "/dev/null" {
		t.Fatal(d.Path())
	}
	if err := d.WriteReport(make([]byte, 10)); err == nil {
		t.Fatal("short report accepted")
	}
	if err := d.WriteReport(make([]byte, ReportSize)); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil || d.Close() != nil {
		t.Fatal("close")
	}
	if _, err := d.ReadReport(context.Background()); err == nil {
		t.Fatal("read after close")
	}
}

func TestReadReportHonoursContext(t *testing.T) {
	var fds [2]int
	if err := unix.Pipe2(fds[:], unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
		t.Skip(err)
	}
	defer unix.Close(fds[1])
	d := &hidrawDevice{path: "pipe", fd: fds[0]}
	defer d.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := d.ReadReport(ctx); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Fatal(err, time.Since(start))
	}
	rep := make([]byte, ReportSize)
	rep[0] = 0xAB
	if _, err := unix.Write(fds[1], rep); err != nil {
		t.Fatal(err)
	}
	got, err := d.ReadReport(context.Background())
	if err != nil || len(got) != ReportSize || got[0] != 0xAB {
		t.Fatal(err)
	}
}

func TestParseUevent(t *testing.T) {
	n, v, p := parseUevent("HID_ID=0003:0000FFFF:00000001\nHID_NAME=A\x1b[31mB\nnoequal\n")
	if v != 0xFFFF || p != 1 || n != "A[31mB" {
		t.Fatal(n, v, p)
	}
	_, v, p = parseUevent("HID_ID=0003:00010000:zz\n")
	if v != 0 || p != 0 {
		t.Fatal(v, p)
	}
	parseUevent("HID_ID=\nHID_ID=::\n=\n")
}

type fakeProbe struct {
	info nodeInfo
	desc []byte
	err  error
}

func (p fakeProbe) Info() (nodeInfo, error)     { return p.info, p.err }
func (p fakeProbe) Descriptor() ([]byte, error) { return p.desc, p.err }

func TestVerifyNode(t *testing.T) {
	good := nodeInfo{isChar: true, major: 241, minor: 3}
	cases := []struct {
		name string
		p    fakeProbe
		want string
		ok   bool
	}{
		{"match", fakeProbe{good, descYubiKeyFIDO, nil}, "241:3\n", true},
		{"other minor", fakeProbe{good, descYubiKeyFIDO, nil}, "241:4\n", false},
		{"other major", fakeProbe{good, descYubiKeyFIDO, nil}, "242:3\n", false},
		{"sysfs text is not a number", fakeProbe{good, descYubiKeyFIDO, nil}, "x\n", false},
		{"not a character device", fakeProbe{nodeInfo{false, 241, 3}, descYubiKeyFIDO, nil}, "241:3", false},
		{"keyboard descriptor", fakeProbe{good, descKeyboard, nil}, "241:3", false},
		{"composite descriptor", fakeProbe{good, append(append([]byte(nil), descKeyboard...), descYubiKeyFIDO...), nil}, "241:3", false},
		{"empty descriptor", fakeProbe{good, nil, nil}, "241:3", false},
		{"probe error", fakeProbe{err: errors.New("ioctl")}, "241:3", false},
	}
	for _, c := range cases {
		if err := verifyNode(c.p, c.want); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestOpenNodeCallsVerifyAndClosesOnFailure(t *testing.T) {
	var fd int
	_, err := openNode("/dev/null", func(f int) error { fd = f; return errors.New("mismatch") })
	if err == nil || fd == 0 {
		t.Fatalf("%v %d", err, fd)
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err == nil {
		t.Fatal("descriptor not closed")
	}
}

func TestOpenHidrawRefusesNodeWithoutSysfsEntry(t *testing.T) {
	setupTree(t, nil)
	p := filepath.Join(devRoot, "hidraw0")
	must(t, os.Symlink("/dev/null", p))
	if _, err := openHidraw(p); err == nil {
		t.Fatal("node accepted")
	}
}
