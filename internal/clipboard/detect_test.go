package clipboard

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func lookIn(avail ...string) func(string) (string, error) {
	return func(n string) (string, error) {
		for _, a := range avail {
			if a == n {
				return "/usr/bin/" + n, nil
			}
		}
		return "", errors.New("not found")
	}
}

func TestDetectTable(t *testing.T) {
	way := map[string]string{"WAYLAND_DISPLAY": "wayland-0"}
	x11 := map[string]string{"DISPLAY": ":0"}
	both := map[string]string{"WAYLAND_DISPLAY": "wayland-0", "DISPLAY": ":0"}
	cases := []struct {
		goos  string
		env   map[string]string
		avail []string
		want  string // tool name, or "" for ErrNoTool
		hint  string
	}{
		{"linux", way, []string{"wl-copy", "wl-paste", "xclip"}, "wl-copy", ""},
		{"linux", way, []string{"xclip"}, "", "wl-clipboard"},
		{"linux", x11, []string{"xclip", "xsel"}, "xclip", ""},
		{"linux", x11, []string{"xsel"}, "xsel", ""},
		{"linux", x11, []string{"wl-copy"}, "", "xclip or xsel"},
		{"linux", both, []string{"wl-copy", "xclip"}, "wl-copy", ""},
		{"linux", both, []string{"xclip"}, "xclip", ""},
		{"linux", both, nil, "", "X11"},
		{"linux", both, nil, "", "Wayland"},
		{"linux", nil, []string{"wl-copy", "xclip"}, "", "neither"},
		{"linux", map[string]string{"DISPLAY": ""}, []string{"xclip"}, "", "neither"},
		{"darwin", nil, []string{"pbcopy", "pbpaste"}, "pbcopy", ""},
		{"darwin", nil, []string{"pbpaste"}, "", "pbcopy"},
		{"freebsd", x11, []string{"xclip"}, "", "freebsd"},
	}
	for i, c := range cases {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			b, err := detect(c.goos, c.env, lookIn(c.avail...), nil)
			if c.want == "" {
				if !errors.Is(err, ErrNoTool) || !strings.Contains(err.Error(), c.hint) {
					t.Fatalf("err = %v, want ErrNoTool with %q", err, c.hint)
				}
				return
			}
			if err != nil || b.Name() != c.want {
				t.Fatalf("got %v, %v; want %s", b, err, c.want)
			}
		})
	}
}

func TestDetectPasteAvailability(t *testing.T) {
	b, err := detect("linux", map[string]string{"WAYLAND_DISPLAY": "w"}, lookIn("wl-copy"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Paste(t.Context()); !errors.Is(err, ErrNoPaste) {
		t.Fatalf("err = %v, want ErrNoPaste", err)
	}
}

func TestDetectRefusesRelativePath(t *testing.T) {
	look := func(n string) (string, error) { return "./" + n, nil }
	_, err := detect("linux", map[string]string{"DISPLAY": ":0"}, look, nil)
	if !errors.Is(err, ErrRelativeTool) {
		t.Fatalf("err = %v", err)
	}
}

func TestDetectRefusesHostileValues(t *testing.T) {
	for _, v := range []string{":0\nPATH=/tmp", ":0\x00", ":0\r", strings.Repeat("a", 4097)} {
		_, err := detect("linux", map[string]string{"DISPLAY": v}, lookIn("xclip"), nil)
		if !errors.Is(err, ErrBadEnv) {
			t.Errorf("value %q: err = %v", v, err)
		}
	}
}

func TestChildEnv(t *testing.T) {
	base := []string{"PATH=/bin", "DISPLAY=:9", "XDG_RUNTIME_DIR=/run/agent", "WAYLAND_DISPLAY=old"}
	client := map[string]string{"DISPLAY": ":1"}
	env := childEnv(base, client)
	got := strings.Join(env, " ")
	if got != "PATH=/bin XDG_RUNTIME_DIR=/run/agent DISPLAY=:1" {
		t.Fatalf("env = %q", got)
	}
}
