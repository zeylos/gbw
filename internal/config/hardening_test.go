package config_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/dirs"
)

func TestDeviceIDConcurrentGoroutines(t *testing.T) {
	p := paths(t)
	const n = 20
	ids := make([]string, n)
	errs := make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			ids[i], errs[i] = config.DeviceID(p)
		}()
	}
	close(start)
	wg.Wait()
	for i := range n {
		if errs[i] != nil || ids[i] != ids[0] {
			t.Fatalf("goroutine %d: %q %v (first %q)", i, ids[i], errs[i], ids[0])
		}
	}
	if got, _ := os.ReadFile(p.DeviceIDFile()); string(got) != ids[0] {
		t.Fatalf("file %q, ids %q", got, ids[0])
	}
	entries, _ := os.ReadDir(p.Data)
	if len(entries) != 1 {
		t.Fatalf("temporary files remain: %v", entries)
	}
}

func TestDeviceIDChildProcess(t *testing.T) {
	dir := os.Getenv("GBW_TEST_DEVID_DIR")
	if dir == "" {
		t.Skip("child helper")
	}
	until, _ := time.Parse(time.RFC3339Nano, os.Getenv("GBW_TEST_DEVID_AT"))
	for time.Now().Before(until) {
	}
	id, err := config.DeviceID(dirs.Paths{Data: dir})
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout.WriteString("ID=" + id + "\n")
}

func TestDeviceIDTwoProcesses(t *testing.T) {
	for round := range 5 {
		dir := filepath.Join(t.TempDir(), "data")
		at := time.Now().Add(300 * time.Millisecond).Format(time.RFC3339Nano)
		var cmds [2]*exec.Cmd
		var outs [2]strings.Builder
		for i := range cmds {
			cmds[i] = exec.Command(os.Args[0], "-test.run=^TestDeviceIDChildProcess$", "-test.v")
			cmds[i].Env = append(os.Environ(), "GBW_TEST_DEVID_DIR="+dir, "GBW_TEST_DEVID_AT="+at)
			cmds[i].Stdout = &outs[i]
			if err := cmds[i].Start(); err != nil {
				t.Fatal(err)
			}
		}
		var ids [2]string
		for i := range cmds {
			if err := cmds[i].Wait(); err != nil {
				t.Fatalf("round %d child %d: %v\n%s", round, i, err, outs[i].String())
			}
			for _, l := range strings.Split(outs[i].String(), "\n") {
				if v, ok := strings.CutPrefix(l, "ID="); ok {
					ids[i] = v
				}
			}
		}
		if ids[0] == "" || ids[0] != ids[1] {
			t.Fatalf("round %d: ids differ: %q %q", round, ids[0], ids[1])
		}
	}
}

func TestParseKeysStrict(t *testing.T) {
	for name, in := range map[string]string{
		"case variant bool":   `{"Allow_Insecure_HTTP":true}`,
		"upper email":         `{"EMAIL":"a@b"}`,
		"mixed email":         `{"email":"a","Email":"b"}`,
		"duplicate":           `{"email":"a","email":"b"}`,
		"duplicate with null": `{"lock_timeout":5,"lock_timeout":null}`,
	} {
		_, _, err := config.Parse([]byte(in))
		if !errors.Is(err, config.ErrBadKey) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if _, _, err := config.Parse([]byte(`{"Allow_Insecure_HTTP":true}`)); err == nil || !strings.Contains(err.Error(), "Allow_Insecure_HTTP") {
		t.Errorf("error does not name the key: %v", err)
	}
	c, _, err := config.Parse([]byte(`{"email":"a@b","unknown":1,"unknown":2,"Other":{"email":"x","email":"y"},"allow_tls12":true}`))
	if err != nil || *c.Email != "a@b" || !c.AllowTLS12 {
		t.Fatalf("%+v %v", c, err)
	}
	if _, _, err := config.Parse([]byte(`[1]`)); err == nil {
		t.Error("array accepted")
	}
	if _, _, err := config.Parse([]byte(`{"email":`)); err == nil {
		t.Error("truncated accepted")
	}
}

func TestCheckKeys(t *testing.T) {
	known := []string{"default_profile", "all_profiles"}
	if err := config.CheckKeys([]byte(`{"Default_Profile":"x"}`), known); !errors.Is(err, config.ErrBadKey) {
		t.Error(err)
	}
	if err := config.CheckKeys([]byte(`{"all_profiles":true,"all_profiles":false}`), known); !errors.Is(err, config.ErrBadKey) {
		t.Error(err)
	}
	if err := config.CheckKeys([]byte(`{"default_profile":"x"}`), known); err != nil {
		t.Error(err)
	}
}

func TestPinentryIssue(t *testing.T) {
	for v, bad := range map[string]bool{"": false, "pinentry": false, "pinentry-gtk-2": false, "/usr/bin/pinentry": false, "./x": true, "bin/pinentry": true, "../x": true, "~/p": true} {
		c := config.Default()
		c.Pinentry = v
		var found *config.Issue
		for _, is := range c.Issues() {
			if is.Key == "pinentry" {
				found = &is
			}
		}
		if (found != nil) != bad {
			t.Errorf("%q: issue %v", v, found)
			continue
		}
		if found != nil && (!found.Warning || !errors.Is(found.Err, config.ErrPinentryPath) || !strings.Contains(found.Err.Error(), `"pinentry"`)) {
			t.Errorf("%q: %+v", v, found)
		}
		if got := c.Validate(); strings.Contains(v, "/") && got != nil && strings.Contains(got.Error(), "pinentry") {
			t.Errorf("Validate reports a warning: %v", got)
		}
	}
}
