package sso

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os/exec"
	"runtime"
	"time"
)

// openWait is the time that OpenURL waits for a quick failure of the opener program.
const openWait = 5 * time.Second

// OpenURL opens u in the default browser: xdg-open on Linux, open on macOS. There is no shell; u is one argument.
func OpenURL(u string) error {
	if err := checkOpenURL(u); err != nil {
		return err
	}
	var prog string
	switch runtime.GOOS {
	case "linux", "freebsd", "openbsd", "netbsd":
		prog = "xdg-open"
	case "darwin":
		prog = "open"
	default:
		return fmt.Errorf("no browser opener for %s", runtime.GOOS)
	}
	path, err := exec.LookPath(prog)
	if err != nil {
		return err
	}
	cmd := exec.Command(path, u)
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(openWait):
		return nil
	}
}

// checkOpenURL accepts https URLs and http URLs for a loopback host. Any other URL must not reach the opener.
func checkOpenURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return errors.New("the SSO URL is not valid")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		h := u.Hostname()
		if h == "localhost" {
			return nil
		}
		if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
			return nil
		}
	}
	return errors.New("the SSO URL must use https or a loopback address")
}
