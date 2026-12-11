package cli

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/zeylos/gbw/internal/dirs"
	"github.com/zeylos/gbw/internal/ipc"
)

func TestLoginPrintsTheSSOURLOnStderr(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "gbwsso")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	paths := dirs.Paths{Runtime: dir}
	l, err := ipc.Listen(paths.Socket())
	if err != nil {
		t.Fatal(err)
	}
	l.Logf = func(string, ...any) {}
	const u = "https://vault.example.com/#/sso?state=abc&clientId=gbw"
	go l.Serve(context.Background(), ipc.HandlerFunc(func(_ context.Context, c *ipc.Conn, r ipc.Request) ipc.Response {
		if r.Action.Type == ipc.ActionLogin {
			c.Notify(ipc.SSOURLResponse(u))
			c.Notify(ipc.SSOURLResponse("https://x.example/\x1b[31mred"))
		}
		return ipc.Ack()
	}))
	t.Cleanup(func() { l.Close() })

	var errb bytes.Buffer
	s := &Session{Paths: paths, Err: &errb, Log: newLogger(&errb)}
	a, err := s.DialAgent()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err := a.Login(); err != nil {
		t.Fatal(err)
	}
	want := "Open this URL in a web browser to continue the SSO login:\n" + u + "\n"
	got := errb.String()
	if !strings.HasPrefix(got, want) {
		t.Fatalf("stderr %q, want prefix %q", got, want)
	}
	if strings.Contains(got, "\x1b") {
		t.Fatalf("control character in %q", got)
	}
	if err := a.Sync(); err != nil {
		t.Fatal(err)
	}
	if errb.String() != got {
		t.Fatalf("a request without SSO printed more: %q", errb.String())
	}
}
