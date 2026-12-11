package agentproc_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/agentproc"
)

func TestVersionTextEscapesAndClipsAgentText(t *testing.T) {
	got := agentproc.VersionText("\x1b]0;pwned\x07\x1b[2J\xff")
	if strings.ContainsAny(got, "\x1b\x07\xff") || got != `\x1b]0;pwned\x07\x1b[2J\xff` {
		t.Errorf("%q", got)
	}
	long := agentproc.VersionText(strings.Repeat("v", 500))
	if long != strings.Repeat("v", 40)+"..." {
		t.Errorf("%q", long)
	}
	if got := agentproc.VersionText("1.2.3"); got != "1.2.3" {
		t.Errorf("%q", got)
	}
}

func TestRestartLockWaitIsBounded(t *testing.T) {
	defer agentproc.SetRestartLockWait(100 * time.Millisecond)()
	path := filepath.Join(t.TempDir(), "restart.lock")
	unlock, err := agentproc.LockRestart(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	start := time.Now()
	_, err = agentproc.LockRestart(context.Background(), path)
	if err == nil || !strings.Contains(err.Error(), "holds the agent restart lock") {
		t.Fatalf("got %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("the wait took %s", time.Since(start))
	}
}
