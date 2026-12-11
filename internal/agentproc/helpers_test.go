package agentproc_test

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/zeylos/gbw/internal/agentproc"
	"github.com/zeylos/gbw/internal/dirs"
)

const testProfile = "p"

// testPaths points all gbw roots to a short temporary directory (socket paths are short).
func testPaths(t *testing.T) dirs.Paths {
	t.Helper()
	tmp, err := os.MkdirTemp("", "gb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(tmp) })
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "c"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(tmp, "k"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "d"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(tmp, "r"))
	t.Setenv("GBW_PROFILE", "")
	for _, d := range []string{"c", "k", "d", "r"} {
		if err := os.Mkdir(filepath.Join(tmp, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	p, err := dirs.ForProfile(testProfile)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// readyPipe returns the reader end and sets EnvReadyFD to a duplicate of the writer end.
func readyPipe(t *testing.T) *os.File {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Dup(int(w.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	w.Close()
	t.Setenv(agentproc.EnvReadyFD, strconv.Itoa(fd))
	t.Cleanup(func() { r.Close() })
	return r
}

// fakeServer is a Server that the tests control.
type fakeServer struct {
	ready    chan struct{}
	serveErr error // returned at once, before ready
	shutdown chan struct{}
}

func newFake() *fakeServer {
	return &fakeServer{ready: make(chan struct{}), shutdown: make(chan struct{})}
}

func (f *fakeServer) Ready() <-chan struct{} { return f.ready }

func (f *fakeServer) Serve(ctx context.Context) error {
	if f.serveErr != nil {
		return f.serveErr
	}
	close(f.ready)
	<-ctx.Done()
	close(f.shutdown)
	return nil
}

func factory(f *fakeServer) agentproc.NewServerFunc {
	return func(agentproc.ServerOptions) (agentproc.Server, error) { return f, nil }
}

func noHarden() error { return nil }
