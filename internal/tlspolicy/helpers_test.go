package tlspolicy

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
)

// Some hosts refuse connections to ports that the kernel picks for port 0, and let
// two listeners bind the same port. A counter gives each listener its own port in this process.
var nextPort atomic.Uint32

func fixedListener() net.Listener {
	for i := 0; i < 100; i++ {
		port := 18700 + int(nextPort.Add(1)%100)
		if ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port)); err == nil {
			return ln
		}
	}
	panic("no free port")
}

func unstarted(h http.Handler) *httptest.Server {
	s := httptest.NewUnstartedServer(h)
	_ = s.Listener.Close()
	s.Listener = fixedListener()
	return s
}

func plain(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	s := unstarted(h)
	s.Start()
	t.Cleanup(s.Close)
	return s
}
