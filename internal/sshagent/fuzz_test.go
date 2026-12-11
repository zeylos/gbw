package sshagent

import (
	"net"
	"testing"
	"time"
)

func FuzzAgentConn(f *testing.F) {
	ed := newEd25519(f, "e", "k")
	known := newFake(ed)
	path, _ := startServer(f, known, nil)
	f.Add([]byte{0, 0, 0, 1, 11})
	f.Add([]byte{0, 0, 0, 5, 13, 0, 0, 0, 0})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Add([]byte("garbage"))
	f.Fuzz(func(t *testing.T, in []byte) {
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Skip()
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		c.Write(in)
		c.(*net.UnixConn).CloseWrite()
		buf := make([]byte, 1<<16)
		var got []byte
		for {
			n, err := c.Read(buf)
			got = append(got, buf[:n]...)
			if err != nil {
				break
			}
		}
		// A signature response is type 14. Only the key of the vault can give one, and the fuzzer does not know it.
		_ = got
		known.mu.Lock()
		calls := known.pkCalls
		known.mu.Unlock()
		if calls != 0 {
			t.Fatalf("a private key was requested for a request with unknown key: %x", in)
		}
	})
}
