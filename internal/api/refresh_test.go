package api

import (
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
)

func TestWithRefresh(t *testing.T) {
	var refreshes, status atomic.Int32
	status.Store(200)
	srv := newServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/identity/connect/token" {
			refreshes.Add(1)
			w.WriteHeader(int(status.Load()))
			_, _ = w.Write([]byte(`{"access_token":"NEW"}`))
			return
		}
	}))
	c := clientFor(t, srv, nil)
	boom := errors.New("boom")

	var seen []string
	na, err := c.WithRefresh(ctx(t), "old", "ref", func(a string) error { seen = append(seen, a); return nil })
	if err != nil || na != "" || len(seen) != 1 || refreshes.Load() != 0 {
		t.Fatalf("no refresh needed: %q %v %v", na, err, seen)
	}

	seen = nil
	na, err = c.WithRefresh(ctx(t), "old", "ref", func(a string) error {
		seen = append(seen, a)
		if a == "old" {
			return ErrRequestUnauthorized
		}
		return nil
	})
	if err != nil || na != "NEW" || len(seen) != 2 || seen[1] != "NEW" || refreshes.Load() != 1 {
		t.Fatalf("refresh: %q %v %v", na, err, seen)
	}

	seen = nil
	na, err = c.WithRefresh(ctx(t), "old", "ref", func(a string) error { seen = append(seen, a); return ErrRequestUnauthorized })
	if !errors.Is(err, ErrRequestUnauthorized) || na != "NEW" || len(seen) != 2 {
		t.Fatalf("second 401: %q %v %v", na, err, seen)
	}

	na, err = c.WithRefresh(ctx(t), "old", "ref", func(a string) error { return boom })
	if err != boom || na != "" {
		t.Fatalf("other error: %q %v", na, err)
	}

	status.Store(400)
	calls := 0
	na, err = c.WithRefresh(ctx(t), "old", "ref", func(a string) error { calls++; return ErrRequestUnauthorized })
	var rf *ErrRequestFailed
	if !errors.As(err, &rf) || rf.Status != 400 || na != "" || calls != 1 {
		t.Fatalf("failed refresh: %q %v calls=%d", na, err, calls)
	}
}
