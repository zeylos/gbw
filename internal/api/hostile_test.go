package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/tlspolicy"
)

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestResponseTooLarge(t *testing.T) {
	var n int64
	srv := newServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.CopyN(w, zeroReader{}, atomic.LoadInt64(&n))
	}))
	c := clientFor(t, srv, nil)

	atomic.StoreInt64(&n, MaxOtherResponse+1)
	if _, err := c.Prelogin(ctx(t), "a@b"); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("prelogin: %v", err)
	}
	if _, err := c.Folders(ctx(t), "t"); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("folders: %v", err)
	}
	if _, err := c.LoginPassword(ctx(t), "a@b", hashBuf(t), nil); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("login: %v", err)
	}
	// Above the limit for sync, below the limit for the others.
	atomic.StoreInt64(&n, MaxSyncResponse+1)
	if _, err := c.Sync(ctx(t), "t"); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("sync: %v", err)
	}
	// Exactly at the limit is accepted by the reader, and then fails as JSON.
	atomic.StoreInt64(&n, MaxOtherResponse)
	if _, err := c.Prelogin(ctx(t), "a@b"); !errors.Is(err, ErrBadResponse) {
		t.Fatalf("at limit: %v", err)
	}
}

func TestLoginErrorBodyTooLarge(t *testing.T) {
	srv := newServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		_, _ = io.CopyN(w, zeroReader{}, MaxOtherResponse+10)
	}))
	c := clientFor(t, srv, nil)
	if _, err := c.LoginPassword(ctx(t), "a@b", hashBuf(t), nil); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("%v", err)
	}
}

func TestNeverEndingBodyWithDeadline(t *testing.T) {
	srv := newServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		for {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(20 * time.Millisecond):
			}
			if _, err := w.Write([]byte(" ")); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
	}))
	c := clientFor(t, srv, nil)
	cx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := c.Sync(cx, "t")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error %v", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("deadline not honoured")
	}
}

func TestSlowHeadersWithDeadline(t *testing.T) {
	release := make(chan struct{})
	srv := newServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer close(release)
	c := clientFor(t, srv, nil)
	cx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := c.Prelogin(cx, "a@b"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error %v", err)
	}
}

func TestMalformedBodies(t *testing.T) {
	s := &stub{}
	srv := newServer(t, s)
	c := clientFor(t, srv, nil)
	for _, body := range []string{``, `{`, `}`, `nul`, `"str"`, `123`, `[]`, `{"Kdf":}`, "\x00\x01\x02", `{"a":1}{"b":2}`, strings.Repeat("[", 50000)} {
		s.set(200, body)
		if _, err := c.Prelogin(ctx(t), "a"); err == nil {
			t.Errorf("prelogin accepted %.20q", body)
		}
		if _, err := c.LoginPassword(ctx(t), "a", hashBuf(t), nil); err == nil {
			t.Errorf("login accepted %.20q", body)
		}
		if _, err := c.RefreshToken(ctx(t), "a"); err == nil {
			t.Errorf("refresh accepted %.20q", body)
		}
		if _, err := c.Sync(ctx(t), "a"); err == nil {
			t.Errorf("sync accepted %.20q", body)
		}
		if _, err := c.Folders(ctx(t), "a"); err == nil {
			t.Errorf("folders accepted %.20q", body)
		}
		if _, err := c.CreateFolder(ctx(t), "a", "n"); err == nil {
			t.Errorf("create folder accepted %.20q", body)
		}
		s.set(400, body)
		if _, err := c.LoginPassword(ctx(t), "a", hashBuf(t), nil); err == nil {
			t.Errorf("login 400 accepted %.20q", body)
		}
	}
}

func TestWrongTypesForEveryFieldClass(t *testing.T) {
	s := &stub{}
	srv := newServer(t, s)
	c := clientFor(t, srv, nil)
	values := []string{`5`, `"s"`, `true`, `null`, `[]`, `{}`, `[1]`, `{"a":1}`, `-1`, `1.5`, `1e400`}
	fields := []string{"Id", "Name", "Reprompt", "Login", "Card", "Identity", "SecureNote", "SshKey", "Notes", "PasswordHistory", "Fields", "DeletedDate", "Key", "FolderId", "OrganizationId"}
	for _, f := range fields {
		for _, v := range values {
			cipher := `{"Id":"c1","Name":"n","Reprompt":0,"Login":{},"` + f + `":` + v + `}`
			r, err := DecodeSync([]byte(syncJSON([]string{cipher, loginCipher("ok")})))
			if err != nil {
				t.Fatalf("%s=%s: whole sync failed: %v", f, v, err)
			}
			found := false
			for _, e := range r.Entries {
				if e.ID == "ok" {
					found = true
				}
				if e.ID == "" {
					t.Fatalf("%s=%s: entry without id", f, v)
				}
			}
			if !found {
				t.Fatalf("%s=%s: valid cipher lost", f, v)
			}
		}
	}
	for _, f := range []string{"Username", "Password", "Totp", "Uris"} {
		for _, v := range values {
			cipher := `{"Id":"c1","Name":"n","Reprompt":0,"Login":{"` + f + `":` + v + `}}`
			if r, err := DecodeSync([]byte(syncJSON([]string{cipher, loginCipher("ok")}))); err != nil || len(r.Entries) == 0 || r.Entries[len(r.Entries)-1].ID != "ok" {
				t.Fatalf("login.%s=%s: %v", f, v, err)
			}
		}
	}
	for _, f := range []string{"Type", "Name", "Value", "LinkedId"} {
		for _, v := range values {
			cipher := `{"Id":"c1","Name":"n","Reprompt":0,"Login":{},"Fields":[{"` + f + `":` + v + `}]}`
			if r, err := DecodeSync([]byte(syncJSON([]string{cipher, loginCipher("ok")}))); err != nil || len(r.Entries) == 0 || r.Entries[len(r.Entries)-1].ID != "ok" {
				t.Fatalf("field.%s=%s: %v", f, v, err)
			}
		}
	}
	// Login responses with the wrong type in every field.
	base := map[string]string{"access_token": `"a"`, "refresh_token": `"r"`, "Key": `"k"`}
	for f := range base {
		for _, v := range values {
			parts := []string{}
			for k, bv := range base {
				if k == f {
					bv = v
				}
				parts = append(parts, `"`+k+`":`+bv)
			}
			s.set(200, "{"+strings.Join(parts, ",")+"}")
			if tok, err := c.LoginPassword(ctx(t), "a", hashBuf(t), nil); err == nil && v != `"s"` {
				t.Errorf("login %s=%s accepted: %+v", f, v, tok)
			}
		}
	}
	for _, f := range []string{"Kdf", "KdfIterations", "KdfMemory", "KdfParallelism"} {
		for _, v := range values {
			s.set(200, `{"Kdf":0,"KdfIterations":1,"`+f+`":`+v+`}`)
			_, _ = c.Prelogin(ctx(t), "a")
		}
	}
	for _, f := range []string{"error", "error_description", "ErrorModel", "TwoFactorProviders", "TwoFactorProviders2", "SsoEmail2faSessionToken"} {
		for _, v := range values {
			s.set(400, `{"error":"invalid_grant","error_description":"Two factor required.","`+f+`":`+v+`}`)
			if _, err := c.LoginPassword(ctx(t), "a", hashBuf(t), nil); err == nil {
				t.Errorf("error body %s=%s gave success", f, v)
			}
		}
	}
}

func TestRedirectNotFollowedAndTokenNotLeaked(t *testing.T) {
	var leaked atomic.Int32
	second := newServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.ContentLength > 0 {
			leaked.Add(1)
		}
		leaked.Add(100)
	}))
	for _, code := range []int{301, 302, 307, 308} {
		first := newServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, second.URL+r.URL.Path, code)
		}))
		hc, err := tlspolicy.NewClient(tlspolicy.Options{})
		if err != nil {
			t.Fatal(err)
		}
		c := clientFor(t, first, hc)
		var rf *ErrRequestFailed
		if _, err := c.Sync(ctx(t), "SECRET-TOKEN"); !errors.As(err, &rf) || rf.Status != code {
			t.Fatalf("%d sync: %v", code, err)
		}
		if err := c.AddCipher(ctx(t), "SECRET-TOKEN", CipherWrite{Type: "secure_note", Name: "n"}); !errors.As(err, &rf) || rf.Status != code {
			t.Fatalf("%d add: %v", code, err)
		}
		if _, err := c.LoginPassword(ctx(t), "a@b", hashBuf(t), nil); !errors.As(err, &rf) || rf.Status != code {
			t.Fatalf("%d login: %v", code, err)
		}
	}
	if leaked.Load() != 0 {
		t.Fatalf("second server was reached: %d", leaked.Load())
	}
}

func TestRedirectDetectedWithFollowingClient(t *testing.T) {
	second := newServer(t, &stub{body: "{}"})
	first := newServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://localhost:"+second.URL[strings.LastIndex(second.URL, ":")+1:]+"/x", http.StatusFound)
	}))
	c := clientFor(t, first, &http.Client{})
	if _, err := c.Folders(ctx(t), "t"); !errors.Is(err, ErrRedirected) {
		t.Fatalf("%v", err)
	}
}

type failingDoer struct{ err error }

func (f failingDoer) Do(*http.Request) (*http.Response, error) { return nil, f.err }

func TestDoerErrorPassesThrough(t *testing.T) {
	srv := newServer(t, &stub{})
	boom := errors.New("boom")
	c := clientFor(t, srv, failingDoer{boom})
	if _, err := c.Prelogin(ctx(t), "a"); !errors.Is(err, boom) {
		t.Fatalf("%v", err)
	}
}

func TestFormBodyIsWiped(t *testing.T) {
	var gotBody []byte
	d := doerFunc(func(r *http.Request) (*http.Response, error) {
		gotBody, _ = io.ReadAll(r.Body)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(tokenJSON)), Request: r}, nil
	})
	srv := newServer(t, &stub{})
	c := clientFor(t, srv, d)
	if _, err := c.LoginPassword(ctx(t), "a@b", hashBuf(t), nil); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(gotBody, []byte("password=")) {
		t.Fatalf("body %q", gotBody)
	}
}

type doerFunc func(*http.Request) (*http.Response, error)

func (f doerFunc) Do(r *http.Request) (*http.Response, error) { return f(r) }
