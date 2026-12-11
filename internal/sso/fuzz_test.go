package sso

import (
	"bufio"
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
)

func serveFull(h *handler, target string) (int, string, http.Header) {
	req := httptest.NewRequest("GET", target, nil)
	req.Host = "localhost:1"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String(), rec.Header()
}

func serve(h *handler, target string) (string, int) {
	st, _, _ := serveFull(h, target)
	select {
	case c := <-h.code:
		h.code <- c
		return c, st
	default:
		return "", st
	}
}

const fuzzState = "STATEstateSTATEstate0123456789"

func FuzzCallbackRequest(f *testing.F) {
	f.Add([]byte("GET /?code=a&state=" + fuzzState + " HTTP/1.1\r\nHost: localhost:1\r\n\r\n"))
	f.Add([]byte("GET /?code=a&state=" + fuzzState + "_identifier=x HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n"))
	f.Add([]byte("POST / HTTP/1.1\r\nHost: localhost:1\r\n\r\n"))
	f.Add([]byte("GET http://localhost:1/?code=a&state=x HTTP/1.1\r\nHost: evil\r\n\r\n"))
	f.Add([]byte("GET /?code=%zz&state=;& HTTP/1.1\r\nHost: localhost:1\r\n\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(data)))
		if err != nil {
			return
		}
		h := newHandler(fuzzState, 1, func(string, ...any) {})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		select {
		case code := <-h.code:
			st := req.URL.Query()["state"]
			if len(st) != 1 || (st[0] != fuzzState && !bytes.HasPrefix([]byte(st[0]), []byte(fuzzState+"_identifier="))) {
				t.Fatalf("code %q accepted for state %q", code, st)
			}
			if rec.Code != 200 || len(code) == 0 || len(code) > maxCodeLen {
				t.Fatalf("status %d code length %d", rec.Code, len(code))
			}
		default:
			if rec.Code == 200 {
				t.Fatal("200 without a code")
			}
		}
	})
}
