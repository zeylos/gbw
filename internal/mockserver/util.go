package mockserver

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type obj = map[string]any

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", fmt.Sprint(len(b)))
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func newUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func randomString(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func timestamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000000Z") }

func isJSONContent(r *http.Request) bool {
	return strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "json")
}

func decodeJSONBody(r *http.Request, v any) error {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	return dec.Decode(v)
}

// apiError writes an error of the API in the shape of the selected flavor.
func (s *Server) apiError(w http.ResponseWriter, status int, msg string) {
	if s.opt.Flavor == Official {
		writeJSON(w, status, obj{
			"message": msg, "validationErrors": nil, "exceptionMessage": nil,
			"exceptionStackTrace": nil, "innerExceptionMessage": nil, "object": "error",
		})
		return
	}
	writeJSON(w, status, vwError(msg))
}

func vwError(msg string) obj {
	return obj{
		"message": msg, "validationErrors": obj{"": []string{msg}},
		"errorModel": obj{"message": msg, "object": "error"},
		"error":      "", "error_description": "",
		"exceptionMessage": nil, "exceptionStackTrace": nil, "innerExceptionMessage": nil, "object": "error",
	}
}

// rocketForm mimics the HTML page of Rocket for a request that it cannot parse.
func rocketForm(w http.ResponseWriter) {
	body := "<!DOCTYPE html>\n<html lang=\"en\"><head><title>422 Unprocessable Entity</title></head>" +
		"<body><h1>422: Unprocessable Entity</h1><p>The request was well-formed but was unable to be followed due to semantic errors.</p></body></html>"
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusUnprocessableEntity)
	_, _ = w.Write([]byte(body))
}

type errorKind int

const (
	errGeneric errorKind = iota
	errCredentials
)

// identityError writes an error of the token endpoint.
func (s *Server) identityError(w http.ResponseWriter, kind errorKind, msg string) {
	writeJSON(w, http.StatusBadRequest, s.identityErrorBody(kind, msg))
}

func (s *Server) identityErrorBody(kind errorKind, msg string) obj {
	if s.opt.Flavor == Official {
		if kind == errCredentials {
			return obj{
				"error": "invalid_grant", "error_description": "invalid_username_or_password",
				"ErrorModel": obj{"Message": msg, "Object": "error"},
			}
		}
		return obj{
			"error": "invalid_request", "error_description": msg,
			"ErrorModel": obj{"Message": msg, "Object": "error"},
		}
	}
	return vwError(msg)
}

// formValues reads a form with the names of Vaultwarden: case does not count, and a name can lack its underscores.
type formValues map[string]string

func parseForm(vals url.Values) formValues {
	f := formValues{}
	for k, v := range vals {
		if len(v) == 0 {
			continue
		}
		key := strings.ToLower(k)
		if _, ok := f[key]; !ok {
			f[key] = v[0]
		}
	}
	return f
}

func (f formValues) get(name string) (string, bool) {
	// Vaultwarden (Rocket uncased names) accepts the snake_case name and the same name without underscores, in any case.
	n := strings.ToLower(name)
	if v, ok := f[n]; ok {
		return v, true
	}
	v, ok := f[strings.ReplaceAll(n, "_", "")]
	return v, ok
}

func (f formValues) str(name string) string { v, _ := f.get(name); return v }

func decodeAuthEmail(h string) string {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(h, "="))
	if err != nil {
		return ""
	}
	return string(b)
}
