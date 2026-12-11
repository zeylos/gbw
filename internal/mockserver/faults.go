package mockserver

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zeylos/gbw/internal/testutil/seed"
)

const (
	pathPrelogin = "/identity/accounts/prelogin"
	pathToken    = "/identity/connect/token"
	pathSync     = "/api/sync"
)

// Absent in a KDFPatch removes the key. Null sets it to JSON null.
var (
	Absent = absentValue{}
	Null   = nullValue{}
)

type (
	absentValue struct{}
	nullValue   struct{}
)

// KDFPatch changes the KDF fields of a JSON answer. A nil field stays as it is.
// Absent removes the key, Null sets JSON null, any other value replaces the value.
type KDFPatch struct {
	Type, Iterations, Memory, Parallelism any
	// Stringify turns the KDF numbers into strings after the patch.
	Stringify bool
}

func (p KDFPatch) apply(m obj, keys [4]string) {
	for i, v := range []any{p.Type, p.Iterations, p.Memory, p.Parallelism} {
		k := keys[i]
		if _, ok := m[k]; !ok {
			continue
		}
		switch x := v.(type) {
		case nil:
		case absentValue:
			delete(m, k)
		case nullValue:
			m[k] = nil
		default:
			m[k] = x
		}
		if p.Stringify {
			switch n := m[k].(type) {
			case float64:
				m[k] = strconv.FormatFloat(n, 'f', -1, 64)
			case int:
				m[k] = strconv.Itoa(n)
			}
		}
	}
}

func (p KDFPatch) walk(v any) {
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			p.walk(e)
		}
	case obj:
		for k, e := range x {
			lk := strings.ToLower(k)
			if sub, ok := e.(obj); ok && (lk == "kdfsettings" || lk == "kdf") {
				p.apply(sub, nestedKDFKeys(sub))
			}
			p.walk(e)
		}
		p.apply(x, topKDFKeys(x))
	}
}

func topKDFKeys(m obj) [4]string {
	var out [4]string
	for k := range m {
		switch strings.ToLower(k) {
		case "kdf":
			if _, isMap := m[k].(obj); !isMap {
				out[0] = k
			}
		case "kdfiterations":
			out[1] = k
		case "kdfmemory":
			out[2] = k
		case "kdfparallelism":
			out[3] = k
		}
	}
	return out
}

func nestedKDFKeys(m obj) [4]string {
	var out [4]string
	for k := range m {
		switch strings.ToLower(k) {
		case "kdftype":
			out[0] = k
		case "iterations":
			out[1] = k
		case "memory":
			out[2] = k
		case "parallelism":
			out[3] = k
		}
	}
	return out
}

func mutateJSON(fn func(doc obj)) func(*Call) {
	return func(c *Call) {
		r := c.Real()
		var doc obj
		if json.Unmarshal(r.Body, &doc) != nil {
			c.Send(r)
			return
		}
		fn(doc)
		b, _ := json.Marshal(doc)
		h := r.Header.Clone()
		h.Del("Content-Length")
		c.Send(&Response{Status: r.Status, Header: h, Body: b})
	}
}

// HostileKDF patches the KDF fields of a JSON answer. It fires on the prelogin by default.
// Use On to patch the token or the sync answer.
func HostileKDF(p KDFPatch) Fault {
	return Fault{Method: "POST", Path: pathPrelogin, Apply: mutateJSON(func(doc obj) { p.walk(doc) })}
}

// KDFPBKDF2 answers PBKDF2 with the given iterations (for example 0, 1, 4999, 1<<31).
func KDFPBKDF2(iterations any) Fault {
	return HostileKDF(KDFPatch{Type: 0, Iterations: iterations, Memory: Null, Parallelism: Null})
}

// KDFArgon2 answers Argon2id. Each value can be a number, a string, Absent or Null.
func KDFArgon2(memoryMiB, iterations, parallelism any) Fault {
	return HostileKDF(KDFPatch{Type: 1, Iterations: iterations, Memory: memoryMiB, Parallelism: parallelism})
}

// KDFUnknownType answers a KDF type that no client knows (for example 7 or "x").
func KDFUnknownType(t any) Fault { return HostileKDF(KDFPatch{Type: t}) }

// KDFStringTyped sends the KDF numbers as JSON strings.
func KDFStringTyped() Fault { return HostileKDF(KDFPatch{Stringify: true}) }

// rawJSONString quotes bytes as a JSON string and keeps bytes of 0x80 and above as they are.
func rawJSONString(b []byte) []byte {
	var out bytes.Buffer
	out.WriteByte('"')
	for _, c := range b {
		switch {
		case c == '"' || c == '\\':
			out.WriteByte('\\')
			out.WriteByte(c)
		case c == '\n':
			out.WriteString(`\n`)
		case c == '\r':
			out.WriteString(`\r`)
		case c == '\t':
			out.WriteString(`\t`)
		case c < 0x20 || c == 0x7f:
			fmt.Fprintf(&out, `\u%04x`, c)
		default:
			out.WriteByte(c)
		}
	}
	out.WriteByte('"')
	return out.Bytes()
}

func rawResponse(status int, body []byte) *Response {
	return &Response{Status: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: body}
}

// loginErrorBody builds the failed-login answer with a raw message. The Vaultwarden flavor uses the
// "Invalid TOTP code" prefix, because a client only shows the message of that error.
func loginErrorBody(f Flavor, msg []byte) []byte {
	if f == Official {
		m := rawJSONString(msg)
		return []byte(`{"error":"invalid_grant","error_description":"invalid_username_or_password","ErrorModel":{"Message":` +
			string(m) + `,"Object":"error"}}`)
	}
	m := string(rawJSONString(append([]byte("Invalid TOTP code! Server time: "), msg...)))
	return []byte(`{"message":` + m + `,"validationErrors":{"":[` + m + `]},"errorModel":{"message":` + m +
		`,"object":"error"},"error":"","error_description":"","exceptionMessage":null,"exceptionStackTrace":null,` +
		`"innerExceptionMessage":null,"object":"error"}`)
}

// LoginErrorMessage answers every token request with a 400 that carries this message. The message
// can hold any bytes. The Vaultwarden flavor puts it after "Invalid TOTP code! Server time: ".
func LoginErrorMessage(msg []byte) Fault {
	return Fault{Method: "POST", Path: pathToken, Apply: func(c *Call) {
		c.Send(rawResponse(http.StatusBadRequest, loginErrorBody(c.srv.opt.Flavor, msg)))
	}}
}

// LoginErrorAssuan answers a login error whose message holds Assuan commands after a line feed.
func LoginErrorAssuan() Fault { return LoginErrorMessage([]byte("bad\nSETDESC pwned\nGETPIN")) }

// LoginErrorCRLF answers a login error with CR LF sequences and a percent escape.
func LoginErrorCRLF() Fault {
	return LoginErrorMessage([]byte("bad\r\nOPTION ttyname=/dev/null\r\nBYE %0AGETPIN"))
}

// LoginErrorLong answers a login error message of n bytes.
func LoginErrorLong(n int) Fault { return LoginErrorMessage(bytes.Repeat([]byte("A"), n)) }

// LoginErrorControlChars answers a login error message with control characters, an escape and a NUL.
func LoginErrorControlChars() Fault {
	return LoginErrorMessage([]byte("a\x00b\x07c\x1b[2Jd\x7fe\ttab"))
}

// LoginErrorInvalidUTF8 answers a login error message that is not valid UTF-8.
func LoginErrorInvalidUTF8() Fault { return LoginErrorMessage([]byte("bad \xff\xfe\xc3\x28 end")) }

func isGrant(g string, noToken bool) func(*Request) bool {
	return func(r *Request) bool {
		if r.Form == nil || parseForm(r.Form).str("grant_type") != g {
			return false
		}
		return !noToken || parseForm(r.Form).str("two_factor_token") == ""
	}
}

// TwoFactorProvidersRaw answers a "two factor required" error with these raw JSON values for
// TwoFactorProviders and TwoFactorProviders2. It fires on the password grant without a 2FA token.
func TwoFactorProvidersRaw(providers, providers2 any) Fault {
	return Fault{Method: "POST", Path: pathToken, Match: isGrant("password", true), Apply: func(c *Call) {
		body := obj{
			"error": "invalid_grant", "error_description": "Two factor required.",
			"TwoFactorProviders": providers, "TwoFactorProviders2": providers2,
			"MasterPasswordPolicy": obj{"Object": "masterPasswordPolicy"},
		}
		b, _ := json.Marshal(body)
		c.Send(rawResponse(http.StatusBadRequest, b))
	}}
}

// TwoFactorUnknownProvider offers a provider id that no client knows.
func TwoFactorUnknownProvider() Fault {
	return TwoFactorProvidersRaw([]any{"99"}, obj{"99": nil})
}

// TwoFactorProvidersNonNumeric sends provider ids that are words.
func TwoFactorProvidersNonNumeric() Fault {
	return TwoFactorProvidersRaw([]any{"authenticator", "email"}, obj{"authenticator": nil})
}

// TwoFactorProvidersAsNumbers sends the provider ids as JSON numbers.
func TwoFactorProvidersAsNumbers() Fault {
	return TwoFactorProvidersRaw([]any{0, 1}, obj{"0": nil, "1": obj{"Email": "a*@example.com"}})
}

// TwoFactorProvidersEmpty offers no provider at all.
func TwoFactorProvidersEmpty() Fault { return TwoFactorProvidersRaw([]any{}, obj{}) }

// TwoFactorWebAuthn offers only WebAuthn with options that mutate can change.
func TwoFactorWebAuthn(mutate func(opts map[string]any)) Fault {
	f := TwoFactorProvidersRaw(nil, nil)
	f.Apply = func(c *Call) {
		rp, hostPort := c.R.Host, c.R.Host
		if h, port, err := net.SplitHostPort(c.R.Host); err == nil {
			rp = h
			if net.ParseIP(h) != nil {
				rp, hostPort = "localhost", net.JoinHostPort("localhost", port)
			}
		}
		scheme := "http://"
		if c.R.TLS != nil {
			scheme = "https://"
		}
		opts := obj{
			"challenge": b64url(randomBytes(32)), "timeout": 60000, "rpId": rp,
			"allowCredentials": []any{obj{"type": "public-key", "id": b64url(randomBytes(16))}},
			"userVerification": "discouraged", "extensions": obj{"appid": scheme + hostPort + "/app-id.json"},
		}
		if mutate != nil {
			mutate(opts)
		}
		b, _ := json.Marshal(obj{
			"error": "invalid_grant", "error_description": "Two factor required.",
			"TwoFactorProviders": []any{"7"}, "TwoFactorProviders2": obj{"7": opts},
			"MasterPasswordPolicy": obj{"Object": "masterPasswordPolicy"},
		})
		c.Send(rawResponse(http.StatusBadRequest, b))
	}
	return f
}

// TwoFactorWebAuthnForeignRPID offers a challenge for another relying party.
func TwoFactorWebAuthnForeignRPID(rpID string) Fault {
	return TwoFactorWebAuthn(func(o map[string]any) { o["rpId"] = rpID })
}

// TwoFactorWebAuthnForeignAppID offers a challenge with a foreign U2F appid.
func TwoFactorWebAuthnForeignAppID(appID string) Fault {
	return TwoFactorWebAuthn(func(o map[string]any) { o["extensions"] = obj{"appid": appID} })
}

// TwoFactorWebAuthnMissingFields removes fields of the challenge. Without names it removes challenge, rpId and allowCredentials.
func TwoFactorWebAuthnMissingFields(names ...string) Fault {
	if len(names) == 0 {
		names = []string{"challenge", "rpId", "allowCredentials"}
	}
	return TwoFactorWebAuthn(func(o map[string]any) {
		for _, n := range names {
			delete(o, n)
		}
	})
}

// TwoFactorWebAuthnHugeAllowCredentials offers n allowed credentials.
func TwoFactorWebAuthnHugeAllowCredentials(n int) Fault {
	return TwoFactorWebAuthn(func(o map[string]any) {
		l := make([]any, n)
		for i := range l {
			l[i] = obj{"type": "public-key", "id": b64url(randomBytes(16))}
		}
		o["allowCredentials"] = l
	})
}

// ProtectedKey changes the protected user key in the token answer (and in the sync answer, when you use On).
func ProtectedKey(mutate func(cipherstring string) string) Fault {
	return Fault{Method: "POST", Path: pathToken, Match: isGrant("password", false), Apply: mutateJSON(func(doc obj) {
		change := func(m obj, keys ...string) {
			for _, k := range keys {
				if s, ok := m[k].(string); ok {
					m[k] = mutate(s)
				}
			}
		}
		change(doc, "Key", "key")
		if p, ok := doc["profile"].(obj); ok {
			change(p, "key")
		}
		for _, k := range []string{"UserDecryptionOptions", "userDecryption"} {
			if u, ok := doc[k].(obj); ok {
				for _, k2 := range []string{"MasterPasswordUnlock", "masterPasswordUnlock"} {
					if m, ok := u[k2].(obj); ok {
						change(m, "MasterKeyEncryptedUserKey", "MasterKeyWrappedUserKey", "masterKeyEncryptedUserKey", "masterKeyWrappedUserKey")
					}
				}
			}
		}
	})}
}

// ProtectedKeyStripMAC sends the key as a type 2 cipherstring with two parts: no MAC.
func ProtectedKeyStripMAC() Fault {
	return ProtectedKey(func(s string) string {
		if i := strings.LastIndex(s, "|"); i > 0 && strings.Count(s, "|") == 2 {
			return s[:i]
		}
		return s
	})
}

// ProtectedKeyWrongType sends the key with the cipherstring type 9.
func ProtectedKeyWrongType() Fault {
	return ProtectedKey(func(s string) string { return "9." + s[strings.Index(s, ".")+1:] })
}

// ProtectedKeyTruncated sends the key with half of its text.
func ProtectedKeyTruncated() Fault {
	return ProtectedKey(func(s string) string { return s[:len(s)/2] })
}

// ProtectedKeyEmpty sends an empty key.
func ProtectedKeyEmpty() Fault { return ProtectedKey(func(string) string { return "" }) }

// ProtectedKeyNotBase64 sends a type 2 cipherstring whose parts are not base64.
func ProtectedKeyNotBase64() Fault {
	return ProtectedKey(func(string) string { return "2.!!not base64!!|@@@@|####" })
}

// RefreshFails answers the refresh_token grant with 400 invalid_grant.
func RefreshFails() Fault {
	return Fault{Method: "POST", Path: pathToken, Match: isGrant("refresh_token", false), Apply: func(c *Call) {
		c.Send(rawResponse(http.StatusBadRequest, []byte(`{"error":"invalid_grant"}`)))
	}}
}

// RefreshNonJSON answers the refresh_token grant with 200 and a body that is not JSON.
func RefreshNonJSON() Fault {
	return Fault{Method: "POST", Path: pathToken, Match: isGrant("refresh_token", false), Apply: func(c *Call) {
		c.Send(&Response{Status: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: []byte("<html>not json</html>")})
	}}
}

// HTTPStatus answers with this status and an empty body.
func HTTPStatus(code int) Fault {
	return Fault{Apply: func(c *Call) { c.Send(&Response{Status: code, Header: http.Header{}}) }}
}

// Unauthorized answers 401.
func Unauthorized() Fault { return HTTPStatus(http.StatusUnauthorized) }

// TooManyRequests answers 429 with a Retry-After header in seconds.
func TooManyRequests(retryAfterSeconds int) Fault {
	return Fault{Apply: func(c *Call) {
		c.Send(&Response{Status: http.StatusTooManyRequests, Header: http.Header{"Retry-After": {strconv.Itoa(retryAfterSeconds)}}})
	}}
}

// ServerError answers 500.
func ServerError() Fault { return HTTPStatus(http.StatusInternalServerError) }

// ServiceUnavailable answers 503.
func ServiceUnavailable() Fault { return HTTPStatus(http.StatusServiceUnavailable) }

// Redirect answers with a redirect status and a Location. Use the 301, 302, 303, 307 and 308 statuses.
func Redirect(status int, location string) Fault {
	return Fault{Apply: func(c *Call) {
		c.Send(&Response{Status: status, Header: http.Header{"Location": {location}}})
	}}
}

func hijackResponse(c *Call, status int, header http.Header, declared int, body []byte) {
	hj, ok := c.W.(http.Hijacker)
	if !ok {
		if u, ok2 := c.W.(interface{ Unwrap() http.ResponseWriter }); ok2 {
			hj, ok = u.Unwrap().(http.Hijacker)
		}
	}
	if !ok {
		c.W.WriteHeader(http.StatusInternalServerError)
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	bw := bufio.NewWriter(conn)
	fmt.Fprintf(bw, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
	for k, v := range header {
		if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Transfer-Encoding") {
			continue
		}
		for _, x := range v {
			fmt.Fprintf(bw, "%s: %s\r\n", k, x)
		}
	}
	fmt.Fprintf(bw, "Content-Length: %d\r\nConnection: close\r\n\r\n", declared)
	bw.Write(body)
	bw.Flush()
	_ = rw
}

// CloseMidBody sends the headers and half of the body, then closes the connection.
func CloseMidBody() Fault {
	return Fault{Apply: func(c *Call) {
		r := c.Real()
		hijackResponse(c, r.Status, r.Header, len(r.Body), r.Body[:len(r.Body)/2])
	}}
}

// WrongContentLength sends the full body with a Content-Length that differs by delta bytes.
// With delta above 0 the client sees a short body. With delta below 0 it sees extra bytes.
func WrongContentLength(delta int) Fault {
	return Fault{Apply: func(c *Call) {
		r := c.Real()
		hijackResponse(c, r.Status, r.Header, len(r.Body)+delta, r.Body)
	}}
}

// NeverFinishBody sends the headers and half of the body, then waits until the client or the server stops.
func NeverFinishBody() Fault {
	return Fault{Apply: func(c *Call) {
		r := c.Real()
		h := c.W.Header()
		for k, v := range r.Header {
			h[k] = v
		}
		h.Set("Content-Length", strconv.Itoa(len(r.Body)))
		c.W.WriteHeader(r.Status)
		_, _ = c.W.Write(r.Body[:len(r.Body)/2])
		if f, ok := c.W.(http.Flusher); ok {
			f.Flush()
		}
		<-c.Done()
	}}
}

// SlowDrip sends the body in chunks of chunk bytes, with a pause between the chunks.
func SlowDrip(chunk int, pause time.Duration) Fault {
	return Fault{Apply: func(c *Call) {
		r := c.Real()
		h := c.W.Header()
		for k, v := range r.Header {
			h[k] = v
		}
		h.Set("Content-Length", strconv.Itoa(len(r.Body)))
		c.W.WriteHeader(r.Status)
		done := c.Done()
		for i := 0; i < len(r.Body); i += chunk {
			end := min(i+chunk, len(r.Body))
			if _, err := c.W.Write(r.Body[i:end]); err != nil {
				return
			}
			if f, ok := c.W.(http.Flusher); ok {
				f.Flush()
			}
			select {
			case <-done:
				return
			case <-time.After(pause):
			}
		}
	}}
}

// SyncMutate changes the sync document. The mutate function can change any part of it.
func SyncMutate(mutate func(doc map[string]any)) Fault {
	return Fault{Method: "GET", Path: pathSync, Apply: mutateJSON(mutate)}
}

func splitPath(p string) []string { return strings.Split(p, ".") }

// walkPath visits the parents of the last path part. The part "*" matches each element of a list.
func walkPath(v any, parts []string, fn func(parent obj, key string)) {
	if len(parts) == 0 {
		return
	}
	if parts[0] == "*" {
		if l, ok := v.([]any); ok {
			for _, e := range l {
				walkPath(e, parts[1:], fn)
			}
		}
		return
	}
	m, ok := v.(obj)
	if !ok {
		return
	}
	if len(parts) == 1 {
		fn(m, parts[0])
		return
	}
	walkPath(m[parts[0]], parts[1:], fn)
}

// SyncSet sets the value at a dotted path of the sync document, for example "ciphers.*.reprompt".
func SyncSet(path string, value any) Fault {
	return SyncMutate(func(doc map[string]any) {
		walkPath(doc, splitPath(path), func(m obj, k string) { m[k] = value })
	})
}

// SyncDelete removes the value at a dotted path, for example "ciphers.*.name" or "profile.key".
func SyncDelete(path string) Fault {
	return SyncMutate(func(doc map[string]any) {
		walkPath(doc, splitPath(path), func(m obj, k string) { delete(m, k) })
	})
}

// SyncStripMAC removes the MAC part of the cipherstrings at the dotted paths, for example "ciphers.*.name".
func SyncStripMAC(paths ...string) Fault {
	return SyncMutate(func(doc map[string]any) {
		for _, p := range paths {
			walkPath(doc, splitPath(p), func(m obj, k string) {
				if s, ok := m[k].(string); ok && strings.Count(s, "|") == 2 {
					m[k] = s[:strings.LastIndex(s, "|")]
				}
			})
		}
	})
}

// SyncUnknownCipherType gives each cipher an unknown type and removes its type data.
func SyncUnknownCipherType(t int) Fault {
	return SyncMutate(func(doc map[string]any) {
		walkPath(doc, splitPath("ciphers.*.type"), func(m obj, k string) {
			m[k] = t
			for _, f := range []string{"login", "card", "identity", "secureNote", "sshKey"} {
				m[f] = nil
			}
		})
	})
}

// SyncUnknownEnum sets an enum value that no client knows. Kinds: "uriMatch", "fieldType", "linkedId", "reprompt".
func SyncUnknownEnum(kind string, value int) Fault {
	return SyncMutate(func(doc map[string]any) {
		ciphers, _ := doc["ciphers"].([]any)
		for _, c := range ciphers {
			cm, _ := c.(obj)
			if cm == nil {
				continue
			}
			switch kind {
			case "reprompt":
				cm["reprompt"] = value
			case "uriMatch":
				if l, ok := cm["login"].(obj); ok {
					uri, _ := l["username"].(string)
					l["uris"] = []any{obj{"uri": uri, "match": value}}
				}
			case "fieldType", "linkedId":
				name, _ := cm["name"].(string)
				f := obj{"name": name, "value": name, "type": 0, "linkedId": nil}
				if kind == "fieldType" {
					f["type"] = value
				} else {
					f["type"], f["linkedId"] = 3, value
				}
				cm["fields"] = []any{f}
			}
		}
	})
}

// SyncDuplicateIDs gives every cipher the id of the first cipher and adds one more copy of it.
func SyncDuplicateIDs() Fault {
	return SyncMutate(func(doc map[string]any) {
		l, _ := doc["ciphers"].([]any)
		if len(l) == 0 {
			return
		}
		first, _ := l[0].(obj)
		for _, c := range l {
			if cm, ok := c.(obj); ok {
				cm["id"] = first["id"]
			}
		}
		doc["ciphers"] = append(l, deepCopy(first))
	})
}

// SyncWrongTypes gives fields the wrong JSON type: a number as name, a string as reprompt, an array as folder name.
func SyncWrongTypes() Fault {
	return SyncMutate(func(doc map[string]any) {
		walkPath(doc, splitPath("ciphers.*.name"), func(m obj, k string) { m[k] = 12345 })
		walkPath(doc, splitPath("ciphers.*.reprompt"), func(m obj, k string) { m[k] = "yes" })
		walkPath(doc, splitPath("ciphers.*.id"), func(m obj, k string) { m[k] = []any{1} })
		walkPath(doc, splitPath("folders.*.name"), func(m obj, k string) { m[k] = []any{"x"} })
		walkPath(doc, splitPath("profile.key"), func(m obj, k string) { m[k] = obj{"a": 1} })
	})
}

// SyncOrgKeyUndecryptable gives every organization an RSA key blob that the user private key cannot open.
func SyncOrgKeyUndecryptable() Fault {
	var once sync.Once
	var other *rsa.PrivateKey
	return SyncMutate(func(doc map[string]any) {
		once.Do(func() { other, _ = rsa.GenerateKey(rand.Reader, 2048) })
		cs, err := seed.EncryptRSA(&other.PublicKey, randomBytes(64))
		if err != nil {
			return
		}
		for _, p := range []string{"profile.organizations.*.key", "profile.organizationsNew.*.key"} {
			walkPath(doc, splitPath(p), func(m obj, k string) { m[k] = cs })
		}
	})
}

// SyncCipherEncryptedForOther re-encrypts all personal ciphers with the user key of another account.
// With a nil account it uses a random key.
func SyncCipherEncryptedForOther(other *Account) Fault {
	f := SyncMutate(nil)
	f.Apply = func(c *Call) {
		to, _ := seed.NewKey()
		if other != nil {
			to = other.userKey
		}
		var from seed.Key
		if a := c.srv.Account(c.Req.Account); a != nil {
			from = a.userKey
		}
		mutateJSON(func(doc obj) {
			l, _ := doc["ciphers"].([]any)
			for _, ci := range l {
				if cm, ok := ci.(obj); ok && cm["organizationId"] == nil {
					reencrypt(cm, from, to)
				}
			}
		})(c)
	}
	return f
}

func reencrypt(v any, from, to seed.Key) {
	switch x := v.(type) {
	case obj:
		for k, e := range x {
			if s, ok := e.(string); ok && cipherStringRe.MatchString(s) && strings.HasPrefix(s, "2.") {
				if pt, err := seed.DecryptBytes(from, s); err == nil {
					if cs, err := seed.EncryptBytes(to, pt); err == nil {
						x[k] = cs
					}
				}
				continue
			}
			reencrypt(e, from, to)
		}
	case []any:
		for _, e := range x {
			reencrypt(e, from, to)
		}
	}
}

// streamFault replaces the sync answer with prefix, a generated middle and suffix. The real document supplies the rest.
func streamSync(build func(doc obj) (prefix []byte, gen func(w io.Writer) error, suffix []byte), length bool) Fault {
	return Fault{Method: "GET", Path: pathSync, Apply: func(c *Call) {
		r := c.Real()
		var doc obj
		if json.Unmarshal(r.Body, &doc) != nil {
			c.Send(r)
			return
		}
		prefix, gen, suffix := build(doc)
		c.W.Header().Set("Content-Type", "application/json")
		c.W.WriteHeader(http.StatusOK)
		bw := bufio.NewWriterSize(c.W, 64<<10)
		_, _ = bw.Write(prefix)
		if err := gen(bw); err == nil {
			_, _ = bw.Write(suffix)
		}
		_ = bw.Flush()
	}}
}

func restOfDoc(doc obj, drop string) []byte {
	delete(doc, drop)
	b, _ := json.Marshal(doc)
	if len(b) <= 2 {
		return []byte("}")
	}
	return append([]byte(","), b[1:]...)
}

// SyncManyCiphers answers n ciphers, built from copies of the first real cipher with new ids.
// The body is streamed.
func SyncManyCiphers(n int) Fault {
	return streamSync(func(doc obj) ([]byte, func(io.Writer) error, []byte) {
		var tpl obj
		if l, _ := doc["ciphers"].([]any); len(l) > 0 {
			tpl, _ = l[0].(obj)
		}
		if tpl == nil {
			tpl = blankCipher("", timestamp(time.Now()))
			tpl["name"] = "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
			tpl["login"] = obj{"username": nil, "password": nil, "totp": nil, "uris": []any{}, "uri": nil}
		}
		rest := restOfDoc(doc, "ciphers")
		gen := func(w io.Writer) error {
			for i := range n {
				cp := deepCopy(tpl).(obj)
				cp["id"] = fmt.Sprintf("%08x-0000-4000-8000-%012x", i, i)
				b, _ := json.Marshal(cp)
				if i > 0 {
					if _, err := w.Write([]byte{','}); err != nil {
						return err
					}
				}
				if _, err := w.Write(b); err != nil {
					return err
				}
			}
			return nil
		}
		return []byte(`{"ciphers":[`), gen, append([]byte("]"), rest...)
	}, false)
}

// SyncHugeBody streams a valid sync document that has a padding field of size bytes, without a Content-Length.
func SyncHugeBody(size int64) Fault {
	return streamSync(func(doc obj) ([]byte, func(io.Writer) error, []byte) {
		rest := restOfDoc(doc, "padding")
		gen := func(w io.Writer) error {
			chunk := bytes.Repeat([]byte("A"), 32<<10)
			for left := size; left > 0; left -= int64(len(chunk)) {
				n := min(int64(len(chunk)), left)
				if _, err := w.Write(chunk[:n]); err != nil {
					return err
				}
			}
			return nil
		}
		return []byte(`{"padding":"`), gen, append([]byte(`"`), rest...)
	}, false)
}

// SyncDeepNesting adds a field with arrays nested to this depth.
func SyncDeepNesting(depth int) Fault {
	return streamSync(func(doc obj) ([]byte, func(io.Writer) error, []byte) {
		rest := restOfDoc(doc, "deep")
		gen := func(w io.Writer) error {
			_, err := io.WriteString(w, strings.Repeat("[", depth)+strings.Repeat("]", depth))
			return err
		}
		return []byte(`{"deep":`), gen, rest
	}, false)
}

// SyncInvalidUTF8 puts invalid UTF-8 bytes inside the JSON string of the first cipher name.
func SyncInvalidUTF8() Fault {
	return Fault{Method: "GET", Path: pathSync, Apply: func(c *Call) {
		r := c.Real()
		body := bytes.Replace(r.Body, []byte(`"name":"2.`), []byte("\"name\":\"2.\xff\xfe"), 1)
		h := r.Header.Clone()
		h.Del("Content-Length")
		c.Send(&Response{Status: r.Status, Header: h, Body: body})
	}}
}
