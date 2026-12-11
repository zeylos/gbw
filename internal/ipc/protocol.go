// Package ipc implements the wire protocol, the hardened socket server, and
// the client that the gbw CLI and the gbw agent use to talk to each other.
package ipc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// Size and count limits of the protocol.
const (
	MaxRequestLine  = 1 << 20
	MaxResponseLine = 16 << 20
	MaxEnvEntries   = 32
	MaxValueLen     = 4096
)

// EnvironmentVariables is the whitelist of variables that a request can carry.
var EnvironmentVariables = []string{
	"TERM", "DISPLAY", "XAUTHORITY", "XMODIFIERS", "WAYLAND_DISPLAY",
	"XDG_SESSION_TYPE", "QT_QPA_PLATFORM", "GTK_IM_MODULE",
	"DBUS_SESSION_BUS_ADDRESS", "QT_IM_MODULE", "PINENTRY_USER_DATA",
	"PINENTRY_GEOM_HINT", LocaleKey,
}

// LocaleKey is the environment entry that carries the LC_CTYPE locale name of the client. It is not a variable
// of the client: the client computes it from LC_ALL, LC_CTYPE and LANG. An agent of an older version ignores it.
const LocaleKey = "GBW_LC_CTYPE"

func envAllowed(key string) bool {
	for _, k := range EnvironmentVariables {
		if k == key {
			return true
		}
	}
	return false
}

// ActionType is the value of the "type" field of a request.
type ActionType string

// Action types. The wire name is the string value.
const (
	ActionLogin          ActionType = "login"
	ActionRegister       ActionType = "register"
	ActionUnlock         ActionType = "unlock"
	ActionCheckLock      ActionType = "check_lock"
	ActionLock           ActionType = "lock"
	ActionSync           ActionType = "sync"
	ActionDecrypt        ActionType = "decrypt"
	ActionEncrypt        ActionType = "encrypt"
	ActionClipboardStore ActionType = "clipboard_store"
	ActionQuit           ActionType = "quit"
	ActionVersion        ActionType = "version"
	ActionStatus         ActionType = "status"
	ActionClipboardClear ActionType = "clipboard_clear"
)

// RepromptRequiredText is the error text of a decrypt with NoPrompt that needs the master password.
const RepromptRequiredText = "the master password is required for this entry"

// RepromptRequiredKeyText is the same error in passkey mode: the entry needs the security key and its PIN.
const RepromptRequiredKeyText = "the security key is required for this entry"

// Action is a request action. Only the fields that belong to Type are sent.
// An empty optional field is absent on the wire.
type Action struct {
	Type         ActionType
	Cipherstring string // decrypt, required
	EntryKey     string // decrypt, optional
	OrgID        string // decrypt and encrypt, optional
	EntryID      string // decrypt (hint) and encrypt (selects the item key of the entry), optional
	// NoPrompt makes a decrypt fail with RepromptRequiredText when the agent would ask for the master password.
	NoPrompt  bool   // decrypt, optional
	Plaintext string // encrypt, required
	Text      string // clipboard_store, required
}

// Request is one request line.
type Request struct {
	TTY    string
	Env    map[string]string
	Action Action
}

type wireRequest struct {
	TTY          *string           `json:"tty,omitempty"`
	Environment  map[string]string `json:"environment,omitempty"`
	Type         *string           `json:"type"`
	Cipherstring *string           `json:"cipherstring,omitempty"`
	EntryKey     *string           `json:"entry_key,omitempty"`
	OrgID        *string           `json:"org_id,omitempty"`
	EntryID      *string           `json:"entry_id,omitempty"`
	NoPrompt     *bool             `json:"no_prompt,omitempty"`
	Plaintext    *string           `json:"plaintext,omitempty"`
	Text         *string           `json:"text,omitempty"`
}

type fieldSpec struct {
	required []string
	optional []string
}

var actionFields = map[ActionType]fieldSpec{
	ActionLogin:          {},
	ActionRegister:       {},
	ActionUnlock:         {},
	ActionCheckLock:      {},
	ActionLock:           {},
	ActionSync:           {},
	ActionDecrypt:        {required: []string{"cipherstring"}, optional: []string{"entry_key", "org_id", "entry_id", "no_prompt"}},
	ActionEncrypt:        {required: []string{"plaintext"}, optional: []string{"org_id", "entry_id"}},
	ActionClipboardStore: {required: []string{"text"}},
	ActionQuit:           {},
	ActionVersion:        {},
	ActionStatus:         {},
	ActionClipboardClear: {},
}

// DecodeError describes a rejected request or response. Its text is fixed
// and never contains data from the rejected line.
type DecodeError struct{ Reason string }

func (e *DecodeError) Error() string { return "invalid message: " + e.Reason }

func bad(reason string) error { return &DecodeError{Reason: reason} }

func decodeStrict(line []byte, v any) error {
	if !utf8.Valid(line) {
		return bad("invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		switch {
		case errors.Is(err, io.EOF):
			return bad("empty line")
		case strings.HasPrefix(err.Error(), "json: unknown field"):
			return bad("unknown field")
		}
		var te *json.UnmarshalTypeError
		if errors.As(err, &te) {
			return bad("wrong field type")
		}
		return bad("malformed JSON")
	}
	if _, err := dec.Token(); err != io.EOF {
		return bad("data after the JSON object")
	}
	return nil
}

func hasField(w *wireRequest, name string) bool {
	switch name {
	case "cipherstring":
		return w.Cipherstring != nil
	case "entry_key":
		return w.EntryKey != nil
	case "org_id":
		return w.OrgID != nil
	case "entry_id":
		return w.EntryID != nil
	case "no_prompt":
		return w.NoPrompt != nil
	case "plaintext":
		return w.Plaintext != nil
	case "text":
		return w.Text != nil
	}
	return false
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// DecodeRequest parses and validates one request line without the newline.
func DecodeRequest(line []byte) (Request, error) {
	var w wireRequest
	if err := decodeStrict(line, &w); err != nil {
		return Request{}, err
	}
	if w.Type == nil || *w.Type == "" {
		return Request{}, bad("missing type")
	}
	t := ActionType(*w.Type)
	spec, ok := actionFields[t]
	if !ok {
		return Request{}, bad("unknown type")
	}
	allowed := map[string]bool{}
	for _, f := range spec.required {
		allowed[f] = true
		if !hasField(&w, f) {
			return Request{}, bad("missing field")
		}
	}
	for _, f := range spec.optional {
		allowed[f] = true
	}
	for _, f := range []string{"cipherstring", "entry_key", "org_id", "entry_id", "no_prompt", "plaintext", "text"} {
		if hasField(&w, f) && !allowed[f] {
			return Request{}, bad("field not allowed for this type")
		}
	}
	req := Request{
		TTY: str(w.TTY),
		Action: Action{
			Type: t, Cipherstring: str(w.Cipherstring), EntryKey: str(w.EntryKey),
			OrgID: str(w.OrgID), EntryID: str(w.EntryID), Plaintext: str(w.Plaintext),
			Text: str(w.Text), NoPrompt: w.NoPrompt != nil && *w.NoPrompt,
		},
	}
	if len(req.TTY) > MaxValueLen || strings.ContainsRune(req.TTY, 0) {
		return Request{}, bad("invalid tty")
	}
	if len(w.Environment) > MaxEnvEntries {
		return Request{}, bad("too many environment entries")
	}
	for k, v := range w.Environment {
		if strings.ContainsRune(k, 0) || strings.ContainsRune(v, 0) {
			return Request{}, bad("NUL byte in environment")
		}
		if len(v) > MaxValueLen {
			return Request{}, bad("environment value too long")
		}
		if envAllowed(k) {
			if req.Env == nil {
				req.Env = map[string]string{}
			}
			req.Env[k] = v
		}
	}
	return req, nil
}

// EncodeRequest returns the request as one JSON object without a newline.
func EncodeRequest(r Request) ([]byte, error) {
	w := wireRequest{Environment: r.Env}
	if r.TTY != "" {
		w.TTY = &r.TTY
	}
	t := string(r.Action.Type)
	w.Type = &t
	spec := actionFields[r.Action.Type]
	set := func(name string, val *string, dst **string) {
		for _, f := range spec.required {
			if f == name {
				*dst = val
				return
			}
		}
		for _, f := range spec.optional {
			if f == name && *val != "" {
				*dst = val
				return
			}
		}
	}
	a := r.Action
	set("cipherstring", &a.Cipherstring, &w.Cipherstring)
	set("entry_key", &a.EntryKey, &w.EntryKey)
	set("org_id", &a.OrgID, &w.OrgID)
	set("entry_id", &a.EntryID, &w.EntryID)
	if a.NoPrompt && r.Action.Type == ActionDecrypt {
		w.NoPrompt = &a.NoPrompt
	}
	set("plaintext", &a.Plaintext, &w.Plaintext)
	set("text", &a.Text, &w.Text)
	return json.Marshal(&w)
}

// ResponseType is the value of the "type" field of a response.
type ResponseType string

// Response types.
const (
	RespAck     ResponseType = "ack"
	RespError   ResponseType = "error"
	RespDecrypt ResponseType = "decrypt"
	RespEncrypt ResponseType = "encrypt"
	RespVersion ResponseType = "version"
	RespStatus  ResponseType = "status"
	// RespSSOURL is an interim response: the agent sends it before the final response of the same request, so
	// the client can show the SSO URL. A request has at most MaxInterimFrames of them.
	RespSSOURL ResponseType = "sso_url"
)

// MaxInterimFrames and MaxURLLen limit the interim responses of one request.
const (
	MaxInterimFrames = 4
	MaxURLLen        = 8192
)

// SSOURLResponse returns the interim response that carries the SSO URL.
func SSOURLResponse(url string) Response { return Response{Type: RespSSOURL, URL: url} }

// Interim tells whether the response is an interim response: another response of the same request follows.
func (r Response) Interim() bool { return r.Type == RespSSOURL }

// StatusInfo is the answer to the status action. LastSync is a Unix time in
// seconds; 0 means that the agent never synced.
type StatusInfo struct {
	Profile  string `json:"profile"`
	Locked   bool   `json:"locked"`
	LoggedIn bool   `json:"logged_in"`
	LastSync int64  `json:"last_sync"`
	// Untrusted is true when the vault is unlocked and no sync verified the local cache: Offline or Unverified (see docs/SECURITY.md).
	Untrusted bool `json:"untrusted,omitempty"`
	// Offline is true when the cache MAC is valid but no sync succeeded yet: reads work, writes are refused.
	Offline bool `json:"offline,omitempty"`
	// Unverified is true when the cache MAC is absent or wrong and no sync succeeded: no decrypt works.
	Unverified bool `json:"unverified,omitempty"`
}

// Response is one response line. Only the fields of Type are sent.
type Response struct {
	Type      ResponseType
	Error     string
	Plaintext string
	// PlaintextBytes carries the plaintext of a decrypt response as bytes. It wins over Plaintext. The server wipes it
	// after it wrote the response: the sender must not use it again.
	PlaintextBytes []byte
	Cipherstring   string
	Version        string
	Status         StatusInfo
	// URL is the SSO URL of an interim sso_url response. It holds the login state: never log it.
	URL string
}

type wireResponse struct {
	Type         string      `json:"type"`
	Error        *string     `json:"error,omitempty"`
	Plaintext    *string     `json:"plaintext,omitempty"`
	Cipherstring *string     `json:"cipherstring,omitempty"`
	Version      *string     `json:"version,omitempty"`
	Status       *StatusInfo `json:"status,omitempty"`
	URL          *string     `json:"url,omitempty"`
}

// DecryptResponse returns a decrypt response that owns pt. The server wipes pt after the write.
func DecryptResponse(pt []byte) Response {
	if pt == nil {
		pt = []byte{}
	}
	return Response{Type: RespDecrypt, PlaintextBytes: pt}
}

// Ack returns the empty success response.
func Ack() Response { return Response{Type: RespAck} }

// ErrorResponse returns an error response with the given text.
func ErrorResponse(msg string) Response { return Response{Type: RespError, Error: msg} }

// Errorf formats an error response.
func Errorf(format string, a ...any) Response {
	return ErrorResponse(fmt.Sprintf(format, a...))
}

// Err returns the remote error of an error response, else nil.
func (r Response) Err() error {
	if r.Type == RespError {
		return &RemoteError{Message: r.Error}
	}
	return nil
}

// RemoteError is an error that the peer reported.
type RemoteError struct{ Message string }

func (e *RemoteError) Error() string { return e.Message }

// EncodeResponse returns the response as one JSON object without a newline.
func EncodeResponse(r Response) ([]byte, error) {
	if r.Type == RespDecrypt {
		return encodeDecrypt(r), nil
	}
	w := wireResponse{Type: string(r.Type)}
	switch r.Type {
	case RespError:
		w.Error = &r.Error
	case RespEncrypt:
		w.Cipherstring = &r.Cipherstring
	case RespVersion:
		w.Version = &r.Version
	case RespStatus:
		w.Status = &r.Status
	case RespSSOURL:
		w.URL = &r.URL
	}
	return json.Marshal(&w)
}

// DecodeResponse parses and validates one response line without the newline.
func DecodeResponse(line []byte) (Response, error) {
	var w wireResponse
	if err := decodeStrict(line, &w); err != nil {
		return Response{}, err
	}
	t := ResponseType(w.Type)
	need := func(ok bool) (Response, error) {
		if !ok {
			return Response{}, bad("missing field")
		}
		return Response{Type: t, Error: str(w.Error), Plaintext: str(w.Plaintext),
			Cipherstring: str(w.Cipherstring), Version: str(w.Version)}, nil
	}
	only := func(n int) bool {
		c := 0
		for _, p := range []*string{w.Error, w.Plaintext, w.Cipherstring, w.Version, w.URL} {
			if p != nil {
				c++
			}
		}
		if w.Status != nil {
			c++
		}
		return c == n
	}
	switch t {
	case RespAck:
		if !only(0) {
			return Response{}, bad("field not allowed for this type")
		}
		return Response{Type: t}, nil
	case RespError:
		if !only(1) {
			return Response{}, bad("missing field")
		}
		return need(w.Error != nil)
	case RespDecrypt:
		if !only(1) {
			return Response{}, bad("missing field")
		}
		return need(w.Plaintext != nil)
	case RespEncrypt:
		if !only(1) {
			return Response{}, bad("missing field")
		}
		return need(w.Cipherstring != nil)
	case RespVersion:
		if !only(1) {
			return Response{}, bad("missing field")
		}
		return need(w.Version != nil)
	case RespStatus:
		if !only(1) || w.Status == nil {
			return Response{}, bad("missing field")
		}
		return Response{Type: t, Status: *w.Status}, nil
	case RespSSOURL:
		if !only(1) || w.URL == nil {
			return Response{}, bad("missing field")
		}
		if len(*w.URL) > MaxURLLen || strings.ContainsAny(*w.URL, "\x00\r\n") {
			return Response{}, bad("invalid url")
		}
		return Response{Type: t, URL: *w.URL}, nil
	case "":
		return Response{}, bad("missing type")
	}
	return Response{}, bad("unknown type")
}

const decryptPrefix = `{"type":"decrypt","plaintext":"`

// encodeDecrypt writes a decrypt response into one buffer of the exact size. json.Marshal would copy the plaintext
// into a pooled buffer that stays in the heap and grows by copies; here the only copy is the returned slice, which
// the caller wipes.
func encodeDecrypt(r Response) []byte {
	var out []byte
	if r.PlaintextBytes != nil {
		out = make([]byte, 0, len(decryptPrefix)+jsonLen(r.PlaintextBytes)+2)
		out = append(out, decryptPrefix...)
		out = appendJSON(out, r.PlaintextBytes)
	} else {
		out = make([]byte, 0, len(decryptPrefix)+jsonLen(r.Plaintext)+2)
		out = append(out, decryptPrefix...)
		out = appendJSON(out, r.Plaintext)
	}
	return append(out, '"', '}')
}

const hexDigits = "0123456789abcdef"

type unit uint8

const (
	unitCopy  unit = iota // copy the input bytes
	unitShort             // two-byte escape of one byte
	unitHex               // \u00XX escape of one byte
	unitBad               // invalid UTF-8 byte: \ufffd
	unitSep               // U+2028 or U+2029: \u202X
)

func decodeAt[T string | []byte](s T, i int) (rune, int) {
	switch v := any(s).(type) {
	case string:
		return utf8.DecodeRuneInString(v[i:])
	case []byte:
		return utf8.DecodeRune(v[i:])
	}
	return utf8.RuneError, 1
}

// classify returns how to encode the input at i, and how many input bytes it uses.
func classify[T string | []byte](s T, i int) (unit, int) {
	c := s[i]
	switch {
	case c == '"' || c == '\\' || c == '\n' || c == '\r' || c == '\t':
		return unitShort, 1
	case c < 0x20 || c == '<' || c == '>' || c == '&':
		return unitHex, 1
	case c < utf8.RuneSelf:
		return unitCopy, 1
	}
	r, n := decodeAt(s, i)
	switch {
	case r == utf8.RuneError && n == 1:
		return unitBad, 1
	case r == '\u2028' || r == '\u2029':
		return unitSep, n
	}
	return unitCopy, n
}

func jsonLen[T string | []byte](s T) int {
	total := 0
	for i := 0; i < len(s); {
		u, w := classify(s, i)
		switch u {
		case unitCopy:
			total += w
		case unitShort:
			total += 2
		default:
			total += 6
		}
		i += w
	}
	return total
}

func appendJSON[T string | []byte](dst []byte, s T) []byte {
	for i := 0; i < len(s); {
		u, w := classify(s, i)
		switch u {
		case unitCopy:
			dst = append(dst, s[i:i+w]...)
		case unitShort:
			dst = append(dst, '\\')
			switch s[i] {
			case '\n':
				dst = append(dst, 'n')
			case '\r':
				dst = append(dst, 'r')
			case '\t':
				dst = append(dst, 't')
			default:
				dst = append(dst, s[i])
			}
		case unitHex:
			dst = append(dst, '\\', 'u', '0', '0', hexDigits[s[i]>>4], hexDigits[s[i]&15])
		case unitBad:
			dst = append(dst, `\ufffd`...)
		case unitSep:
			dst = append(dst, `\u202`...)
			dst = append(dst, hexDigits[0x8+(s[i+2]&1)])
		}
		i += w
	}
	return dst
}
