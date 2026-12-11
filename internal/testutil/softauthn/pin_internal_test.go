package softauthn

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/zeylos/gbw/internal/ctaphid"
)

const testRP = "vault.example.com"

func channel(t *testing.T, k *Key) *ctaphid.Channel {
	t.Helper()
	h, err := k.Open()
	if err != nil {
		t.Fatal(err)
	}
	ch, err := ctaphid.Open(context.Background(), h)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ch.Close() })
	return ch
}

func testCtx(t *testing.T) context.Context {
	t.Helper()
	c, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return c
}

func wantStatus(t *testing.T, err error, code byte) {
	t.Helper()
	var se *StatusError
	if !errors.As(err, &se) || se.Code != code {
		t.Fatalf("want status 0x%02x, got %v", code, err)
	}
}

func pinKey(cfg Config) *Key {
	cfg.PIN = "123456"
	cfg.HMACSecret = true
	cfg.ResidentKey = true
	cfg.PinUvAuthToken = true
	cfg.Versions = []string{"FIDO_2_0", "FIDO_2_1"}
	if len(cfg.PINProtocols) == 0 {
		cfg.PINProtocols = []int{2, 1}
	}
	return New(cfg)
}

func register(t *testing.T, ch CBORer, protocol int, userName string) RegisterPasskeyResult {
	t.Helper()
	res, err := RegisterPasskey(testCtx(t), ch, RegisterPasskeyRequest{RPID: testRP, RPName: "Vault", UserID: []byte(userName),
		UserName: userName, DisplayName: "Display " + userName, Algs: []int{ES256, RS256}, ClientDataJSON: []byte("{}"),
		PIN: "123456", PINProtocol: protocol, PRFInput: []byte("passwordless-login")})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestGetInfoFields(t *testing.T) {
	k := pinKey(Config{PINProtocols: []int{2, 1}, AlwaysUv: true, ForcePINChange: true})
	raw, err := call(testCtx(t), channel(t, k), 0x04, nil)
	if err != nil {
		t.Fatal(err)
	}
	var m map[int]cbor.RawMessage
	if err := cbor.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	var exts []string
	var protos []int
	var opts map[string]bool
	var force bool
	for key, dst := range map[int]any{2: &exts, 6: &protos, 4: &opts, 0x0C: &force} {
		if err := cbor.Unmarshal(m[key], dst); err != nil {
			t.Fatalf("key %d: %v", key, err)
		}
	}
	if len(exts) != 1 || exts[0] != "hmac-secret" || len(protos) != 2 || protos[0] != 2 || !force {
		t.Fatalf("%v %v %v", exts, protos, force)
	}
	for _, name := range []string{"clientPin", "rk", "pinUvAuthToken", "alwaysUv"} {
		if !opts[name] {
			t.Errorf("option %s is not true", name)
		}
	}
}

func TestGetInfoDefaultsStayCTAP20(t *testing.T) {
	raw, err := call(testCtx(t), channel(t, New(Config{})), 0x04, nil)
	if err != nil {
		t.Fatal(err)
	}
	var m map[int]cbor.RawMessage
	if err := cbor.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, key := range []int{2, 6, 0x0C} {
		if _, found := m[key]; found {
			t.Errorf("key %d must be absent", key)
		}
	}
}

func TestPasskeyRoundTripBothProtocols(t *testing.T) {
	for _, protocol := range []int{1, 2} {
		k := pinKey(Config{PINProtocols: []int{1, 2}})
		ch := channel(t, k)
		res := register(t, ch, protocol, "alice")
		c := k.Credentials()[0]
		if !c.Resident || !c.HMACSecret || string(c.User.ID) != "alice" {
			t.Fatalf("protocol %d: %+v", protocol, c)
		}
		want := c.HMACOutput(true, PRFSalt([]byte("passwordless-login")))
		if !bytes.Equal(res.PRFOutput, want) {
			t.Fatalf("protocol %d: PRF output %x, want %x", protocol, res.PRFOutput, want)
		}
		a, err := AssertPasskey(testCtx(t), ch, PasskeyAssertionRequest{RPID: testRP, ClientDataJSON: []byte("x"),
			PIN: "123456", PINProtocol: protocol, PRFInput: []byte("passwordless-login")})
		if err != nil {
			t.Fatal(err)
		}
		if !a.UV || string(a.UserID) != "alice" || a.UserName != "alice" || !bytes.Equal(a.PRFOutput, want) {
			t.Fatalf("protocol %d: %+v", protocol, a)
		}
		h := sha256.Sum256([]byte("x"))
		if err := c.Verify(append(append([]byte(nil), a.AuthData...), h[:]...), a.Signature); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSecretWithoutUVDiffers(t *testing.T) {
	k := pinKey(Config{})
	ch := channel(t, k)
	withUV := register(t, ch, 0, "alice").PRFOutput
	a, err := AssertPasskey(testCtx(t), ch, PasskeyAssertionRequest{RPID: testRP, ClientDataJSON: []byte("x"),
		AllowList: [][]byte{k.Credentials()[0].ID}, PRFInput: []byte("passwordless-login")})
	if err != nil {
		t.Fatal(err)
	}
	if a.UV || bytes.Equal(a.PRFOutput, withUV) {
		t.Fatal("an assertion without a token must not set UV and must use the other secret")
	}
	if !bytes.Equal(a.PRFOutput, k.Credentials()[0].HMACOutput(false, PRFSalt([]byte("passwordless-login")))) {
		t.Fatal("wrong secret without UV")
	}
	if a.UserName != "" || len(a.UserID) != 0 {
		t.Fatal("an assertion with an allow list returns no user")
	}
}

func TestRetryCounterAndPowerCycle(t *testing.T) {
	k := pinKey(Config{PINProtocols: []int{2}, Versions: []string{"FIDO_2_1"}})
	ch := channel(t, k)
	register(t, ch, 0, "alice")
	bad := PasskeyAssertionRequest{RPID: testRP, ClientDataJSON: []byte("x"), PIN: "000000"}
	for i, want := range []byte{StatusPINInvalid, StatusPINInvalid, StatusPINAuthBlocked} {
		_, err := AssertPasskey(testCtx(t), ch, bad)
		wantStatus(t, err, want)
		if k.PINRetries() != 7-i {
			t.Fatalf("retries %d after %d failures", k.PINRetries(), i+1)
		}
	}
	if !k.PowerCycleRequired() {
		t.Fatal("power cycle state")
	}
	good := bad
	good.PIN = "123456"
	_, err := AssertPasskey(testCtx(t), ch, good)
	wantStatus(t, err, StatusPINAuthBlocked)
	if k.PINRetries() != 5 {
		t.Fatal("a blocked key must not count an attempt")
	}
	k.Reconnect()
	if _, err := AssertPasskey(testCtx(t), ch, good); err != nil {
		t.Fatal(err)
	}
	if k.PINRetries() != 8 {
		t.Fatalf("a correct PIN must reset the counter, got %d", k.PINRetries())
	}
}

func TestPINBlocksAtZero(t *testing.T) {
	k := pinKey(Config{})
	ch := channel(t, k)
	register(t, ch, 0, "alice")
	bad := PasskeyAssertionRequest{RPID: testRP, ClientDataJSON: []byte("x"), PIN: "000000"}
	var last error
	for i := 0; i < 8; i++ {
		_, last = AssertPasskey(testCtx(t), ch, bad)
		if k.PowerCycleRequired() {
			k.Reconnect()
		}
	}
	wantStatus(t, last, StatusPINBlocked)
	bad.PIN = "123456"
	_, err := AssertPasskey(testCtx(t), ch, bad)
	wantStatus(t, err, StatusPINBlocked)
	if k.PINRetries() != 0 {
		t.Fatal("retries")
	}
}

func TestGetPINRetriesAnswer(t *testing.T) {
	k := pinKey(Config{})
	raw, err := call(testCtx(t), channel(t, k), cmdClientPIN, clientPINReq{Protocol: 1, Sub: SubGetPINRetries})
	if err != nil {
		t.Fatal(err)
	}
	var m map[int]any
	if err := cbor.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m[3] != uint64(8) || m[4] != false {
		t.Fatalf("%v", m)
	}
	if got := k.RequestsOf("clientPIN"); got != 1 {
		t.Fatalf("%d clientPIN requests", got)
	}
}

func TestVersion20KeyHasNoPermissionSubcommand(t *testing.T) {
	k := New(Config{PIN: "123456", HMACSecret: true, ResidentKey: true})
	ch := channel(t, k)
	_, err := call(testCtx(t), ch, cmdClientPIN, clientPINReq{Protocol: 1, Sub: SubGetTokenWithPerms})
	wantStatus(t, err, StatusInvalidSubcommand)
	register(t, ch, 0, "alice")
	var perms int
	for _, sub := range k.ClientPINSubcommands() {
		if sub == SubGetTokenWithPerms {
			perms++
		}
	}
	if perms != 1 {
		t.Fatal("the helper must use subcommand 0x05 on this key")
	}
}

func TestNoPINSet(t *testing.T) {
	k := New(Config{PINSupported: true, PinUvAuthToken: true})
	raw, err := call(testCtx(t), channel(t, k), 0x04, nil)
	if err != nil {
		t.Fatal(err)
	}
	var w struct {
		Options map[string]bool `cbor:"4,keyasint"`
	}
	if err := cbor.Unmarshal(raw, &w); err != nil {
		t.Fatal(err)
	}
	if v, found := w.Options["clientPin"]; !found || v {
		t.Fatal("clientPin must be false")
	}
	_, err = AssertPasskey(testCtx(t), channel(t, k), PasskeyAssertionRequest{RPID: testRP, ClientDataJSON: []byte("x"), PIN: "1234"})
	wantStatus(t, err, StatusPINNotSet)
}

func rawAssertion(t *testing.T, ch CBORer, req map[int]any) error {
	t.Helper()
	_, err := call(testCtx(t), ch, 0x02, req)
	return err
}

func TestTokenRules(t *testing.T) {
	k := pinKey(Config{})
	ch := channel(t, k)
	cdh := sha256.Sum256([]byte("x"))
	register(t, ch, 0, "alice")
	other := k.AddResidentCredential("other.example", ES256, User{ID: []byte("o")}, false)
	getToken := func(rp string) (*pinSession, []byte) {
		s, err := newPINSession(testCtx(t), ch, 2)
		if err != nil {
			t.Fatal(err)
		}
		tok, err := s.token(testCtx(t), "123456", PermGetAssertion, rp)
		if err != nil {
			t.Fatal(err)
		}
		return s, tok
	}
	s, tok := getToken(testRP)
	req := map[int]any{1: testRP, 2: cdh[:], 6: s.proto.authenticate(tok, cdh[:]), 7: 2}
	if err := rawAssertion(t, ch, req); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, rawAssertion(t, ch, req), StatusPINAuthInvalid)

	s, tok = getToken(testRP)
	wrongRP := map[int]any{1: "other.example", 2: cdh[:], 6: s.proto.authenticate(tok, cdh[:]), 7: 2, 3: []credDesc{{Type: "public-key", ID: other.ID}}}
	wantStatus(t, rawAssertion(t, ch, wrongRP), StatusPINAuthInvalid)

	s, tok = getToken(testRP)
	k.Reconnect()
	wantStatus(t, rawAssertion(t, ch, map[int]any{1: testRP, 2: cdh[:], 6: s.proto.authenticate(tok, cdh[:]), 7: 2}), StatusPINAuthInvalid)

	s, tok = getToken(testRP)
	wantStatus(t, rawAssertion(t, ch, map[int]any{1: testRP, 2: cdh[:], 6: s.proto.authenticate(tok, cdh[:]), 7: 1}), StatusPINAuthInvalid)
	wantStatus(t, rawAssertion(t, ch, map[int]any{1: testRP, 2: cdh[:], 6: s.proto.authenticate(tok, cdh[:])}), StatusMissingParameter)
}

func TestPermissionsAreChecked(t *testing.T) {
	k := pinKey(Config{Algorithms: []int{ES256}})
	ch := channel(t, k)
	s, err := newPINSession(testCtx(t), ch, 2)
	if err != nil {
		t.Fatal(err)
	}
	enc, _ := s.proto.encrypt(s.shared, pinHash("123456"))
	ask := func(perms uint, rp string) error {
		_, err := call(testCtx(t), ch, cmdClientPIN, clientPINReq{Protocol: 2, Sub: SubGetTokenWithPerms,
			KeyAgreement: marshalECDHKey(s.priv.PublicKey()), PINHashEnc: enc, Permissions: perms, RPID: rp})
		return err
	}
	wantStatus(t, ask(0, testRP), StatusInvalidParameter)
	wantStatus(t, ask(PermGetAssertion, ""), StatusMissingParameter)
	wantStatus(t, ask(0x04, testRP), StatusUnauthorizedPerm)
	if err := ask(PermGetAssertion, testRP); err != nil {
		t.Fatal(err)
	}
	cdh := sha256.Sum256([]byte("x"))
	tok, _ := s.token(testCtx(t), "123456", PermGetAssertion, testRP)
	wantStatus(t, func() error {
		_, err := call(testCtx(t), ch, 0x01, map[int]any{1: cdh[:], 2: map[string]any{"id": testRP}, 3: map[string]any{"id": []byte{1}},
			4: []map[string]any{{"type": "public-key", "alg": ES256}}, 8: s.proto.authenticate(tok, cdh[:]), 9: 2})
		return err
	}(), StatusPINAuthInvalid)
}

func TestAlwaysUvNeedsToken(t *testing.T) {
	k := pinKey(Config{AlwaysUv: true})
	ch := channel(t, k)
	register(t, ch, 0, "alice")
	_, err := AssertPasskey(testCtx(t), ch, PasskeyAssertionRequest{RPID: testRP, ClientDataJSON: []byte("x")})
	wantStatus(t, err, StatusPINRequired)
	if _, err := AssertPasskey(testCtx(t), ch, PasskeyAssertionRequest{RPID: testRP, ClientDataJSON: []byte("x"), PIN: "123456"}); err != nil {
		t.Fatal(err)
	}
}

func TestMakeCredentialNeedsTokenWhenPINIsSet(t *testing.T) {
	k := pinKey(Config{Algorithms: []int{ES256}})
	_, err := call(testCtx(t), channel(t, k), 0x01, map[int]any{1: make([]byte, 32), 2: map[string]any{"id": testRP}, 3: map[string]any{"id": []byte{1}},
		4: []map[string]any{{"type": "public-key", "alg": ES256}}})
	wantStatus(t, err, StatusPINRequired)
}

func TestMakeCredentialRKNeedsSupport(t *testing.T) {
	k := New(Config{Algorithms: []int{ES256}})
	_, err := call(testCtx(t), channel(t, k), 0x01, map[int]any{1: make([]byte, 32), 2: map[string]any{"id": testRP}, 3: map[string]any{"id": []byte{1}},
		4: []map[string]any{{"type": "public-key", "alg": ES256}}, 7: map[string]bool{"rk": true}})
	wantStatus(t, err, StatusUnsupportedOption)
}

func TestHMACSecretRules(t *testing.T) {
	k := pinKey(Config{})
	ch := channel(t, k)
	res := register(t, ch, 0, "alice")
	s, err := newPINSession(testCtx(t), ch, 2)
	if err != nil {
		t.Fatal(err)
	}
	cdh := sha256.Sum256([]byte("x"))
	salt := PRFSalt([]byte("i"))
	good, _ := s.hmacSecretInput(salt)
	do := func(ext map[int]any, opts map[string]bool) error {
		req := map[int]any{1: testRP, 2: cdh[:], 3: []credDesc{{Type: "public-key", ID: res.CredentialID}}, 4: map[string]any{hmacSecretName: ext}}
		if opts != nil {
			req[5] = opts
		}
		return rawAssertion(t, ch, req)
	}
	wantStatus(t, do(good, map[string]bool{"up": false}), StatusUnsupportedOption)
	bad, _ := s.hmacSecretInput(salt)
	bad[3] = append([]byte(nil), bad[3].([]byte)...)
	bad[3].([]byte)[0] ^= 1
	wantStatus(t, do(bad, nil), StatusPINAuthInvalid)
	wantStatus(t, do(map[int]any{1: good[1]}, nil), StatusMissingParameter)
	short, _ := s.proto.encrypt(s.shared, make([]byte, 16))
	wantStatus(t, do(map[int]any{1: good[1], 2: short, 3: s.proto.authenticate(s.shared, short), 4: 2}, nil), StatusInvalidParameter)
	two, _ := s.proto.encrypt(s.shared, append(salt, salt...))
	if err := do(map[int]any{1: good[1], 2: two, 3: s.proto.authenticate(s.shared, two), 4: 2}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestDiscoverableCredentialsAndNextAssertion(t *testing.T) {
	k := pinKey(Config{})
	ch := channel(t, k)
	for _, name := range []string{"a@example.com", "b@example.com", "c@example.com"} {
		register(t, ch, 0, name)
	}
	k.AddResidentCredential("other.example", ES256, User{ID: []byte("z")}, false)
	first, err := AssertPasskey(testCtx(t), ch, PasskeyAssertionRequest{RPID: testRP, ClientDataJSON: []byte("x"), PIN: "123456"})
	if err != nil {
		t.Fatal(err)
	}
	if first.Count != 3 || first.UserName != "c@example.com" {
		t.Fatalf("%+v", first)
	}
	second, err := NextPasskeyAssertion(testCtx(t), ch)
	if err != nil || second.UserName != "b@example.com" || second.Count != 0 {
		t.Fatalf("%+v %v", second, err)
	}
	third, err := NextPasskeyAssertion(testCtx(t), ch)
	if err != nil || third.UserName != "a@example.com" {
		t.Fatalf("%+v %v", third, err)
	}
	_, err = NextPasskeyAssertion(testCtx(t), ch)
	wantStatus(t, err, StatusNotAllowed)
}

func TestUserNamesNeedUV(t *testing.T) {
	k := pinKey(Config{})
	ch := channel(t, k)
	register(t, ch, 0, "alice")
	a, err := AssertPasskey(testCtx(t), ch, PasskeyAssertionRequest{RPID: testRP, ClientDataJSON: []byte("x")})
	if err != nil {
		t.Fatal(err)
	}
	if string(a.UserID) != "alice" || a.UserName != "" || a.UV {
		t.Fatalf("%+v", a)
	}
}

func TestNoCredentialsForUnknownRP(t *testing.T) {
	k := pinKey(Config{})
	ch := channel(t, k)
	register(t, ch, 0, "alice")
	_, err := AssertPasskey(testCtx(t), ch, PasskeyAssertionRequest{RPID: "unknown.example", ClientDataJSON: []byte("x"), PIN: "123456"})
	wantStatus(t, err, StatusNoCredentials)
}

func TestFaultKnobs(t *testing.T) {
	cases := map[string]struct {
		fault Fault
		check func(t *testing.T, k *Key, a PasskeyAssertion, err error)
	}{
		"wrong key agreement key": {Fault{WrongKeyAgreementKey: true}, func(t *testing.T, k *Key, _ PasskeyAssertion, err error) {
			wantStatus(t, err, StatusPINInvalid)
			if k.PINRetries() != 7 {
				t.Fatal("a wrong shared secret must count as a wrong PIN")
			}
		}},
		"output of wrong length": {Fault{HMACOutputWrongLength: true}, func(t *testing.T, _ *Key, _ PasskeyAssertion, err error) {
			if err == nil {
				t.Fatal("no error")
			}
		}},
		"missing ED flag": {Fault{NoEDFlag: true}, func(t *testing.T, _ *Key, _ PasskeyAssertion, err error) {
			if err == nil {
				t.Fatal("no error")
			}
		}},
		"UV flag not set": {Fault{NoUVFlag: true}, func(t *testing.T, k *Key, a PasskeyAssertion, err error) {
			if err != nil || a.UV || bytes.Equal(a.PRFOutput, k.Credentials()[0].HMACOutput(true, PRFSalt([]byte("p")))) {
				t.Fatalf("%v %+v", err, a)
			}
		}},
		"credProtect refusal": {Fault{CredProtectRefusal: true}, func(t *testing.T, _ *Key, _ PasskeyAssertion, err error) {
			wantStatus(t, err, StatusNoCredentials)
		}},
		"user handle dropped": {Fault{DropUserID: true}, func(t *testing.T, _ *Key, a PasskeyAssertion, err error) {
			if err != nil || len(a.UserID) != 0 {
				t.Fatalf("%v %+v", err, a)
			}
		}},
		"garbage in the extension map": {Fault{ExtensionGarbage: true}, func(t *testing.T, _ *Key, _ PasskeyAssertion, err error) {
			if err == nil {
				t.Fatal("no error")
			}
		}},
		"token rejected": {Fault{TokenRejected: true}, func(t *testing.T, _ *Key, _ PasskeyAssertion, err error) {
			wantStatus(t, err, StatusPINAuthInvalid)
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			k := pinKey(Config{})
			ch := channel(t, k)
			register(t, ch, 0, "alice")
			k.cfg.Fault = tc.fault
			req := PasskeyAssertionRequest{RPID: testRP, ClientDataJSON: []byte("x"), PIN: "123456", PRFInput: []byte("p")}
			if name == "credProtect refusal" {
				req.PIN = ""
				req.PRFInput = nil
			}
			a, err := AssertPasskey(testCtx(t), ch, req)
			tc.check(t, k, a, err)
		})
	}
}

func TestClientPINCallLog(t *testing.T) {
	k := pinKey(Config{})
	register(t, channel(t, k), 0, "alice")
	var subs []byte
	for _, r := range k.Requests() {
		if r.Kind == "clientPIN" {
			subs = append(subs, r.SubCommand)
		}
	}
	want := []byte{SubGetKeyAgreement, SubGetTokenWithPerms, SubGetKeyAgreement, SubGetTokenWithPerms}
	if !bytes.Equal(subs, want) {
		t.Fatalf("% x", subs)
	}
}
