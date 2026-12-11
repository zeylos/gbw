package agent_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/zeylos/gbw/internal/config"
	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/locked"
	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/passkey"
	"github.com/zeylos/gbw/internal/testutil/seed"
	"github.com/zeylos/gbw/internal/webauthn"
)

type fakeAnswer struct{ cred, prf []byte }

// fakePRFDevice uses the real soft key until a test sets an answer. Then it returns a valid assertion for another
// key set of the profile.
type fakePRFDevice struct {
	*webauthn.Asserter
	answer atomic.Pointer[fakeAnswer]
}

func (d *fakePRFDevice) AssertPRF(ctx context.Context, req passkey.PRFRequest) (passkey.PRFResult, error) {
	if f := d.answer.Load(); f != nil {
		buf, err := locked.FromBytes(bytes.Clone(f.prf))
		if err != nil {
			return passkey.PRFResult{}, err
		}
		h := sha256.Sum256([]byte(req.RPID))
		return passkey.PRFResult{CredentialID: f.cred, AuthenticatorData: append(h[:], 0x05, 0, 0, 0, 0), Signature: []byte{1}, PRF: buf}, nil
	}
	ui := webauthn.UI{
		PIN: func(context.Context, webauthn.PINRequest) (*locked.Buffer, error) {
			return locked.FromBytes([]byte(keyPIN))
		},
		Touch: func(context.Context, webauthn.TouchRequest) func() { return func() {} },
	}
	return d.Asserter.AssertPRF(ctx, req, ui)
}

func TestPasskeyRepromptWithAnotherUserKeyCountsForBackoff(t *testing.T) {
	p := newPKEnv(t, mockserver.PasskeyStyleVaultwarden)
	real, ok1 := p.opts.Asserter.(*webauthn.Asserter)
	if !ok1 {
		t.Fatal("test setup")
	}
	dev := &fakePRFDevice{Asserter: real}
	p.opts.Asserter = dev
	p.restart()
	p.pkLogin()

	otherUser, err := seed.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	prf2, cred2 := make([]byte, 32), make([]byte, 20)
	rand.Read(prf2)
	rand.Read(cred2)
	ks, err := mockserver.NewPRFKeySet(otherUser, prf2)
	if err != nil {
		t.Fatal(err)
	}
	extra := map[string]any{"credentialId": b64url(cred2), "encryptedPrivateKey": ks.EncryptedPrivateKey,
		"encryptedUserKey": ks.EncryptedUserKey, "transports": []any{}}
	p.srv.Fault(mockserver.SyncMutate(func(doc map[string]any) {
		ud, _ := doc["userDecryption"].(map[string]any)
		list, _ := ud["webAuthnPrfOptions"].([]any)
		ud["webAuthnPrfOptions"] = append(list, extra)
	}))
	ok(t, p.do(ipc.Action{Type: ipc.ActionSync}))
	if n := len(p.loadDB().PRFOptions); n != 2 {
		t.Fatalf("the sync did not add the second key set: %d options", n)
	}

	dev.answer.Store(&fakeAnswer{cred: cred2, prf: prf2})
	careful := p.entry("careful")
	for i := 0; i < 3; i++ {
		isErr(t, p.decryptOn(&ipc.Conn{}, *careful.Login.Password), "does not open the vault")
	}
	r := p.decryptOn(&ipc.Conn{}, *careful.Login.Password)
	if r.Type != ipc.RespError || !strings.Contains(r.Error, "too many cancelled or failed security key prompts") {
		t.Fatalf("the third failure did not start the pause: %+v", r)
	}
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func TestRepromptWithPasskeyConfigAndPasswordVaultLogsOut(t *testing.T) {
	e := newEnv(t)
	e.login()
	careful := e.entry("careful")
	e.cfg.UnlockMethodRaw = config.UnlockPasskey
	e.saveConfig()
	n := e.prompts()
	isErr(t, e.decryptOn(&ipc.Conn{}, *careful.Login.Password), "logged out")
	if e.prompts() != n {
		t.Fatal("a dialogue opened")
	}
	if e.hasDB() || !e.locked() {
		t.Fatalf("the mode change did not log out: %v", e.cacheFiles())
	}
}
