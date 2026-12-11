package passkey

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"testing"

	"github.com/zeylos/gbw/internal/api"
	"github.com/zeylos/gbw/internal/locked"
	"github.com/zeylos/gbw/internal/testutil/seed"
)

const (
	testOrigin = "https://vault.example.com"
	testRPID   = "vault.example.com"
)

type fixture struct {
	prf     *locked.Buffer
	prfRaw  []byte
	userRaw []byte
	pub     *rsa.PublicKey
	der     []byte
	encPriv string
	encUser string
	credID  []byte
	credB64 string
}

func loadPEM(t testing.TB, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("../keys/testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(raw)
	return blk.Bytes
}

func rsa1024DER(t testing.TB) []byte { return loadPEM(t, "rsa1024.pem") }

func newFixture(t testing.TB) *fixture {
	t.Helper()
	f := &fixture{prfRaw: make([]byte, 32), userRaw: make([]byte, 64), credID: make([]byte, 24)}
	rand.Read(f.prfRaw)
	rand.Read(f.userRaw)
	rand.Read(f.credID)
	f.credB64 = base64.RawURLEncoding.EncodeToString(f.credID)
	var err error
	if f.prf, err = locked.FromBytes(bytes.Clone(f.prfRaw)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.prf.Destroy)
	f.der = loadPEM(t, "rsa2048.pem")
	k, err := x509.ParsePKCS8PrivateKey(f.der)
	if err != nil {
		t.Fatal(err)
	}
	f.pub = &k.(*rsa.PrivateKey).PublicKey
	if f.encPriv, err = f.encryptPrivate(f.der); err != nil {
		t.Fatal(err)
	}
	if f.encUser, err = f.encryptUser(f.userRaw); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) encryptPrivate(der []byte) (string, error) {
	enc, err := prfKeys(f.prf)
	if err != nil {
		return "", err
	}
	defer enc.Destroy()
	var sk seed.Key
	_ = enc.With(func(e, m []byte) error {
		sk, err = seed.KeyFromBytes(append(append([]byte(nil), e...), m...))
		return err
	})
	if err != nil {
		return "", err
	}
	return seed.EncryptBytes(sk, der)
}

func (f *fixture) encryptUser(pt []byte) (string, error) { return seed.EncryptRSA(f.pub, pt) }

func (f *fixture) option() Option {
	return Option{CredentialID: f.credB64, EncryptedPrivateKey: f.encPriv, EncryptedUserKey: f.encUser}
}

func goodOptions() *api.PasskeyOptions {
	return &api.PasskeyOptions{Token: "tok", Challenge: make([]byte, 32), RPID: testRPID, UserVerification: "required"}
}

type fakeAPI struct {
	opts       *api.PasskeyOptions
	optsErr    error
	tok        *api.PasskeyTokens
	tokErr     error
	optCalls   int
	grants     []api.PasskeyGrant
	onGrantHit func()
}

func (a *fakeAPI) PasskeyAssertionOptions(context.Context) (*api.PasskeyOptions, error) {
	a.optCalls++
	return a.opts, a.optsErr
}

func (a *fakeAPI) LoginPasskey(_ context.Context, g api.PasskeyGrant) (*api.PasskeyTokens, error) {
	a.grants = append(a.grants, g)
	return a.tok, a.tokErr
}

type fakeDevice struct {
	f      *fixture
	reqs   []PRFRequest
	mod    func(r *PRFResult)
	err    error
	prfOut []byte
	last   *locked.Buffer
}

func authData(rpID string, flags byte) []byte {
	h := sha256.Sum256([]byte(rpID))
	return append(append(h[:], flags), 0, 0, 0, 1)
}

func (d *fakeDevice) AssertPRF(_ context.Context, req PRFRequest) (PRFResult, error) {
	d.reqs = append(d.reqs, req)
	if d.err != nil {
		return PRFResult{}, d.err
	}
	out := d.prfOut
	if out == nil {
		out = d.f.prfRaw
	}
	buf, err := locked.FromBytes(bytes.Clone(out))
	if err != nil {
		return PRFResult{}, err
	}
	d.last = buf
	r := PRFResult{CredentialID: d.f.credID, AuthenticatorData: authData(req.RPID, 0x85), Signature: []byte("sig"), PRF: buf}
	if req.Login {
		r.UserHandle = []byte("user-handle-16by")
	}
	if d.mod != nil {
		d.mod(&r)
	}
	return r, nil
}
