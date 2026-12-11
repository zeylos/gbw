package mockserver_test

import (
	"testing"

	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/testutil/seed"
)

// TestRBWTooManyRequestsOnLogin pins what rbw prints when the server answers 429 to the token request.
func TestRBWTooManyRequestsOnLogin(t *testing.T) {
	srv := newServer(t, mockserver.Options{Flavor: mockserver.Vaultwarden, LenientEncryptedFor: true})
	a := srv.AddAccount(mockserver.AccountConfig{Email: "alice@example.com", Password: "alice-pw", KDF: seed.KDF{Iterations: 1000}})
	r := newRbwRig(t, srv, a.Email(), "alice-pw")
	h := srv.Fault(mockserver.TooManyRequests(1).On("POST", "/identity/connect/token"))
	out, err := r.run(nil, "login")
	if want := "rbw login: failed to log in to bitwarden instance: api request returned error: 429\n"; err == nil || out != want {
		t.Fatalf("%v %q, want %q", err, out, want)
	}
	if h.Fired() != 1 {
		t.Fatalf("rbw sent %d token requests", h.Fired())
	}
}
