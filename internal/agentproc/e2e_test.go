package agentproc_test

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/zeylos/gbw/internal/agentproc"
	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/testutil/fakepinentry"
)

type seedFile struct {
	BaseURL  string `json:"baseUrl"`
	Accounts []struct {
		Name           string `json:"name"`
		Email          string `json:"email"`
		MasterPassword string `json:"masterPassword"`
		Ciphers        []struct {
			Name string `json:"name"`
		} `json:"ciphers"`
	} `json:"accounts"`
}

// TestEndToEndLiveServer drives the real agent against the Vaultwarden of the harness. It skips when the server or
// the fixture is absent.
func TestEndToEndLiveServer(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(moduleDir, "test", "fixture", "seed.json"))
	if err != nil {
		t.Skipf("fixture absent: %v", err)
	}
	var seed seedFile
	if err := json.Unmarshal(raw, &seed); err != nil || len(seed.Accounts) == 0 {
		t.Skipf("fixture unreadable: %v", err)
	}
	alice := seed.Accounts[0]
	hc := &http.Client{Timeout: 3 * time.Second}
	resp, err := hc.Get(seed.BaseURL + "/alive")
	if err != nil {
		t.Skipf("server absent: %v", err)
	}
	resp.Body.Close()

	paths, o := startable(t)
	pinBin := filepath.Join(buildDir, "fakepinentry")
	build := exec.Command("go", "build", "-o", pinBin, "./internal/testutil/fakepinentry/cmd/fakepinentry")
	build.Dir = moduleDir
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build fakepinentry: %v\n%s", err, b)
	}
	script := filepath.Join(t.TempDir(), "pin.json")
	if err := fakepinentry.WriteScriptFile(script, fakepinentry.Script{
		Rules: []fakepinentry.Rule{{Responses: []string{alice.MasterPassword}}},
	}); err != nil {
		t.Fatal(err)
	}
	cfg, _ := json.Marshal(map[string]any{
		"email": alice.Email, "base_url": seed.BaseURL, "pinentry": pinBin,
		"allow_insecure_http": true, "lock_timeout": 3600, "sync_interval": 3600,
	})
	if err := os.MkdirAll(paths.Config, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.ConfigFile(), cfg, 0o600); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	if err := agentproc.Ensure(ctx, o); err != nil {
		t.Fatal(err)
	}

	c, err := ipc.Dial(paths.Socket())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	env := map[string]string{fakepinentry.EnvScript: script}
	do := func(a ipc.Action) ipc.Response {
		t.Helper()
		r, err := c.Do(ipc.Request{Env: env, Action: a})
		if err != nil {
			t.Fatalf("%s: %v", a.Type, err)
		}
		t.Logf("%-11s -> type=%s err=%q version=%q status=%+v", a.Type, r.Type, r.Error, r.Version, r.Status)
		return r
	}
	mustOK := func(a ipc.Action) ipc.Response {
		t.Helper()
		r := do(a)
		if err := r.Err(); err != nil {
			t.Fatalf("%s: %v", a.Type, err)
		}
		return r
	}

	if r := mustOK(ipc.Action{Type: ipc.ActionVersion}); r.Version != o.Version {
		t.Fatalf("version %q", r.Version)
	}
	mustOK(ipc.Action{Type: ipc.ActionLogin})
	mustOK(ipc.Action{Type: ipc.ActionUnlock})
	mustOK(ipc.Action{Type: ipc.ActionCheckLock})
	mustOK(ipc.Action{Type: ipc.ActionSync})
	if st := mustOK(ipc.Action{Type: ipc.ActionStatus}).Status; st.Locked || !st.LoggedIn || st.LastSync == 0 {
		t.Fatalf("status after sync: %+v", st)
	}

	files, _ := filepath.Glob(filepath.Join(paths.Cache, "*.json"))
	if len(files) != 1 {
		t.Fatalf("db files: %v", files)
	}
	d, err := db.Load(files[0])
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range alice.Ciphers {
		names = append(names, c.Name)
	}
	var cs string
	for _, e := range d.Entries {
		if e.Key == nil && !bool(e.MasterPasswordReprompt) && e.OrgID == nil {
			cs = e.Name
			break
		}
	}
	if cs == "" {
		t.Fatal("no plain entry in the db")
	}
	r := mustOK(ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: cs, NoPrompt: true})
	if !slices.Contains(names, r.Plaintext) {
		t.Fatalf("decrypted name %q is not a seed name", r.Plaintext)
	}

	mustOK(ipc.Action{Type: ipc.ActionLock})
	if r := do(ipc.Action{Type: ipc.ActionCheckLock}); r.Err() == nil {
		t.Fatal("check_lock succeeded after lock")
	}
	if st := mustOK(ipc.Action{Type: ipc.ActionStatus}).Status; !st.Locked {
		t.Fatalf("status after lock: %+v", st)
	}
	mustOK(ipc.Action{Type: ipc.ActionQuit})

	deadline := time.Now().Add(10 * time.Second)
	for len(agentPIDs()) > 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if left := agentPIDs(); len(left) > 0 {
		t.Fatalf("agent processes left: %v", left)
	}
	if agentproc.Running(paths) {
		t.Fatal("agent still listens")
	}
}
