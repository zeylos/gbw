package agent_test

import (
	"context"
	"encoding/json"
	"sync"
	"testing"

	"github.com/zeylos/gbw/internal/ipc"
)

// collect gathers the string values of v, except the values of a "key" member (the item keys).
func collect(v any, into map[string]bool) {
	switch x := v.(type) {
	case string:
		into[x] = true
	case []any:
		for _, y := range x {
			collect(y, into)
		}
	case map[string]any:
		for k, y := range x {
			if k != "key" {
				collect(y, into)
			}
		}
	}
}

// FuzzHandle sends decoded requests to an unlocked and a locked agent whose pinentry has no answer. It never
// panics, and a decrypt answer only comes for a cipherstring that the agent knows.
func FuzzHandle(f *testing.F) {
	unlocked := newEnv(f)
	unlocked.pin.Pin(testPassword)
	if r := unlocked.do(ipc.Action{Type: ipc.ActionLogin}); r.Type != ipc.RespAck {
		f.Fatalf("login: %+v", r)
	}
	locked := newEnv(f, envOpt{share: unlocked})
	d := unlocked.loadDB()
	var raw any
	b, _ := json.Marshal(map[string]any{"e": d.Entries, "f": d.Folders})
	if err := json.Unmarshal(b, &raw); err != nil {
		f.Fatal(err)
	}
	known := map[string]bool{}
	collect(raw, known)
	var mu sync.Mutex
	own := map[string]bool{}
	seeds := []ipc.Request{
		req(ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: d.Entries[0].Name}),
		req(ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", EntryKey: "x", OrgID: "y"}),
		req(ipc.Action{Type: ipc.ActionDecrypt, Cipherstring: *d.ProtectedKey}),
		req(ipc.Action{Type: ipc.ActionEncrypt, Plaintext: "p", OrgID: "o"}),
		req(ipc.Action{Type: ipc.ActionUnlock}), req(ipc.Action{Type: ipc.ActionLogin}),
		req(ipc.Action{Type: ipc.ActionRegister}), req(ipc.Action{Type: ipc.ActionVersion}),
		req(ipc.Action{Type: ipc.ActionStatus}), req(ipc.Action{Type: ipc.ActionCheckLock}),
	}
	for _, r := range seeds {
		b, err := ipc.EncodeRequest(r)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := ipc.DecodeRequest(data)
		if err != nil {
			return
		}
		switch r.Action.Type {
		case ipc.ActionQuit, ipc.ActionLock, ipc.ActionSync, ipc.ActionClipboardStore, ipc.ActionClipboardClear:
			return
		}
		for _, e := range []*env{unlocked, locked} {
			resp := e.a.Handle(context.Background(), &ipc.Conn{}, r)
			if resp.Type == "" {
				t.Fatalf("empty response type for %s", r.Action.Type)
			}
			mu.Lock()
			if resp.Type == ipc.RespEncrypt {
				own[resp.Cipherstring] = true
			}
			bad := resp.Type == ipc.RespDecrypt && !known[r.Action.Cipherstring] && !own[r.Action.Cipherstring]
			mu.Unlock()
			if bad {
				t.Fatalf("decrypt answer for the unknown cipherstring %q", r.Action.Cipherstring)
			}
		}
	})
}
