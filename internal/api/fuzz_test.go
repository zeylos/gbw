package api

import "testing"

func FuzzSyncDecode(f *testing.F) {
	f.Add([]byte(syncJSON([]string{loginCipher("c1")})))
	f.Add([]byte(`{"ciphers":[{"id":"a","name":"n","reprompt":0,"card":{}}],"profile":{"key":"k","privateKey":"p"}}`))
	f.Add([]byte(`{"Ciphers":[null,1,"x",[],{"Id":"a"}],"Profile":{"Key":"k","PrivateKey":"p","Organizations":[1]},"Folders":[{}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := DecodeSync(data)
		if err != nil {
			return
		}
		seen := map[string]bool{}
		for _, e := range r.Entries {
			if !ValidID(e.ID) || seen[e.ID] {
				t.Fatalf("bad entry id %q", e.ID)
			}
			seen[e.ID] = true
			switch e.Type {
			case "login", "card", "identity", "secure_note", "ssh_key":
			default:
				t.Fatalf("bad type %q", e.Type)
			}
		}
	})
}

func FuzzLoginError(f *testing.F) {
	f.Add([]byte(`{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders":["0",7],"TwoFactorProviders2":{"7":{}}}`))
	f.Add([]byte(`{"error":"","ErrorModel":{"Message":"TOTP code is not a number"}}`))
	f.Add([]byte(`{"error":"invalid_client"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := classifyLogin(data, 400); err == nil {
			t.Fatal("classifyLogin returned nil")
		}
	})
}

func FuzzSanitizeMessage(f *testing.F) {
	f.Add("a\nb\x00‮")
	f.Fuzz(func(t *testing.T, s string) {
		out := SanitizeMessage(s)
		for _, r := range out {
			if r < 0x20 || r == 0x7f {
				t.Fatalf("control character in %q", out)
			}
		}
	})
}
