package api

import (
	"encoding/json"
	"testing"

	"github.com/zeylos/gbw/internal/db"
)

func TestEditSendsTheItemKeyOnlyWhenGiven(t *testing.T) {
	s := &stub{}
	srv := newServer(t, s)
	c := clientFor(t, srv, nil)
	w := CipherWrite{Type: db.TypeSecureNote, Name: "2.n", Key: str("2.itemkey")}
	if err := c.EditCipher(ctx(t), "x", "id1", w); err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(s.last(t).Body, &m); err != nil {
		t.Fatal(err)
	}
	if string(m["key"]) != `"2.itemkey"` {
		t.Fatalf("key %s", s.last(t).Body)
	}
	w.Key = nil
	if err := c.EditCipher(ctx(t), "x", "id1", w); err != nil {
		t.Fatal(err)
	}
	m = nil
	if err := json.Unmarshal(s.last(t).Body, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["key"]; ok {
		t.Fatalf("an entry without an item key must send no key: %s", s.last(t).Body)
	}
}
