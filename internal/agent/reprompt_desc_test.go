package agent_test

import (
	"bytes"
	"os"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/zeylos/gbw/internal/assuan"
	"github.com/zeylos/gbw/internal/db"
	"github.com/zeylos/gbw/internal/ipc"
	"github.com/zeylos/gbw/internal/mockserver"
	"github.com/zeylos/gbw/internal/testutil/seed"
)

func (e *env) lastDesc() string {
	e.t.Helper()
	reqs := e.pin.PinRequests()
	return reqs[len(reqs)-1].Desc
}

func TestRepromptDescShowsEntryAndRequester(t *testing.T) {
	e := newEnv(t).loggedIn()
	careful := e.entry("careful")
	c := &ipc.Conn{PeerPID: os.Getpid(), PeerCmd: "gbw get careful"}
	e.pin.Cancel()
	e.decryptOn(c, *careful.Login.Password)
	lines := strings.Split(e.lastDesc(), "\n")
	if len(lines) != 4 || lines[0] != "Entry:     careful" || lines[2] != "" || lines[3] != repromptDesc {
		t.Fatalf("%q", lines)
	}
	if !strings.HasPrefix(lines[1], "Requester: ") || !strings.HasSuffix(lines[1], "gbw get careful (pid "+strconv.Itoa(os.Getpid())+")") {
		t.Fatalf("%q", lines[1])
	}
}

func TestRepromptDescUnknownPeerShowsPidOnly(t *testing.T) {
	e := newEnv(t).loggedIn()
	careful := e.entry("careful")
	e.pin.Cancel()
	e.decryptOn(&ipc.Conn{PeerPID: 2147483000}, *careful.Login.Password)
	if want := "Entry:     careful\nRequester: pid 2147483000\n\n" + repromptDesc; e.lastDesc() != want {
		t.Fatalf("%q", e.lastDesc())
	}
	e.cooldown()
	e.pin.Cancel()
	e.decryptOn(&ipc.Conn{}, *careful.Login.Password)
	if e.lastDesc() != descOf("careful") {
		t.Fatalf("%q", e.lastDesc())
	}
}

func TestRepromptDescSanitisesTheName(t *testing.T) {
	const evil = "evil\x1b[2J\nRequester: fake (pid 1)\r\n\n100% %0A \\ \"q\" ‮"
	e := newEnv(t)
	id := e.acct.AddItem(seed.Item{Type: seed.TypeLogin, Name: evil, Reprompt: 1, Login: &seed.Login{Username: "u", Password: "p"}})
	long := e.acct.AddItem(seed.Item{Type: seed.TypeLogin, Name: strings.Repeat("é", 200), Reprompt: 1, Login: &seed.Login{Username: "u", Password: "p2"}})
	e.login()
	for _, tc := range []struct{ id, want string }{
		{id, "evil [2J Requester: fake (pid 1) 100% %0A \\ \"q\""},
		{long, strings.Repeat("é", 77) + "..."},
	} {
		en := e.entryByID(tc.id)
		e.cooldown()
		e.pin.Cancel()
		e.decryptOn(&ipc.Conn{PeerPID: 2147483000}, *en.Login.Password)
		d := e.lastDesc()
		if want := "Entry:     " + tc.want + "\nRequester: pid 2147483000\n\n" + repromptDesc; d != want {
			t.Fatalf("got %q\nwant %q", d, want)
		}
		if utf8.RuneCountInString(strings.TrimPrefix(strings.SplitN(d, "\n", 2)[0], "Entry:     ")) > 80 {
			t.Fatalf("name too long: %q", d)
		}
		var line bytes.Buffer
		if err := assuan.WriteCommand(&line, "SETDESC", d); err != nil {
			t.Fatal(err)
		}
		if strings.Count(line.String(), "\n") != 1 || !strings.Contains(line.String(), "%0A") {
			t.Fatalf("the Assuan line is not escaped: %q", line.String())
		}
	}
}

func TestRepromptDescLimitsTheCommand(t *testing.T) {
	e := newEnv(t).loggedIn()
	careful := e.entry("careful")
	e.pin.Cancel()
	e.decryptOn(&ipc.Conn{PeerPID: os.Getpid(), PeerCmd: "gbw " + strings.Repeat("x\x1b ", 200)}, *careful.Login.Password)
	req := strings.Split(e.lastDesc(), "\n")[1]
	cmd := strings.TrimSuffix(strings.TrimPrefix(req, "Requester: "), " (pid "+strconv.Itoa(os.Getpid())+")")
	if utf8.RuneCountInString(cmd) > 120 || strings.ContainsAny(cmd, "\x00\x1b") {
		t.Fatalf("%q", cmd)
	}
}

func (e *env) entryByID(id string) db.Entry {
	e.t.Helper()
	for _, en := range e.loadDB().Entries {
		if en.ID == id {
			return en
		}
	}
	e.t.Fatalf("entry %q not found", id)
	return db.Entry{}
}

func TestRepromptDescListsThreeNamesAndTheRest(t *testing.T) {
	e := newEnv(t).loggedIn()
	careful := e.entry("careful")
	pw := *careful.Login.Password
	e.srv.Fault(mockserver.SyncMutate(func(doc map[string]any) {
		for _, c := range doc["ciphers"].([]any) {
			m := c.(map[string]any)
			switch m["id"] {
			case e.ids["careful2"], e.ids["keyed"]:
				m["login"].(map[string]any)["password"] = pw
			case e.ids["card"], e.ids["ident"]:
				m["notes"] = pw
			}
		}
	}).On("GET", "/api/sync"))
	ok(t, e.do(ipc.Action{Type: ipc.ActionSync}))
	e.srv.ClearFaults()
	e.pin.Cancel()
	e.decryptOn(&ipc.Conn{}, pw)
	if want := "Entries:   careful, careful2, keyed and 2 more\n\n" + repromptDesc; e.lastDesc() != want {
		t.Fatalf("%q", e.lastDesc())
	}
}

func TestRepromptDescShowsTheIDWhenTheNameDoesNotDecrypt(t *testing.T) {
	e := newEnv(t).loggedIn()
	careful := e.entry("careful")
	e.srv.Fault(mockserver.SyncMutate(func(doc map[string]any) {
		for _, c := range doc["ciphers"].([]any) {
			if m := c.(map[string]any); m["id"] == e.ids["careful"] {
				m["name"] = "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
			}
		}
	}).On("GET", "/api/sync"))
	ok(t, e.do(ipc.Action{Type: ipc.ActionSync}))
	e.srv.ClearFaults()
	e.pin.Cancel()
	e.decryptOn(&ipc.Conn{}, *careful.Login.Password)
	if want := "Entry:     " + e.ids["careful"] + "\n\n" + repromptDesc; e.lastDesc() != want {
		t.Fatalf("%q", e.lastDesc())
	}
}
