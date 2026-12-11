package cli

import (
	"bytes"
	"testing"
)

func TestLoggerFormat(t *testing.T) {
	var b bytes.Buffer
	l := newLogger(&b)
	l.Error("lock_timeout must be greater than 0")
	l.Warn("failed to decrypt %s: %v", "password", "x")
	l.Info("hello")
	want := "ERROR: lock_timeout must be greater than 0\nWARN: failed to decrypt password: x\nINFO: hello\n"
	if b.String() != want {
		t.Fatalf("got %q", b.String())
	}
}

func TestFillWrapsAtSpaces(t *testing.T) {
	got := fill("ERROR: aaa bbb ccc ddd", 12)
	if got != "ERROR: aaa\nbbb ccc ddd" {
		t.Fatalf("got %q", got)
	}
	if got := fill("short", 10); got != "short" {
		t.Fatalf("got %q", got)
	}
	if got := fill("abcdefghij", 4); got != "abcd\nefgh\nij" {
		t.Fatalf("got %q", got)
	}
	if got := fill("a\n\nb", 10); got != "a\n\nb" {
		t.Fatalf("got %q", got)
	}
}
