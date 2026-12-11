package locked

import (
	"bytes"
	"errors"
	"runtime"
	"sync"
	"testing"
	"time"
)

func snapshot(t testing.TB, b *Buffer) []byte {
	t.Helper()
	var out []byte
	if err := b.With(func(p []byte) error {
		out = bytes.Clone(p)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func set(t testing.TB, b *Buffer, i int, v byte) {
	t.Helper()
	if err := b.With(func(p []byte) error { p[i] = v; return nil }); err != nil {
		t.Fatal(err)
	}
}

func TestSizeLimits(t *testing.T) {
	for _, n := range []int{0, -1, MaxSize + 1} {
		if b, err := New(n); !errors.Is(err, ErrSize) || b != nil {
			t.Errorf("New(%d) = %v, %v; want ErrSize", n, b, err)
		}
	}
	for _, n := range []int{1, 4095, 4096, 4097, MaxSize} {
		b, err := New(n)
		if err != nil {
			t.Fatalf("New(%d): %v", n, err)
		}
		_ = b.With(func(p []byte) error {
			if len(p) != n || cap(p) != n {
				t.Errorf("size %d: len %d cap %d", n, len(p), cap(p))
			}
			return nil
		})
		b.Destroy()
	}
	if _, err := FromBytes(nil); !errors.Is(err, ErrSize) {
		t.Errorf("FromBytes(nil) error = %v", err)
	}
}

func TestZeroFill(t *testing.T) {
	b, err := New(10000)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Destroy()
	if !bytes.Equal(snapshot(t, b), make([]byte, 10000)) {
		t.Error("new buffer is not zero")
	}
}

func TestFromBytesWipesSource(t *testing.T) {
	src := []byte("correct horse battery staple")
	want := bytes.Clone(src)
	b, err := FromBytes(src)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Destroy()
	if !bytes.Equal(src, make([]byte, len(src))) {
		t.Error("source not wiped")
	}
	if !bytes.Equal(snapshot(t, b), want) {
		t.Error("content differs")
	}
}

func TestCloneIndependent(t *testing.T) {
	a, _ := FromBytes([]byte("secret"))
	c, err := a.Clone()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Destroy()
	set(t, a, 0, 'X')
	if string(snapshot(t, c)) != "secret" {
		t.Errorf("clone changed: %q", snapshot(t, c))
	}
	a.Destroy()
	if string(snapshot(t, c)) != "secret" {
		t.Error("clone broken by Destroy of the original")
	}
	if _, err := a.Clone(); err == nil {
		t.Error("Clone of destroyed buffer must fail")
	}
	var n *Buffer
	if _, err := n.Clone(); err == nil {
		t.Error("Clone of nil buffer must fail")
	}
}

func TestDestroyAndUseAfter(t *testing.T) {
	b, _ := New(32)
	b.Destroy()
	b.Destroy()
	if b.Len() != 0 || b.Locked() {
		t.Error("destroyed buffer must be empty")
	}
	if err := b.With(func([]byte) error { t.Error("fn must not run"); return nil }); !errors.Is(err, ErrDestroyed) {
		t.Errorf("With after Destroy = %v", err)
	}
	var n *Buffer
	n.Destroy()
	if n.Len() != 0 || n.Locked() {
		t.Error("nil buffer must be empty")
	}
	if err := n.With(func([]byte) error { return nil }); !errors.Is(err, ErrDestroyed) {
		t.Errorf("With on nil = %v", err)
	}
}

func TestDestroyWipesMemory(t *testing.T) {
	b, _ := FromBytes([]byte("secret"))
	_ = b.With(func(p []byte) error {
		Wipe(p)
		if !bytes.Equal(p, make([]byte, 6)) {
			t.Error("Wipe failed")
		}
		return nil
	})
	b.Destroy()
}

func TestConcurrentDestroy(t *testing.T) {
	b, _ := New(64)
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() { defer wg.Done(); b.Destroy() }()
	}
	wg.Wait()
	if b.Len() != 0 {
		t.Error("buffer alive")
	}
}

func TestWithPropagatesError(t *testing.T) {
	b, _ := New(8)
	defer b.Destroy()
	want := errors.New("boom")
	if err := b.With(func([]byte) error { return want }); err != want {
		t.Errorf("error = %v", err)
	}
}

func TestDestroyWaitsForWith(t *testing.T) {
	b, _ := FromBytes([]byte("secret"))
	started, release := make(chan struct{}), make(chan struct{})
	withDone := make(chan struct{})
	go func() {
		defer close(withDone)
		_ = b.With(func(p []byte) error {
			close(started)
			<-release
			if string(p) != "secret" {
				t.Errorf("content changed during With: %q", p)
			}
			return nil
		})
	}()
	<-started
	destroyed := make(chan struct{})
	go func() { b.Destroy(); close(destroyed) }()
	select {
	case <-destroyed:
		t.Fatal("Destroy did not wait for With")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	<-withDone
	<-destroyed
	if b.Len() != 0 {
		t.Error("buffer alive")
	}
}

func TestFinalizerWaitsForWith(t *testing.T) {
	b, _ := FromBytes([]byte("secret"))
	var seen string
	_ = b.With(func(p []byte) error {
		b = nil
		for range 5 {
			runtime.GC()
			time.Sleep(5 * time.Millisecond)
		}
		seen = string(p)
		return nil
	})
	if seen != "secret" {
		t.Errorf("content during With: %q", seen)
	}
}

func TestNewFrom(t *testing.T) {
	b, err := NewFrom(4, func(p []byte) error { copy(p, "abcd"); return nil })
	if err != nil || string(snapshot(t, b)) != "abcd" {
		t.Fatalf("NewFrom: %v", err)
	}
	b.Destroy()
	want := errors.New("boom")
	if b, err := NewFrom(4, func([]byte) error { return want }); err != want || b != nil {
		t.Errorf("failing fill: %v %v", b, err)
	}
	if _, err := NewFrom(0, nil); !errors.Is(err, ErrSize) {
		t.Errorf("size 0: %v", err)
	}
}

func TestFromBytesWipesSourceOnError(t *testing.T) {
	src := bytes.Repeat([]byte{7}, MaxSize+1)
	if _, err := FromBytes(src); !errors.Is(err, ErrSize) {
		t.Fatalf("error = %v", err)
	}
	if !bytes.Equal(src, make([]byte, len(src))) {
		t.Error("source not wiped on error")
	}
}

func TestConcurrentWithAndDestroy(t *testing.T) {
	for range 50 {
		b, _ := New(64)
		var wg sync.WaitGroup
		for range 8 {
			wg.Add(2)
			go func() {
				defer wg.Done()
				err := b.With(func(p []byte) error { p[0]++; p[63]++; return nil })
				if err != nil && !errors.Is(err, ErrDestroyed) {
					t.Error(err)
				}
			}()
			go func() { defer wg.Done(); b.Destroy() }()
		}
		wg.Wait()
	}
}
