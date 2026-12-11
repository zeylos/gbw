package clipboard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type memBackend struct {
	mu      sync.Mutex
	content []byte
	noPaste bool
	clears  int
	copyErr error
}

func (m *memBackend) Name() string { return "mem" }
func (m *memBackend) Copy(_ context.Context, t []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.copyErr != nil {
		return m.copyErr
	}
	m.content = bytes.Clone(t)
	return nil
}
func (m *memBackend) Paste(context.Context) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.noPaste {
		return nil, ErrNoPaste
	}
	return bytes.Clone(m.content), nil
}
func (m *memBackend) Clear(context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.clears++
	m.content = nil
	return nil
}
func (m *memBackend) get() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return string(m.content)
}

func newTest(timeout time.Duration) (*Manager, *FakeClock, *memBackend) {
	clk := NewFakeClock()
	be := &memBackend{}
	m := NewManager(clk, timeout)
	m.detect = func(map[string]string) (Backend, error) { return be, nil }
	return m, clk, be
}

func TestClearAfterTimeout(t *testing.T) {
	m, clk, be := newTest(45 * time.Second)
	if err := m.Store(t.Context(), nil, []byte("pw")); err != nil {
		t.Fatal(err)
	}
	clk.Advance(44 * time.Second)
	if be.get() != "pw" {
		t.Fatal("cleared early")
	}
	clk.Advance(time.Second)
	if be.get() != "" || be.clears != 1 {
		t.Fatalf("content %q clears %d", be.get(), be.clears)
	}
}

func TestNoClearWhenChanged(t *testing.T) {
	m, clk, be := newTest(time.Second)
	m.Store(t.Context(), nil, []byte("pw"))
	be.Copy(t.Context(), []byte("user text"))
	clk.Advance(time.Second)
	if be.get() != "user text" || be.clears != 0 {
		t.Fatalf("content %q clears %d", be.get(), be.clears)
	}
}

func TestClearWhenPasteUnavailable(t *testing.T) {
	m, clk, be := newTest(time.Second)
	be.noPaste = true
	m.Store(t.Context(), nil, []byte("pw"))
	clk.Advance(time.Second)
	if be.clears != 1 {
		t.Fatalf("clears = %d", be.clears)
	}
}

func TestTimeoutZeroNeverClears(t *testing.T) {
	m, clk, be := newTest(0)
	m.Store(t.Context(), nil, []byte("pw"))
	clk.Advance(24 * time.Hour)
	if be.get() != "pw" {
		t.Fatal("cleared")
	}
	if err := m.ClearNow(t.Context()); err != nil || be.get() != "" {
		t.Fatalf("ClearNow: %v %q", err, be.get())
	}
}

func TestSecondStoreRearms(t *testing.T) {
	m, clk, be := newTest(10 * time.Second)
	m.Store(t.Context(), nil, []byte("one"))
	clk.Advance(6 * time.Second)
	m.Store(t.Context(), nil, []byte("two"))
	clk.Advance(6 * time.Second)
	if be.get() != "two" {
		t.Fatal("first timer cleared the new content")
	}
	clk.Advance(4 * time.Second)
	if be.get() != "" {
		t.Fatal("second timer did not clear")
	}
}

func TestClearNowRules(t *testing.T) {
	m, _, be := newTest(time.Minute)
	if err := m.ClearNow(t.Context()); err != nil || be.clears != 0 {
		t.Fatal("must do nothing when nothing is stored")
	}
	m.Store(t.Context(), nil, []byte("pw"))
	be.Copy(t.Context(), []byte("other"))
	m.ClearNow(t.Context())
	if be.get() != "other" || be.clears != 0 {
		t.Fatal("cleared foreign content")
	}
	m.ClearNow(t.Context())
	if be.clears != 0 {
		t.Fatal("state must be forgotten")
	}
	m.Store(t.Context(), nil, []byte("pw"))
	m.ClearNow(t.Context())
	if be.get() != "" || be.clears != 1 {
		t.Fatal("did not clear own content")
	}
}

func TestFailedCopyKeepsState(t *testing.T) {
	m, clk, be := newTest(time.Second)
	m.Store(t.Context(), nil, []byte("one"))
	be.copyErr = errors.New("boom")
	if err := m.Store(t.Context(), nil, []byte("two")); err == nil {
		t.Fatal("want error")
	}
	be.copyErr = nil
	clk.Advance(time.Second)
	if be.clears != 1 {
		t.Fatal("old timer must still clear")
	}
}

func TestNoTextKept(t *testing.T) {
	m, _, _ := newTest(time.Second)
	m.Store(t.Context(), nil, []byte("pw"))
	rt := reflect.TypeFor[Manager]()
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		switch f.Type.Kind() {
		case reflect.String:
			t.Errorf("field %s is a string", f.Name)
		case reflect.Slice:
			t.Errorf("field %s is a slice", f.Name)
		}
	}
}

func TestConcurrent(t *testing.T) {
	m, clk, _ := newTest(time.Second)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(3)
		go func() { defer wg.Done(); m.Store(t.Context(), nil, []byte("pw")) }()
		go func() { defer wg.Done(); m.ClearNow(t.Context()) }()
		go func() { defer wg.Done(); clk.Advance(time.Second) }()
	}
	wg.Wait()
}

func TestSetTimeoutAndDetectSeam(t *testing.T) {
	clk := NewFakeClock()
	be := &memBackend{}
	m := NewManagerWithDetect(clk, 0, func(map[string]string) (Backend, error) { return be, nil })
	ctx := context.Background()
	if err := m.Store(ctx, nil, []byte("a")); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Hour)
	if be.get() != "a" {
		t.Fatal("timeout 0 must not clear")
	}
	m.SetTimeout(10 * time.Second)
	if err := m.Store(ctx, nil, []byte("b")); err != nil {
		t.Fatal(err)
	}
	clk.Advance(11 * time.Second)
	if be.get() != "" {
		t.Fatal("the new timeout must clear")
	}
}

func TestStoredHashIsKeyed(t *testing.T) {
	text := []byte("1234")
	var sums [2][32]byte
	for i := range sums {
		m, _, _ := newTest(0)
		if err := m.Store(context.Background(), nil, text); err != nil {
			t.Fatal(err)
		}
		sums[i] = m.sum
		if m.sum == sha256.Sum256(text) {
			t.Fatal("the stored value is the plain SHA-256 of the text")
		}
	}
	if sums[0] == sums[1] {
		t.Fatal("two managers use the same hash key")
	}
}

type pathBackend struct{ memBackend }

func (*pathBackend) Paths() []string { return []string{"/usr/bin/tool\x1b[2J", "/usr/bin/paste"} }

func TestToolPathLoggedOnce(t *testing.T) {
	m := NewManager(NewFakeClock(), 0)
	be := &pathBackend{}
	m.detect = func(map[string]string) (Backend, error) { return be, nil }
	var lines []string
	m.OnInfo = func(s string) { lines = append(lines, s) }
	for range 3 {
		if err := m.Store(context.Background(), nil, []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if len(lines) != 2 || strings.ContainsAny(lines[0], "\x1b") || !strings.Contains(lines[1], "/usr/bin/paste") {
		t.Fatalf("lines: %q", lines)
	}
}
