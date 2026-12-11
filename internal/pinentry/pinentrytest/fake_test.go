package pinentrytest

import (
	"context"
	"errors"
	"testing"

	"github.com/zeylos/gbw/internal/pinentry"
)

func TestFake(t *testing.T) {
	f := (&Fake{}).Pin("one", "").Cancel().Confirms(true, false).ConfirmError(errors.New("x"))
	ctx := context.Background()
	req := pinentry.Request{Prompt: "p", Env: map[string]string{"TERM": "x"}}

	b, err := f.GetPin(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	_ = b.With(func(p []byte) error {
		if string(p) != "one" {
			t.Errorf("pin %q", p)
		}
		return nil
	})
	b.Destroy()
	if _, err := f.GetPin(ctx, req); !errors.Is(err, pinentry.ErrEmpty) {
		t.Fatal(err)
	}
	if _, err := f.GetPin(ctx, req); !errors.Is(err, pinentry.ErrCancelled) {
		t.Fatal(err)
	}
	if _, err := f.GetPin(ctx, req); !errors.Is(err, ErrNoAnswer) {
		t.Fatal(err)
	}
	if got := f.PinRequests(); len(got) != 4 || got[0].Prompt != "p" {
		t.Fatalf("requests %v", got)
	}
	for _, want := range []bool{true, false} {
		if got, err := f.Confirm(ctx, req); err != nil || got != want {
			t.Fatalf("%v %v", got, err)
		}
	}
	if _, err := f.Confirm(ctx, req); err == nil {
		t.Fatal("want error")
	}
	dismiss, cancelled, err := f.ShowMessage(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	dismiss()
	select {
	case <-cancelled:
		t.Fatal("unexpected cancel")
	default:
	}
	f.CancelMessage(0)
	select {
	case <-cancelled:
	default:
		t.Fatal("CancelMessage did not close the channel")
	}
	f.CancelMessage(0)
	f.CancelMessage(5)
	_, c2, _ := f.MessageCancelled().ShowMessage(ctx, req)
	select {
	case <-c2:
	default:
		t.Fatal("MessageCancelled")
	}

	if f.Dismissed() != 1 || len(f.MessageRequests()) != 2 || len(f.ConfirmRequests()) != 3 {
		t.Fatal("counts")
	}
	var _ pinentry.Runner = f
}
