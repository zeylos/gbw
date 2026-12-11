package cli

import (
	"errors"
	"fmt"
	"testing"

	"github.com/zeylos/gbw/internal/ipc"
)

func TestRepromptKeyErrorMatchesThePasswordError(t *testing.T) {
	err := fmt.Errorf("failed to decrypt: %w", ErrRepromptKeyRequired)
	if !errors.Is(err, ErrRepromptRequired) || !errors.Is(err, ErrRepromptKeyRequired) {
		t.Fatal("the key error must match both sentinels")
	}
	if err.Error() != "failed to decrypt: "+ipc.RepromptRequiredKeyText {
		t.Fatal(err)
	}
	if errors.Is(fmt.Errorf("x: %w", ErrRepromptRequired), ErrRepromptKeyRequired) {
		t.Fatal("the password error must not match the key error")
	}
}
