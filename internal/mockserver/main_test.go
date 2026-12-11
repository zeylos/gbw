package mockserver

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	SetPortRange(19000, 19199)
	os.Exit(m.Run())
}
