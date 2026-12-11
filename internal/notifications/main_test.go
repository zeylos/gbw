package notifications

import (
	"os"
	"testing"

	"github.com/zeylos/gbw/internal/mockserver"
)

func TestMain(m *testing.M) {
	mockserver.SetPortRange(19260, 19299)
	os.Exit(m.Run())
}
