//go:build unix

package wpcli

import (
	"path/filepath"
	"syscall"
	"testing"

	"github.com/fleetrune/fleetrune/internal/safeopen"
)

func TestRefuseFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "list")
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	var b Budget
	if _, err := b.Load(path, nil); err != safeopen.ErrNotRegular {
		t.Errorf("FIFO: %v", err)
	}
}
