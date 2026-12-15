//go:build unix

package advisory

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
)

// TestReadFileFIFO is the FIFO part of TestReadFile, split out because
// syscall.Mkfifo does not exist on Windows.
func TestReadFileFIFO(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err == nil {
		// Must return instead of blocking on open.
		if _, err := ReadFile(fifo, Limits{}, nil, nil); !errors.Is(err, ErrDatasetUnreadable) {
			t.Fatalf("fifo: %v", err)
		}
	}
}
