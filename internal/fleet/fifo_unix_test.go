//go:build unix

package fleet

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestLoadRefusesFIFOWithoutBlocking proves Load opens non-blocking and
// refuses a FIFO or a symlink by inspecting the open handle.
func TestLoadRefusesFIFOWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "site.json")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip("mkfifo:", err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(filepath.Join(invDir, "acme-shop.json"), link); err != nil {
		t.Fatal(err)
	}
	done := make(chan []LoadError, 1)
	go func() { _, errs := Load([]string{fifo, link}); done <- errs }()
	select {
	case errs := <-done:
		if len(errs) != 2 || !errors.Is(errs[0].Err, ErrNotRegular) || !errors.Is(errs[1].Err, ErrNotRegular) {
			t.Errorf("errors = %v, want two not-regular errors", errs)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Load blocked on a FIFO")
	}
}
