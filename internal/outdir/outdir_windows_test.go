//go:build windows

package outdir

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsOutputRefused(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "out")
	for _, p := range []string{dir, missing} {
		if exists, err := Check(p, nil); exists || !errors.Is(err, errors.ErrUnsupported) {
			t.Errorf("Check = %v, %v", exists, err)
		}
		if d, err := Open(p, nil); d != nil || !errors.Is(err, errors.ErrUnsupported) {
			t.Errorf("Open = %v, %v", d, err)
		}
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Error("output directory created")
	}
}
