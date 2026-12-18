//go:build windows

package safeopen

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestWindowsOpen(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "data.json")
	if err := os.WriteFile(p, []byte("ab"), 0o600); err != nil {
		t.Fatal(err)
	}
	if f, fi, err := Open(p, 2); err != nil || fi.Size() != 2 {
		t.Fatalf("Open = %v, %v", fi, err)
	} else {
		f.Close()
	}
	for _, tc := range []struct {
		path string
		want error
	}{{p, ErrTooLarge}, {dir, ErrNotRegular}, {p + ":stream", ErrNotRegular}, {"NUL", ErrNotRegular}, {p + ".missing", ErrNotExist}} {
		if f, _, err := Open(tc.path, 1); f != nil || err != tc.want {
			t.Errorf("Open(%q) = %v, %v", tc.path, f, err)
		}
	}
}

func TestWindowsLinkSwap(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "data.json")
	if err := os.WriteFile(p, []byte("ab"), 0o600); err != nil {
		t.Fatal(err)
	}
	resolved, err := Resolve(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(p, p+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(p+".old", p); err != nil {
		if errors.Is(err, syscall.ERROR_PRIVILEGE_NOT_HELD) {
			t.Skip("creating symlinks needs Developer Mode or the symlink privilege")
		}
		t.Fatal(err)
	}
	if f, _, err := Open(resolved, 0); f != nil || err != ErrNotRegular {
		t.Fatalf("Open after swap = %v, %v", f, err)
	}
	if _, err := Resolve(p); err != ErrNotRegular {
		t.Errorf("Resolve(link) = %v", err)
	}
}
