//go:build unix

package outdir

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// mkdir creates a directory with exactly mode (the umask cannot add bits,
// but it removes group/other write bits from os.Mkdir).
func mkdir(t *testing.T, path string, mode os.FileMode) string {
	t.Helper()
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestOpenRefusesSharedDirectory: other users must not be able to write into
// the output directory or move it (scan-all --out). The directory
// itself must belong to the current user and not be writable by group or
// others; every directory above it must belong to the current user or root
// and not be writable by group or others, unless it has the sticky bit.
func TestOpenRefusesSharedDirectory(t *testing.T) {
	base := t.TempDir()
	open := func(path string) error {
		d, err := Open(path, nil)
		if d != nil {
			d.Close()
		}
		return err
	}

	// The directory itself.
	for _, c := range []struct {
		mode os.FileMode
		want error
	}{
		{0o700, nil}, {0o755, nil}, {0o750, nil},
		{0o770, ErrWritableByOthers}, {0o777, ErrWritableByOthers}, {0o775, ErrWritableByOthers}, {0o702, ErrWritableByOthers},
		{os.ModeSticky | 0o777, ErrWritableByOthers}, // sticky does not help: others could add files
	} {
		p := mkdir(t, filepath.Join(base, "self-"+c.mode.String()), c.mode)
		if err := open(p); !errors.Is(err, c.want) {
			t.Errorf("out mode %v: %v, want %v", c.mode, err, c.want)
		}
	}

	// A directory above it: writable by group or others without the sticky
	// bit lets other users rename the output directory.
	for _, c := range []struct {
		mode os.FileMode
		want error
	}{
		{0o755, nil}, {os.ModeSticky | 0o777, nil}, {0o711, nil},
		{0o777, ErrAncestorUnsafe}, {0o775, ErrAncestorUnsafe}, {0o757, ErrAncestorUnsafe},
	} {
		parent := mkdir(t, filepath.Join(base, "parent-"+c.mode.String()), c.mode)
		existing := mkdir(t, filepath.Join(parent, "out"), 0o700)
		if err := open(existing); !errors.Is(err, c.want) {
			t.Errorf("existing out, parent mode %v: %v, want %v", c.mode, err, c.want)
		}
		missing := filepath.Join(parent, "new")
		if err := open(missing); !errors.Is(err, c.want) {
			t.Errorf("missing out, parent mode %v: %v, want %v", c.mode, err, c.want)
		}
		if _, err := os.Lstat(missing); c.want != nil && !errors.Is(err, os.ErrNotExist) {
			t.Errorf("parent mode %v: the output directory was created before it was refused", c.mode)
		}
		// Two levels up.
		sub := mkdir(t, filepath.Join(parent, "sub"), 0o700)
		if err := open(filepath.Join(sub, "deep")); !errors.Is(err, c.want) {
			t.Errorf("grandparent mode %v: %v, want %v", c.mode, err, c.want)
		}
	}

	// A trailing slash names the directory, as in a shell.
	if err := open(filepath.Join(base, "slash") + "/"); err != nil {
		t.Errorf("trailing slash: %v", err)
	}
}

// TestOpenRefusesOtherOwner: an existing directory, or one above it, that
// belongs to another user is refused whatever its mode. Creating one needs
// root.
func TestOpenRefusesOtherOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to create a directory of another user")
	}
	base := t.TempDir()
	own := mkdir(t, filepath.Join(base, "own"), 0o700)
	os.Chown(own, 65534, 65534)
	if _, err := Open(own, nil); !errors.Is(err, ErrNotOwned) {
		t.Errorf("out of another user: %v, want ErrNotOwned", err)
	}
	parent := mkdir(t, filepath.Join(base, "parent"), 0o755)
	os.Chown(parent, 65534, 65534)
	if _, err := Open(filepath.Join(parent, "new"), nil); !errors.Is(err, ErrAncestorUnsafe) {
		t.Errorf("parent of another user: %v, want ErrAncestorUnsafe", err)
	}
}
