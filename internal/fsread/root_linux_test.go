//go:build linux

package fsread

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestOpenat2Probe(t *testing.T) {
	r, err := Open(t.TempDir(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var u unix.Utsname
	unix.Uname(&u)
	t.Logf("kernel %s: openat2 fast path = %v", unix.ByteSliceToString(u.Release[:]), r.fast.Load())
}

// TestFastPathO_PATHSymlink guards against passing O_NOFOLLOW to openat2:
// with O_PATH it would return a handle on a trailing symlink.
func TestFastPathO_PATHSymlink(t *testing.T) {
	fx := newFixture(t, t.TempDir())
	r := openMode(t, resolveModes[0], fx.root, Options{})
	for _, rel := range []string{"linkdir", "linkdir-out", "dir/link-up"} {
		fd, _, err := r.fastOpen(rel, pathDirFlags|unix.O_NOFOLLOW)
		if err == nil {
			unix.Close(fd)
			t.Errorf("fastOpen(%q, O_PATH) opened a symlink", rel)
		}
	}
}

func atime(t *testing.T, p string) time.Time {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat(p, &st); err != nil {
		t.Fatal(err)
	}
	return time.Unix(st.Atim.Unix())
}

// TestNoAtime checks that reads leave the access time alone where the kernel
// allows O_NOATIME (the file's owner, which the test is).
func TestNoAtime(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	if err := os.WriteFile(p, []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	reset := func() {
		// atime older than mtime: relatime would update it on a plain read.
		if err := os.Chtimes(p, old, time.Now()); err != nil {
			t.Fatal(err)
		}
	}

	reset()
	if _, err := os.ReadFile(p); err != nil {
		t.Fatal(err)
	}
	if atime(t, p).Equal(old) {
		t.Skip("filesystem does not update atime on read (noatime mount); nothing to compare")
	}

	forModes(t, func(t *testing.T, m resolveMode) {
		reset()
		r := openMode(t, m, dir, Options{})
		if _, err := r.ReadAll("f", 100); err != nil {
			t.Fatal(err)
		}
		if _, _, err := r.ReadHead("f", 2); err != nil {
			t.Fatal(err)
		}
		if got := atime(t, p); !got.Equal(old) {
			t.Errorf("atime changed to %v", got)
		}
	})
}
