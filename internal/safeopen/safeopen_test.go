//go:build unix

package safeopen

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestOpen covers each outcome of Open: a regular file is opened and
// fstat'ed; everything else is refused with a sentinel that names no path.
func TestOpen(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "data.json")
	if err := os.WriteFile(regular, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(regular, filepath.Join(dir, "link.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Unix socket paths are limited to about 100 bytes; use a short dir.
	sockDir, err := os.MkdirTemp("", "so")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)
	sock := filepath.Join(sockDir, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	f, fi, err := Open(regular, 10)
	if err != nil {
		t.Fatalf("regular file at the limit: %v", err)
	}
	if fi.Size() != 10 || !fi.Mode().IsRegular() {
		t.Errorf("fstat result: size %d mode %v", fi.Size(), fi.Mode())
	}
	f.Close()
	if f, _, err := Open(regular, 0); err != nil {
		t.Errorf("no limit: %v", err)
	} else {
		f.Close()
	}

	cases := []struct {
		name string
		path string
		max  int64
		want error
	}{
		{"missing", filepath.Join(dir, "nope.json"), 0, ErrNotExist},
		{"over the limit", regular, 9, ErrTooLarge},
		{"final symlink", filepath.Join(dir, "link.json"), 0, ErrNotRegular},
		{"directory", filepath.Join(dir, "sub"), 0, ErrNotRegular},
		{"fifo", filepath.Join(dir, "fifo"), 0, ErrNotRegular},
		{"socket", sock, 0, ErrNotRegular},
		{"device", "/dev/null", 0, ErrNotRegular},
	}
	for _, c := range cases {
		done := make(chan error, 1)
		go func() {
			f, _, err := Open(c.path, c.max)
			if f != nil {
				f.Close()
			}
			done <- err
		}()
		select {
		case err := <-done:
			if !errors.Is(err, c.want) {
				t.Errorf("%s: got %v, want %v", c.name, err, c.want)
			}
			if err != nil && strings.Contains(err.Error(), dir) {
				t.Errorf("%s: error names the path: %v", c.name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: Open blocked", c.name)
		}
	}
}

// TestOpenUnreadable: a file without read permission gives ErrUnreadable,
// not a raw OS error.
func TestOpenUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads files regardless of mode")
	}
	p := filepath.Join(t.TempDir(), "secret.json")
	if err := os.WriteFile(p, []byte("{}"), 0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Open(p, 0); !errors.Is(err, ErrUnreadable) {
		t.Errorf("got %v, want ErrUnreadable", err)
	}
}

// TestResolve: symbolic links are followed to the file they name, at most
// MaxLinks of them, with "..", relative targets and symlinked directories
// resolved as the kernel does; the result itself is not a link, so Open
// (which refuses links) opens exactly the file that was resolved.
func TestResolve(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dir, "sub")
	os.Mkdir(sub, 0o700)
	real := filepath.Join(dir, "advisories-2026-12-15.json")
	if err := os.WriteFile(real, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := func(name, target string) string {
		p := filepath.Join(dir, name)
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// A symlinked directory whose link target has "..": /dir/alias -> sub/..,
	// so alias/x is dir/x and not sub/x.
	link("alias", "sub/..")
	prev := real
	for i := 1; i <= MaxLinks+1; i++ {
		prev = link("hop"+string(rune('0'+i)), filepath.Base(prev))
	}
	link("loop1", "loop2")
	link("loop2", "loop1")
	link("dangling", "nope.json")
	syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o600)

	for _, c := range []struct {
		name, path, want string
		err              error
	}{
		{"not a link", real, real, nil},
		{"relative target", link("advisories.json", filepath.Base(real)), real, nil},
		{"absolute target", link("abs.json", real), real, nil},
		{"through a symlinked directory with ..", filepath.Join(dir, "alias", filepath.Base(real)), real, nil},
		{"MaxLinks links", filepath.Join(dir, "hop"+string(rune('0'+MaxLinks))), real, nil},
		{"MaxLinks+1 links", filepath.Join(dir, "hop"+string(rune('0'+MaxLinks+1))), "", ErrTooManyLinks},
		{"loop", filepath.Join(dir, "loop1"), "", ErrTooManyLinks},
		{"dangling", filepath.Join(dir, "dangling"), "", ErrNotExist},
		{"missing", filepath.Join(dir, "nope.json"), "", ErrNotExist},
		{"missing directory", filepath.Join(dir, "nodir", "x.json"), "", ErrNotExist},
		{"link to a FIFO", link("fifo.json", "fifo"), filepath.Join(dir, "fifo"), nil},
	} {
		got, err := Resolve(c.path)
		if got != c.want || !errors.Is(err, c.err) {
			t.Errorf("%s: Resolve = %q, %v; want %q, %v", c.name, got, err, c.want, c.err)
		}
		if err != nil && strings.Contains(err.Error(), dir) {
			t.Errorf("%s: error names the path: %v", c.name, err)
		}
	}
	// The FIFO is refused without blocking once opened.
	done := make(chan error, 1)
	go func() { _, _, err := Open(filepath.Join(dir, "fifo"), 0); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotRegular) {
			t.Errorf("open resolved FIFO: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Open blocked on a FIFO")
	}
}
