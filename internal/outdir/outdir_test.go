package outdir

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestValidName(t *testing.T) {
	for _, ok := range []string{"acme.json", "acme-2.json", "a.b_c.json", "_x.json", "9.json"} {
		if !ValidName(ok) {
			t.Errorf("ValidName(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", ".json", ".acme.json", "-x.json", "a/b.json", "../x.json", "a b.json", "acme.txt", "acme", "ä.json",
		strings.Repeat("x", MaxNameLen) + ".json", "a\x00.json", "x.json/"} {
		if ValidName(bad) {
			t.Errorf("ValidName(%q) = true", bad)
		}
	}
}

func TestOpenAndWrite(t *testing.T) {
	base := t.TempDir()
	out := filepath.Join(base, "out")
	d, err := Open(out, []string{filepath.Join(base, "site")})
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(out)
	if err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("created mode = %v, %v; want 0700", st.Mode().Perm(), err)
	}
	if err := d.Write("acme.json", []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := d.Write("acme.json", []byte("two")); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(out, "acme.json"))
	if string(b) != "two" {
		t.Errorf("content = %q", b)
	}
	fi, _ := os.Stat(filepath.Join(out, "acme.json"))
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("file mode = %v, want 0600", fi.Mode().Perm())
	}
	entries, _ := os.ReadDir(out)
	if len(entries) != 1 {
		t.Errorf("leftover files: %v", entries)
	}
	if err := d.Write("../escape.json", nil); !errors.Is(err, ErrBadName) {
		t.Errorf("path name accepted: %v", err)
	}
}

func TestWriteReplacesSymlinkWithoutFollowing(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "victim.txt")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(base, "out")
	d, err := Open(out, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(out, "acme.json")); err != nil {
		t.Skip("symlinks not available:", err)
	}
	if err := d.Write("acme.json", []byte("new")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Errorf("write followed the symlink: victim = %q", b)
	}
	if fi, _ := os.Lstat(filepath.Join(out, "acme.json")); fi.Mode()&os.ModeSymlink != 0 {
		t.Error("symlink still in place")
	}
}

func TestOpenRefusals(t *testing.T) {
	base := t.TempDir()
	site := filepath.Join(base, "site")
	if err := os.MkdirAll(filepath.Join(site, "wp-content"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"root itself":     site,
		"inside root":     filepath.Join(site, "wp-content"),
		"new inside root": filepath.Join(site, "new"),
	} {
		if _, err := Open(path, []string{site}); !errors.Is(err, ErrInsideRoot) {
			t.Errorf("%s: %v, want ErrInsideRoot", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(site, "new")); err == nil {
		t.Error("a directory was created inside the root")
	}
	// The same directory through a symlink.
	link := filepath.Join(base, "link")
	if err := os.Symlink(site, link); err == nil {
		if _, err := Open(filepath.Join(link, "out"), []string{site}); !errors.Is(err, ErrInsideRoot) {
			t.Errorf("via symlink: %v, want ErrInsideRoot", err)
		}
	}
	file := filepath.Join(base, "file")
	os.WriteFile(file, nil, 0o600)
	if _, err := Open(file, nil); !errors.Is(err, ErrNotDir) {
		t.Errorf("file: %v", err)
	}
	if _, err := Open(filepath.Join(base, "no", "such"), nil); !errors.Is(err, ErrParentMissing) {
		t.Errorf("missing parent: %v", err)
	}
	if _, err := Open("", nil); !errors.Is(err, ErrEmpty) {
		t.Errorf("empty: %v", err)
	}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		ro := filepath.Join(base, "ro")
		os.Mkdir(ro, 0o500)
		t.Cleanup(func() { os.Chmod(ro, 0o700) })
		if _, err := Open(ro, nil); !errors.Is(err, ErrNotWritable) {
			t.Errorf("read-only: %v", err)
		}
	}
}

// TestWriteUsesTheCheckedDirectory: Write goes into the directory Open
// checked, held open, not into whatever the path names later. Swapping
// --out for a symlink into a site during a run must not move the writes
// into the site.
func TestWriteUsesTheCheckedDirectory(t *testing.T) {
	base := t.TempDir()
	site := filepath.Join(base, "site")
	if err := os.MkdirAll(filepath.Join(site, "uploads"), 0o755); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(base, "shared", "out")
	if err := os.MkdirAll(out, 0o700); err != nil {
		t.Fatal(err)
	}
	d, err := Open(out, []string{site})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	moved := filepath.Join(base, "shared", "out-moved")
	if err := os.Rename(out, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(site, "uploads"), out); err != nil {
		t.Skip("symlinks not available:", err)
	}
	if err := d.Write("acme.json", []byte("x")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(site, "uploads", "acme.json")); err == nil {
		t.Fatal("the inventory was written into the site")
	}
	if b, err := os.ReadFile(filepath.Join(moved, "acme.json")); err != nil || string(b) != "x" {
		t.Errorf("inventory not in the checked directory: %q, %v", b, err)
	}
}

// TestOpenRefusesDirectoryInsideRootByIdentity: the inside-a-site check
// also holds for the directory actually opened (walked up by handle).
func TestOpenChecksOpenedDirectory(t *testing.T) {
	base := t.TempDir()
	site := filepath.Join(base, "site")
	if err := os.MkdirAll(filepath.Join(site, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(site, "a", "b"), []string{site}); !errors.Is(err, ErrInsideRoot) {
		t.Errorf("Open inside the site: %v", err)
	}
}

// TestCheckWritesNothing: Check (scan-all --dry-run) applies Open's rules
// but creates neither the directory nor a probe file.
func TestCheckWritesNothing(t *testing.T) {
	base := t.TempDir()
	missing := filepath.Join(base, "new")
	if exists, err := Check(missing, nil); err != nil || exists {
		t.Errorf("missing: exists %v, %v", exists, err)
	}
	if _, err := os.Lstat(missing); err == nil {
		t.Error("Check created the directory")
	}
	out := filepath.Join(base, "out")
	if err := os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(out)
	if exists, err := Check(out, nil); err != nil || !exists {
		t.Errorf("existing: exists %v, %v", exists, err)
	}
	after, _ := os.Stat(out)
	if !before.ModTime().Equal(after.ModTime()) {
		t.Error("Check changed the directory")
	}
	site := filepath.Join(base, "site")
	os.Mkdir(site, 0o700)
	if _, err := Check(filepath.Join(site, "out"), []string{site}); !errors.Is(err, ErrInsideRoot) {
		t.Errorf("inside a root: %v", err)
	}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		os.Chmod(out, 0o500)
		if _, err := Check(out, nil); !errors.Is(err, ErrNotWritable) {
			t.Errorf("read-only directory: %v", err)
		}
		os.Chmod(out, 0o700)
	}
}
