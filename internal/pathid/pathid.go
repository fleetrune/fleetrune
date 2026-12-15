// Package pathid decides whether a path lies inside a directory by file
// identity (device and inode, via os.SameFile), not by comparing path
// strings. String comparison misses a second spelling of the same directory:
// a different letter case on a case-insensitive filesystem (macOS APFS and
// HFS+, Windows NTFS), a symlink, or a bind mount of the directory itself
// or one of its ancestors. A bind mount of a subdirectory of dir elsewhere
// is not recognised: its parent chain never passes through dir.
//
// It touches only metadata (stat) of the path, its ancestors and the
// directory; it never reads a scan target's contents, which stays the job of
// internal/fsread.
package pathid

import (
	"os"
	"path/filepath"
)

// Inside reports whether path is dir itself or lies anywhere below it.
// Symbolic links in path are resolved first, so the walk up the parent
// chain follows the physical tree. A path that does not exist yet is judged
// by its nearest existing ancestor. ok is false when dir or every ancestor of
// path cannot be examined; callers treat that as "cannot tell" and let the
// later open report the real problem.
func Inside(path, dir string) (inside, ok bool) {
	di, err := os.Stat(dir)
	if err != nil || !di.IsDir() {
		return false, false
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return false, false
	}
	p := resolveExisting(abs)
	checked := false
	for {
		if fi, err := os.Stat(p); err == nil {
			checked = true
			if os.SameFile(fi, di) {
				return true, true
			}
		}
		parent := filepath.Dir(p)
		if parent == p {
			return false, checked
		}
		p = parent
	}
}

// IsHome reports whether path is the current user's home directory ($HOME).
// Messages use it to avoid printing the directory's name, which is usually
// the account name.
func IsHome(path string) bool {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return false
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	if abs == filepath.Clean(home) {
		return true
	}
	a, err := os.Stat(abs)
	if err != nil {
		return false
	}
	h, err := os.Stat(home)
	return err == nil && os.SameFile(a, h)
}

// resolveExisting resolves symlinks in the longest existing prefix of abs and
// re-appends the rest.
func resolveExisting(abs string) string {
	rest := ""
	p := abs
	for {
		if real, err := filepath.EvalSymlinks(p); err == nil {
			if rest == "" {
				return real
			}
			return filepath.Join(real, rest)
		}
		parent := filepath.Dir(p)
		if parent == p {
			return abs
		}
		if rest == "" {
			rest = filepath.Base(p)
		} else {
			rest = filepath.Join(filepath.Base(p), rest)
		}
		p = parent
	}
}
