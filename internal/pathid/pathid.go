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
// On Unix, resolve symbolic links first to walk the physical tree. The
// Windows scanner refuses them. A path that does not exist yet is judged
// by its nearest existing ancestor. ok is false when dir or every ancestor of
// path cannot be examined; callers treat that as "cannot tell" and let the
// later open report the real problem.
func Inside(path, dir string) (inside, ok bool) {
	di, err := stat(dir)
	if err != nil || !di.IsDir() {
		return false, false
	}
	i, ok := Directories{di}.containing(path)
	return i >= 0, ok
}

// Directories keeps the identities of the roots of a scan-all run.
// Checking many site-specific files then needs one parent walk per
// file, instead of one walk per file and site.
type Directories []os.FileInfo

// Roots preserves the order of paths, including missing sites.
func Roots(paths []string) Directories {
	dirs := make(Directories, len(paths))
	for i, path := range paths {
		if fi, err := stat(path); err == nil && fi.IsDir() {
			dirs[i] = fi
		}
	}
	return dirs
}

// Containing returns the index of a directory containing path, or -1
// if none was found. As in Inside, the eventual open checks missing paths.
func (dirs Directories) Containing(path string) int {
	i, _ := dirs.containing(path)
	return i
}

func (dirs Directories) containing(path string) (int, bool) {
	abs, err := filepath.Abs(path)
	if err != nil || len(dirs) == 0 {
		return -1, false
	}
	p := resolveExisting(abs)
	checked := false
	for {
		if fi, err := stat(p); err == nil {
			checked = true
			for i, di := range dirs {
				if di != nil && os.SameFile(fi, di) {
					return i, true
				}
			}
		}
		parent := filepath.Dir(p)
		if parent == p {
			return -1, checked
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
	a, err := stat(abs)
	if err != nil {
		return false
	}
	h, err := stat(home)
	return err == nil && os.SameFile(a, h)
}
