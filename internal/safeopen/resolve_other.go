//go:build !windows

package safeopen

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// Resolve follows the symbolic links of path's final element (for example
// advisories.json -> advisories-2026-12-15.json) and returns the path of
// the file at the end: its directory with every link resolved, and a final
// element that is not a symbolic link. It reads links only (lstat and
// readlink) and opens nothing.
//
// Callers check the returned path and pass it, not the original, to Open:
// Open follows no final link, so a link swapped in after the check is
// refused instead of being followed somewhere unchecked.
func Resolve(path string) (string, error) {
	p := path
	for hops := 0; ; hops++ {
		fi, err := os.Lstat(p)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return "", ErrNotExist
		case err != nil:
			return "", ErrUnreadable
		case fi.Mode()&fs.ModeSymlink == 0:
			dir, err := filepath.EvalSymlinks(filepath.Dir(p))
			if err != nil {
				return "", ErrUnreadable
			}
			return filepath.Join(dir, filepath.Base(p)), nil
		case hops == MaxLinks:
			return "", ErrTooManyLinks
		}
		target, err := os.Readlink(p)
		if err != nil {
			return "", ErrUnreadable
		}
		if !filepath.IsAbs(target) {
			// Joined without cleaning: ".." after a symlinked directory means
			// the parent of the directory it points to, as the kernel reads it.
			target = filepath.Dir(p) + string(filepath.Separator) + target
		}
		p = target
	}
}
