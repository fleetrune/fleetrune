// Package safeopen opens the few files FleetRune reads from outside a scan
// root (the advisory dataset, inventory files, the fetcher's --in feed and
// the scan-all --sites-file) without the check-then-open race of os.Stat
// followed by os.Open.
//
// The file is opened non-blocking and without following a final symbolic
// link, and the open handle (not the path) is checked: a FIFO swapped in
// between a check and the open can therefore never block the process, and a
// device, socket, directory or symlink is refused. Errors are sentinels that
// carry no path or OS error text.
package safeopen

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// Errors returned by Open. They name no path.
var (
	ErrNotExist   = errors.New("file not found")
	ErrNotRegular = errors.New("not a regular file")
	ErrUnreadable = errors.New("file could not be read")
	ErrTooLarge   = errors.New("file is larger than the limit")
	// ErrTooManyLinks: more than MaxLinks symbolic links in a row, or a loop.
	ErrTooManyLinks = errors.New("too many symbolic links")
)

// MaxLinks bounds the symbolic links Resolve follows from one path.
const MaxLinks = 8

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

// Open opens path read-only and returns the file and its fstat result. The
// final path element must not be a symbolic link and the opened file must be
// a regular file of at most maxBytes bytes (maxBytes <= 0: no limit).
func Open(path string, maxBytes int64) (*os.File, os.FileInfo, error) {
	f, err := openNoFollow(path)
	if err != nil {
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return nil, nil, ErrNotExist
		case isNotRegularErr(err):
			return nil, nil, ErrNotRegular
		}
		return nil, nil, ErrUnreadable
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, ErrUnreadable
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, nil, ErrNotRegular
	}
	if maxBytes > 0 && fi.Size() > maxBytes {
		f.Close()
		return nil, nil, ErrTooLarge
	}
	return f, fi, nil
}

// Names reads at most limit directory entries, without following a final
// link. The caller checks the location before asking for the listing.
func Names(path string, limit int) ([]string, error) {
	f, err := openNoFollow(path)
	if err != nil {
		return nil, ErrUnreadable
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.IsDir() {
		return nil, ErrNotRegular
	}
	names, err := f.Readdirnames(limit + 1)
	if err != nil && err != io.EOF {
		return nil, ErrUnreadable
	}
	if len(names) > limit {
		return nil, ErrTooLarge
	}
	return names, nil
}
