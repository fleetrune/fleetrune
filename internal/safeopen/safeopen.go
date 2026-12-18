// Package safeopen opens the few files FleetRune reads from outside a scan
// root (the advisory dataset, inventory files, the fetcher's --in feed and
// the scan-all --sites-file) without the check-then-open race of os.Stat
// followed by os.Open.
//
// On Unix the file is opened non-blocking and without following a final symbolic
// link, and the open handle (not the path) is checked: a FIFO swapped in
// between a check and the open can therefore never block the process, and a
// device, socket, directory or symlink is refused. Errors are sentinels that
// carry no path or OS error text. Windows checks the open handle for
// reparse points. The Windows scanner does this for each parent too.
package safeopen

import (
	"errors"
	"io"
	"io/fs"
	"os"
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
