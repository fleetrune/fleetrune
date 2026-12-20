// Package optionfile reads the small files a user names on the command line,
// such as --accepted and --exploited. They are read whole, with a size limit,
// and must lie outside every directory to be scanned, so that a site can
// never supply them.
package optionfile

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/fleetrune/fleetrune/internal/pathid"
	"github.com/fleetrune/fleetrune/internal/safeopen"
)

// InsideError says that the file lies inside a directory to be scanned.
type InsideError struct{ Root int } // index into the roots given

func (*InsideError) Error() string { return "the file must be outside the scan directory" }

// Read returns the content of the file at path and the path it was read from,
// which is the file at the end of any symbolic links. The location is checked
// by file identity. Errors are *InsideError or those of package safeopen.
func Read(path string, roots []string, max int64) (data []byte, resolved string, err error) {
	resolved, err = safeopen.Resolve(path)
	if err != nil {
		// A path that cannot be resolved may still be inside a site by its
		// directory; say that first.
		if ierr := CheckOutside(path, roots); ierr != nil {
			return nil, "", ierr
		}
		return nil, "", err
	}
	data, resolved, _, err = read(resolved, roots, max)
	return data, resolved, err
}

// ReadNoFollow refuses a final link and returns the modification time
// from the handle used to read the file. On Unix check both the supplied
// directories and the resolved parent. A link below a site must not
// lead back out to an option file. Windows checks each handle on open.
func ReadNoFollow(path string, roots []string, max int64) ([]byte, string, time.Time, error) {
	if runtime.GOOS != "windows" {
		dir, base := filepath.Split(path)
		if dir == "" {
			dir = "."
		}
		if base == "" || base == "." || base == ".." {
			return nil, "", time.Time{}, safeopen.ErrNotRegular
		}
		real, err := outsideDir(dir, roots)
		if err != nil {
			return nil, "", time.Time{}, err
		}
		path = filepath.Join(real, base)
	}
	return read(path, roots, max)
}

// Resolve one Unix directory at a time. Do not clean away a link followed
// by ".." or follow a chain of links through a site and back out again.
func outsideDir(dir string, roots []string) (string, error) {
	parent := "."
	if filepath.IsAbs(dir) {
		parent = "/"
	}
	links := 0
	for dir != "" {
		var part string
		part, dir, _ = strings.Cut(dir, "/")
		if part == "" || part == "." {
			continue
		}
		next := filepath.Join(parent, part)
		info, err := os.Lstat(next)
		if err != nil {
			return "", safeopen.ErrUnreadable
		}
		if info.IsDir() {
			parent = next
			continue
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return "", safeopen.ErrNotRegular
		}
		if err := CheckOutside(parent, roots); err != nil {
			return "", err
		}
		if links == safeopen.MaxLinks {
			return "", safeopen.ErrTooManyLinks
		}
		links++
		to, err := os.Readlink(next)
		if err != nil {
			return "", safeopen.ErrUnreadable
		}
		if filepath.IsAbs(to) {
			parent = "/"
		}
		dir = to + "/" + dir
	}
	return parent, nil
}

func read(resolved string, roots []string, max int64) ([]byte, string, time.Time, error) {
	if err := CheckOutside(resolved, roots); err != nil {
		return nil, "", time.Time{}, err
	}
	f, info, err := safeopen.Open(resolved, max)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, "", time.Time{}, safeopen.ErrUnreadable
	}
	if int64(len(data)) > max {
		return nil, "", time.Time{}, safeopen.ErrTooLarge
	}
	return data, resolved, info.ModTime().UTC(), nil
}

// CheckOutside returns an *InsideError when path lies inside one of the roots.
func CheckOutside(path string, roots []string) error {
	for i, root := range roots {
		if inside, ok := pathid.Inside(path, root); ok && inside {
			return &InsideError{Root: i}
		}
	}
	return nil
}
