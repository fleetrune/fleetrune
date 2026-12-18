// Package optionfile reads the small files a user names on the command line,
// such as --accepted and --exploited. They are read whole, with a size limit,
// and must lie outside every directory to be scanned, so that a site can
// never supply them.
package optionfile

import (
	"io"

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
	return read(resolved, roots, max)
}

func read(resolved string, roots []string, max int64) ([]byte, string, error) {
	if err := CheckOutside(resolved, roots); err != nil {
		return nil, "", err
	}
	f, _, err := safeopen.Open(resolved, max)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, "", safeopen.ErrUnreadable
	}
	if int64(len(data)) > max {
		return nil, "", safeopen.ErrTooLarge
	}
	return data, resolved, nil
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
