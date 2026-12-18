//go:build !unix && !windows

package safeopen

import (
	"io/fs"
	"os"
)

// openNoFollow refuses a final symbolic link with Lstat before opening.
// Open checks the opened handle again.
func openNoFollow(path string) (*os.File, error) {
	li, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if li.Mode()&fs.ModeSymlink != 0 {
		return nil, errNotRegular
	}
	return os.Open(path)
}

var errNotRegular = ErrNotRegular

func isNotRegularErr(err error) bool { return err == errNotRegular }
