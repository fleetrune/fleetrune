//go:build unix

package safeopen

import (
	"errors"
	"os"
	"syscall"
)

// openNoFollow opens with O_NONBLOCK (a FIFO opens at once instead of
// waiting for a writer; regular files ignore the flag) and O_NOFOLLOW (a
// final symlink fails with ELOOP).
func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
}

func isNotRegularErr(err error) bool {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	// ELOOP: a final symlink. EMLINK: the same on some BSDs. ENXIO: a socket
	// or a FIFO without readers on some systems. EISDIR, ENODEV, EOPNOTSUPP:
	// directories and special files.
	switch errno {
	case syscall.ELOOP, syscall.EMLINK, syscall.ENXIO, syscall.EISDIR, syscall.ENODEV, syscall.EOPNOTSUPP:
		return true
	}
	return false
}
