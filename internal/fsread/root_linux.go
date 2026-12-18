//go:build linux

package fsread

import "golang.org/x/sys/unix"

const (
	// O_NOATIME keeps reads from updating access times. The kernel allows it
	// only for the file's owner (or CAP_FOWNER); openNoatime retries without.
	oNoatime = unix.O_NOATIME

	// Handles used only as the dirfd of *at calls need no read permission
	// and cannot be read from. openat2 rejects any other flag with O_PATH.
	pathDirFlags = unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC

	// Flags for each intermediate directory in the fallback walk.
	walkDirFlags = pathDirFlags

	resolveFlags = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS

	maxRetry = 16 // retries of a fast-path open that reports a race
)

// probeFast reports whether openat2 with the resolve flags works here. It is
// missing before Linux 5.6 and some seccomp profiles refuse it.
func probeFast(rootfd int) bool {
	how := unix.OpenHow{Flags: uint64(pathDirFlags), Resolve: resolveFlags}
	fd, err := retryEINTR(func() (int, error) { return unix.Openat2(rootfd, ".", &how) })
	if err != nil {
		return false
	}
	unix.Close(fd)
	return true
}

// fastOpen opens rel with a single openat2 call that the kernel confines
// below the root and fails with ELOOP on any symlink. ok is false when the
// caller should use the walk instead.
func (r *Root) fastOpen(rel string, flags int) (fd int, ok bool, err error) {
	// O_NOFOLLOW is left out on purpose: with O_PATH it would make openat2
	// return a handle on a trailing symlink instead of failing.
	how := unix.OpenHow{Flags: uint64(flags &^ unix.O_NOFOLLOW), Resolve: resolveFlags}
	for range maxRetry {
		fd, err := unix.Openat2(r.fd, rel, &how)
		switch err {
		case nil:
			return fd, true, nil
		case unix.EINTR, unix.EAGAIN:
			// EAGAIN: a concurrent rename or mount raced the lookup.
			continue
		case unix.ENOSYS:
			r.fast.Store(false)
			return -1, false, nil
		default:
			return -1, true, err
		}
	}
	return -1, false, nil
}
