//go:build darwin

package fsread

import (
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	oNoatime = 0 // macOS has no per-open way to keep atime unchanged

	pathDirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NONBLOCK
	walkDirFlags = pathDirFlags
)

// probeFast reports whether O_NOFOLLOW_ANY can be trusted. It was added in
// macOS 11 (Darwin 20); older kernels ignore unknown open flags, which would
// silently follow intermediate symlinks, so the kernel version is checked
// rather than only trying the flag.
func probeFast(rootfd int) bool {
	var u unix.Utsname
	if unix.Uname(&u) != nil {
		return false
	}
	release := unix.ByteSliceToString(u.Release[:])
	major, err := strconv.Atoi(strings.SplitN(release, ".", 2)[0])
	if err != nil || major < 20 {
		return false
	}
	fd, err := openat(rootfd, ".", pathDirFlags|unix.O_NOFOLLOW_ANY)
	if err != nil {
		return false
	}
	unix.Close(fd)
	return true
}

// fastOpen opens rel with one openat call; O_NOFOLLOW_ANY makes the kernel
// fail with ELOOP on a symlink in any component, the last one included.
// Since rel has no ".." and is relative, resolution cannot leave the root.
// The kernel rejects O_NOFOLLOW together with O_NOFOLLOW_ANY (EINVAL).
func (r *Root) fastOpen(rel string, flags int) (fd int, ok bool, err error) {
	fd, err = openat(r.fd, rel, (flags&^unix.O_NOFOLLOW)|unix.O_NOFOLLOW_ANY)
	return fd, true, err
}
