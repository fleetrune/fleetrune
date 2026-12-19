//go:build unix

package outdir

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// maxDepth bounds the walk up the parent chain.
const maxDepth = 4096

// walkUp opens path as a directory (for search only, so a directory above
// it that its owner may enter but not list does not stop the walk) and
// calls visit for it and for each directory above it, reached by handle
// (openat "..") rather than by path, up to the filesystem root. visit
// returning false ends the walk. walkUp returns false when the walk could
// not be completed.
func walkUp(path string, visit func(fd, level int, st *unix.Stat_t) bool) bool {
	fd, err := unix.Open(path, dirSearch|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer func() { unix.Close(fd) }()
	for level := range maxDepth {
		var cur unix.Stat_t
		if unix.Fstat(fd, &cur) != nil {
			return false
		}
		if !visit(fd, level, &cur) {
			return true
		}
		parent, err := unix.Openat(fd, "..", dirSearch|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return false
		}
		var up unix.Stat_t
		if unix.Fstat(parent, &up) != nil {
			unix.Close(parent)
			return false
		}
		unix.Close(fd)
		fd = parent
		if up.Dev == cur.Dev && up.Ino == cur.Ino { // reached /
			return true
		}
	}
	return false
}

// sameDir reports whether st is the directory described by held.
func sameDir(st *unix.Stat_t, held os.FileInfo) bool {
	hs, ok := held.Sys().(*syscall.Stat_t)
	return ok && uint64(st.Dev) == uint64(hs.Dev) && uint64(st.Ino) == uint64(hs.Ino)
}

// checkSecure refuses the held directory when other users could write into
// it or replace it: it must belong to the effective user and not be
// writable by group or others, and every directory above it must pass
// secureAbove. The walk starts from path and first proves that it is still
// the held directory; a walk that cannot be completed is refused.
func checkSecure(path string, held os.FileInfo) error {
	var bad error
	ok := walkUp(path, func(_, level int, st *unix.Stat_t) bool {
		switch {
		case level == 0 && !sameDir(st, held):
			bad = ErrNotWritable // the path no longer names the held directory
		case level == 0 && uint64(st.Uid) != uint64(os.Geteuid()):
			bad = ErrNotOwned
		case level == 0 && st.Mode&0o022 != 0:
			bad = ErrWritableByOthers
		case level > 0 && !secureAbove(st):
			bad = ErrAncestorUnsafe
		}
		return bad == nil
	})
	if bad != nil {
		return bad
	}
	if !ok {
		return ErrAncestorUnsafe
	}
	return nil
}

// checkSecureParent applies the rule for the directories above the output
// directory to dir (its parent, before the output directory is created) and
// everything above it.
func checkSecureParent(dir string) error {
	bad := false
	if !walkUp(dir, func(_, _ int, st *unix.Stat_t) bool { bad = !secureAbove(st); return !bad }) || bad {
		return ErrAncestorUnsafe
	}
	return nil
}

// secureAbove reports whether a directory above the output directory keeps
// other users from renaming or replacing what is below it: it belongs to
// the effective user or root, and it is not writable by group or others
// unless it has the sticky bit (as /tmp has), where users can rename only
// their own entries.
func secureAbove(st *unix.Stat_t) bool {
	if uid := uint64(st.Uid); uid != 0 && uid != uint64(os.Geteuid()) {
		return false
	}
	return st.Mode&0o022 == 0 || st.Mode&unix.S_ISVTX != 0
}

// heldInside reports whether the directory held (the one Open keeps), walked
// up by handle (openat "..") rather than by path, is or lies below one of
// roots. The walk starts from path and first proves it is still the held
// directory. A walk that cannot be completed counts as inside: refuse when
// unsure.
func heldInside(path string, held os.FileInfo, roots []string) bool {
	var ids []unix.Stat_t
	for _, r := range roots {
		var st unix.Stat_t
		if unix.Stat(r, &st) == nil {
			ids = append(ids, st)
		}
	}
	inside := false
	ok := walkUp(path, func(_, level int, st *unix.Stat_t) bool {
		if level == 0 && !sameDir(st, held) {
			inside = true // the path no longer names the held directory
			return false
		}
		for _, id := range ids {
			if id.Dev == st.Dev && id.Ino == st.Ino {
				inside = true
				return false
			}
		}
		return true
	})
	return !ok || inside
}
