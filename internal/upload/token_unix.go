//go:build unix

package upload

import (
	"os"
	"syscall"
)

// checkPrivate: owned by this user or root, and nothing for group or others.
func checkPrivate(fi os.FileInfo) error {
	if fi.Mode().Perm()&0o077 != 0 {
		return ErrTokenFileMode
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return ErrTokenFileOS
	}
	if st.Uid != 0 && int(st.Uid) != os.Geteuid() {
		return ErrTokenFileOwner
	}
	return nil
}
