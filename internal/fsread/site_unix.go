//go:build linux || darwin

package fsread

// PossibleSite checks only the types of fixed WordPress directories on
// the way up from an accepted file. fd is borrowed from the caller.
// This catches a misplaced file in a standard or Bedrock tree. A saved
// inventory cannot tell us the root of a site with a custom layout.
func PossibleSite(fd int) bool {
	r := Root{fd: fd}
	for _, name := range []string{"wp-includes", "wp-content", "web/wp/wp-includes"} {
		kind, err := r.kind(name)
		if kind == KindDir || kind == KindSymlink || err != nil && err != ErrNotExist {
			return true
		}
	}
	return false
}
