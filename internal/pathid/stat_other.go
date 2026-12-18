//go:build !windows

package pathid

import (
	"os"
	"path/filepath"
)

func stat(path string) (os.FileInfo, error) { return os.Stat(path) }

// resolveExisting resolves symlinks in the longest existing prefix of abs and
// re-appends the rest.
func resolveExisting(abs string) string {
	rest := ""
	p := abs
	for {
		if real, err := filepath.EvalSymlinks(p); err == nil {
			if rest == "" {
				return real
			}
			return filepath.Join(real, rest)
		}
		parent := filepath.Dir(p)
		if parent == p {
			return abs
		}
		if rest == "" {
			rest = filepath.Base(p)
		} else {
			rest = filepath.Join(filepath.Base(p), rest)
		}
		p = parent
	}
}
