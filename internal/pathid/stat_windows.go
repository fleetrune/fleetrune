//go:build windows

package pathid

import (
	"os"

	"github.com/fleetrune/fleetrune/internal/safeopen"
)

// The scanner refuses reparse points in both paths. EvalSymlinks and
// os.Stat would follow them before the confined open got a say.
func resolveExisting(abs string) string     { return abs }
func stat(path string) (os.FileInfo, error) { return safeopen.Stat(path) }
