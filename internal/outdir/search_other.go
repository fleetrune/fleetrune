//go:build unix && !linux && !darwin

package outdir

import "golang.org/x/sys/unix"

// dirSearch falls back to a read-only open on other Unix systems (which the
// scanner does not support).
const dirSearch = unix.O_RDONLY
