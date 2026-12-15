package outdir

import "golang.org/x/sys/unix"

// dirSearch opens a directory for use as an openat/fstat anchor only: it
// needs search (execute) permission, not read permission.
const dirSearch = unix.O_PATH
