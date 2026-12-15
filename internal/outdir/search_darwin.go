package outdir

// dirSearch opens a directory for use as an openat/fstat anchor only
// (O_SEARCH is O_EXEC|O_DIRECTORY in <sys/fcntl.h>): it needs search
// permission, not read permission.
const dirSearch = 0x40000000
