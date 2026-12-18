// # On-disk implementation (Open, Root)
//
// On Linux and macOS Open resolves the root argument exactly once. The
// kernel follows symbolic links in it (deploy tools point "current" at a release
// directory) while opening a directory handle. Everything after that is
// resolved relative to that handle, never by path string, and no symbolic
// link below the root is followed in any path component:
//
//   - Linux: openat2(2) with RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|
//     RESOLVE_NO_MAGICLINKS. When openat2 is missing (kernels before 5.6) or
//     filtered (seccomp), a per-component walk with openat(2) and O_NOFOLLOW
//     is used instead. Intermediate directories are opened with O_PATH.
//   - macOS: openat(2) with O_NOFOLLOW_ANY, which refuses a symbolic link in
//     any component, with the same per-component O_NOFOLLOW walk as fallback.
//
// Files are opened O_RDONLY|O_CLOEXEC|O_NONBLOCK, never with a write or
// create flag (a request for one panics). The entry type is checked with
// fstatat(AT_SYMLINK_NOFOLLOW) before opening, so FIFOs, sockets and
// devices are normally never opened, and again with fstat on the opened
// handle, so a swap between the two checks is caught. O_NONBLOCK keeps a
// FIFO swapped in during that window from blocking the open. On Linux
// O_NOATIME is tried first and dropped when the kernel refuses it (EPERM:
// the file belongs to another user).
//
// Open refuses, with ErrUnsafePath, the filesystem root (and macOS's
// /System/Volumes/Data), the home directory of the current user and any
// directory above it. The home directory is found without the password
// database: $HOME when it is absolute, /root, and any direct child of /home,
// /Users, /var/home or /usr/home that the effective user owns; those parents
// and everything above them are refused too. Everything is compared by
// device and inode, symlinks resolved, so an unset or different HOME does not
// turn the guard off.
//
// # Windows (tools/windowsbuild)
//
// The pinned x/sys/windows imports net for SocketAddress.IP. The build
// helper leaves that method out of a private copy and checks the package
// graph. A plain Windows build, like any build without a confined reader,
// refuses Open with errors.ErrUnsupported and ErrUnsafePath.
//
// QueryDosDevice must name a local disk volume. Only its root is opened
// by absolute NT name. Refuse non-NTFS volumes, network and device paths
// and substituted drives. Walk even the path to the site one component at
// a time with NtCreateFile and OBJECT_ATTRIBUTES.RootDirectory. A rename
// cannot redirect the next open to a replacement directory. An empty name
// reopens the directory itself for a fresh enumeration.
//
// FILE_OPEN never creates. Request read attributes, synchronization and,
// for a read or a listing, read data or list directory. Share read, write
// and delete so that a scan does not lock out a deployment. Ask for no
// recall. FILE_OPEN_REPARSE_POINT opens the point itself. Check the disk
// type and attributes on that same handle before use. Reject every reparse
// tag, including junctions and volume mounts. Readdir also checks the raw
// attribute, since a reparse point need not have ModeSymlink. The byte,
// entry and time limits are shared with Unix.
//
// No .., stream names (colon), DOS devices, trailing spaces or dots. The
// NT walk handles long paths one name at a time (255 UTF-16 code units,
// 4096 bytes for a relative path). Ask for case-insensitive lookup. Compare
// each opened name with its normalized long name ignoring case, so even
// a short alias without a tilde is refused. Keep directory entries as
// spelled on disk. The plugin check still looks for the exact suffix .php.
// The guard against scanning too much checks drive roots, Users and its
// immediate children, the account profile and USERPROFILE and their parents.
//
// # Residual risks
//
// These are not prevented by this package. For high-assurance use, scan a
// sanitized, immutable snapshot in an isolated environment (docs/security/isolation.md).
//
//   - Hard links: a hard link inside the root to a file elsewhere on the same
//     filesystem is an ordinary regular file and is read. Creating one needs
//     write access to the tree and, on Linux with protected_hardlinks, read
//     access to the target or ownership of it.
//   - Unix mounts: a filesystem mounted below the root (including bind
//     mounts) is entered like any directory. Mount points are not detected.
//   - Concurrent mutation: a tree that changes during a scan can give
//     inconsistent results (a file read from one release, its sibling from
//     the next; an entry listed that is gone when read). Confinement holds
//     regardless; consistency does not.
//   - Unix device opens in a race: a device node swapped in between the type check
//     and the open is opened (with O_NONBLOCK) before fstat rejects it. Open
//     side effects of some devices may occur. Creating device nodes needs
//     privilege.
//   - Account permissions: the process reads with the full permissions of the
//     account that runs it. Confinement limits which paths are opened, not
//     what that account may read elsewhere through other means.
//   - Metadata side effects: access times may still change where O_NOATIME is
//     unavailable or refused, and reads affect caches and storage load.
//   - Deadline: the deadline is checked between system calls. A single call
//     that blocks in the kernel (for example on a hung network filesystem)
//     is not interrupted; use an external watchdog or isolation for that.
//   - On macOS, intermediate directories are opened for reading, so a path
//     below a directory with search but no read permission is reported as
//     ErrPermission even though a plain open would succeed.
package fsread
