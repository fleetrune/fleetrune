//go:build linux || darwin

package fsread

// golang.org/x/sys/unix is used because the standard library does not export
// openat(2) or fstatat(2) on darwin, nor openat2(2) and its RESOLVE_* flags on
// Linux. Without them, handle-relative opens that refuse symlinks in every
// component (S-05 in docs/security/threat-model.md) are not possible; os.Root follows symlinks that stay
// inside the root, which this package must not do.

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/fleetrune/fleetrune/internal/policy"
)

const (
	// Flags for opening a regular file for reading. O_NONBLOCK keeps an open
	// of a FIFO that was swapped in after the type check from blocking.
	fileFlags = unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK

	// Flags for opening a directory to enumerate it.
	dirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NONBLOCK

	// Any of these in a request is a programming error.
	writeFlags = unix.O_WRONLY | unix.O_RDWR | unix.O_CREAT | unix.O_TRUNC |
		unix.O_APPEND | unix.O_EXCL

	readChunk = 1 << 20 // largest single read(2)
	dirBatch  = 256     // names requested per directory read
	maxRetry  = 16      // retries of a fast-path open that reports a race
)

var errClosed = fmt.Errorf("fsread: root is closed: %w", ErrIO)

// Root is a confined, bounded, read-only view of one directory tree.
// It is safe for concurrent use.
type Root struct {
	fd       int
	deadline time.Time
	budget   int

	mu     sync.RWMutex // shared by operations, exclusive for Close
	closed bool

	bmu  sync.Mutex
	used int

	// fast is true while the platform's single-call confined open
	// (openat2 or O_NOFOLLOW_ANY) is usable.
	fast atomic.Bool
}

// Open opens root as a scan root. A symlink in root itself is resolved once
// by the kernel; nothing below the root is ever reached through a symlink.
func Open(root string, opts Options) (*Root, error) {
	if root == "" || strings.IndexByte(root, 0) >= 0 {
		return nil, ErrUnsafePath
	}
	if !opts.Deadline.IsZero() && !time.Now().Before(opts.Deadline) {
		return nil, ErrDeadline
	}
	budget := opts.MaxDirEntries
	if budget <= 0 || budget > policy.MaxDirEntries {
		budget = policy.MaxDirEntries
	}

	fd, err := retryEINTR(func() (int, error) {
		return unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	})
	if err != nil {
		if err == unix.ENOTDIR {
			// Either root names a non-directory or a component of it does.
			var st unix.Stat_t
			if unix.Stat(root, &st) == nil {
				return nil, ErrSpecial
			}
			return nil, ErrNotExist
		}
		return nil, mapErr(err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, mapErr(err)
	}
	if kindOf(uint32(st.Mode)) != KindDir {
		unix.Close(fd)
		return nil, ErrSpecial
	}
	if unsafeRoot(fd, &st) {
		unix.Close(fd)
		return nil, ErrUnsafePath
	}
	r := &Root{fd: fd, deadline: opts.Deadline, budget: budget}
	r.fast.Store(probeFast(fd))
	return r, nil
}

// systemRoots are directories that are a whole filesystem rather than a
// site: "/" and, on macOS, the data volume that "/" firmlinks into.
var systemRoots = []string{"/", "/System/Volumes/Data"}

// homeParents are the conventional parents of home directories. They are
// used in addition to $HOME, so that an unset, relative or different HOME
// (cron, systemd units, sudo, containers) does not turn the guard off.
// os/user is not used: with cgo it calls getpwuid_r through libc and NSS
// (which may contact a directory service), and without cgo it only reads
// /etc/passwd, so it adds nothing here that cannot be spoofed the same way.
var homeParents = []string{"/home", "/Users", "/var/home", "/usr/home"}

// unsafeRoot reports whether the opened directory (fd, st) is a place no
// WordPress site is scanned from: the filesystem root, the user's home
// directory, or a directory above it. Identity is by device and inode, so
// symlinks and case-insensitive names do not get around it. The checks:
//
//   - "/" and, on macOS, /System/Volumes/Data;
//   - $HOME (when it is an absolute path), as given and symlink-resolved,
//     and every directory above it;
//   - /root, and every conventional home parent (/home, /Users, /var/home,
//     /usr/home) and every directory above one of them;
//   - a direct child of a conventional home parent that is owned by the
//     effective user: the user's own home, whatever HOME says.
//
// It is a guard against mistakes, not the confinement boundary: a scan of
// any directory reads only the plan's paths.
func unsafeRoot(fd int, st *unix.Stat_t) bool {
	same := func(p string) bool {
		var s unix.Stat_t
		return unix.Stat(p, &s) == nil && s.Dev == st.Dev && s.Ino == st.Ino
	}
	for _, p := range systemRoots {
		if same(p) {
			return true
		}
	}
	var chains []string
	if home, err := os.UserHomeDir(); err == nil && filepath.IsAbs(home) {
		chains = append(chains, filepath.Clean(home))
		if resolved, err := filepath.EvalSymlinks(home); err == nil {
			chains = append(chains, resolved)
		}
	}
	chains = append(chains, "/root")
	chains = append(chains, homeParents...)
	for _, p := range chains {
		for {
			if same(p) {
				return true
			}
			parent := filepath.Dir(p)
			if parent == p {
				break
			}
			p = parent
		}
	}
	// The user's own home under a conventional parent: compare the opened
	// directory's parent (by handle, not by path) with each parent.
	if int(st.Uid) != os.Geteuid() {
		return false
	}
	var ps unix.Stat_t
	if unix.Fstatat(fd, "..", &ps, 0) != nil {
		return false
	}
	for _, p := range homeParents {
		var s unix.Stat_t
		if unix.Stat(p, &s) == nil && s.Dev == ps.Dev && s.Ino == ps.Ino {
			return true
		}
	}
	return false
}

// Close releases the root handle. Later calls return an error matching ErrIO.
func (r *Root) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	if err := unix.Close(r.fd); err != nil {
		return ErrIO
	}
	return nil
}

// begin runs the checks every operation starts with. On success the caller
// must call the returned function when done.
func (r *Root) begin(rel string) (func(), error) {
	r.mu.RLock()
	if r.closed {
		r.mu.RUnlock()
		return nil, errClosed
	}
	if err := r.checkDeadline(); err != nil {
		r.mu.RUnlock()
		return nil, err
	}
	if !ValidRel(rel) {
		r.mu.RUnlock()
		return nil, ErrUnsafePath
	}
	return r.mu.RUnlock, nil
}

func (r *Root) checkDeadline() error {
	if !r.deadline.IsZero() && !time.Now().Before(r.deadline) {
		return ErrDeadline
	}
	return nil
}

// Kind implements FS.
func (r *Root) Kind(rel string) (Kind, error) {
	done, err := r.begin(rel)
	if err != nil {
		return KindOther, err
	}
	defer done()
	return r.kind(rel)
}

func (r *Root) kind(rel string) (Kind, error) {
	if rel == "." {
		return KindDir, nil
	}
	dir, base := splitRel(rel)
	pfd, release, err := r.dirHandle(dir)
	if err != nil {
		return KindOther, err
	}
	defer release()
	var st unix.Stat_t
	if err := fstatat(pfd, base, &st); err != nil {
		return KindOther, mapErr(err)
	}
	return kindOf(uint32(st.Mode)), nil
}

// ReadHead implements FS.
func (r *Root) ReadHead(rel string, max int64) ([]byte, bool, error) {
	done, err := r.begin(rel)
	if err != nil {
		return nil, false, err
	}
	defer done()
	if max < 0 {
		max = 0
	}
	fd, _, err := r.openRegular(rel)
	if err != nil {
		return nil, false, err
	}
	defer unix.Close(fd)
	data, err := r.readBounded(fd, plusOne(max))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > max {
		return data[:max:max], true, nil
	}
	return data, false, nil
}

// ReadAll implements FS.
func (r *Root) ReadAll(rel string, max int64) ([]byte, error) {
	done, err := r.begin(rel)
	if err != nil {
		return nil, err
	}
	defer done()
	if max < 0 {
		max = 0
	}
	fd, size, err := r.openRegular(rel)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	if size > max {
		return nil, &SizeError{Size: size}
	}
	// The file may grow after fstat, so the read itself is bounded too.
	data, err := r.readBounded(fd, plusOne(max))
	if int64(len(data)) > max {
		err = &SizeError{Size: int64(len(data))}
	}
	if err != nil {
		if len(data) > 0 {
			return nil, &readError{err, int64(len(data))}
		}
		return nil, err
	}
	return data, nil
}

// ReadDir implements FS.
func (r *Root) ReadDir(rel string) ([]Entry, error) {
	done, err := r.begin(rel)
	if err != nil {
		return nil, err
	}
	defer done()

	var fd int
	if rel == "." {
		// A fresh handle: reading the root handle itself would move its
		// directory offset and break later listings of the root.
		fd, err = openNoatime(func(fl int) (int, error) { return openat(r.fd, ".", fl) }, dirFlags)
	} else {
		fd, err = openNoatime(func(fl int) (int, error) { return r.openBeneath(rel, fl) }, dirFlags)
	}
	if err != nil {
		if err == unix.ENOTDIR {
			// Tell "rel is not a directory" from "a parent is missing".
			k, kerr := r.kind(rel)
			switch {
			case kerr != nil:
				return nil, kerr
			case k == KindSymlink:
				return nil, ErrSymlink
			case k == KindFile:
				return nil, ErrWrongType
			default:
				return nil, ErrSpecial
			}
		}
		return nil, mapErr(err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, mapErr(err)
	}
	if kindOf(uint32(st.Mode)) != KindDir {
		unix.Close(fd)
		return nil, ErrSpecial
	}
	// os.File would hand a non-blocking descriptor to the poller.
	if err := unix.SetNonblock(fd, false); err != nil {
		unix.Close(fd)
		return nil, ErrIO
	}
	f := os.NewFile(uintptr(fd), "fsread-dir")
	defer f.Close()

	var out []Entry
	for {
		if err := r.checkDeadline(); err != nil {
			return nil, err
		}
		// With no budget left, ask for one name to learn whether the
		// listing is complete or cut short.
		n := min(r.remaining(), dirBatch)
		if n == 0 {
			n = 1
		}
		names, rerr := f.Readdirnames(n)
		if len(names) > 0 {
			granted := r.reserve(len(names))
			for _, name := range names[:granted] {
				if k, ok := entryKind(fd, name); ok {
					out = append(out, Entry{Name: name, Kind: k})
				}
			}
			if granted < len(names) {
				sortEntries(out)
				return out, ErrLimit
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return nil, ErrIO
		}
	}
	sortEntries(out)
	return out, nil
}

func (r *Root) remaining() int {
	r.bmu.Lock()
	defer r.bmu.Unlock()
	return r.budget - r.used
}

// reserve takes up to n entries from the budget and returns how many it got.
func (r *Root) reserve(n int) int {
	r.bmu.Lock()
	defer r.bmu.Unlock()
	n = min(n, r.budget-r.used)
	r.used += n
	return n
}

// entryKind reports the type of name in dirfd without following links.
// ok is false if the entry vanished after it was listed.
func entryKind(dirfd int, name string) (Kind, bool) {
	var st unix.Stat_t
	if err := fstatat(dirfd, name, &st); err != nil {
		if err == unix.ENOENT {
			return KindOther, false
		}
		// Unknown type: KindOther is never opened, which is the safe answer.
		return KindOther, true
	}
	return kindOf(uint32(st.Mode)), true
}

func sortEntries(es []Entry) {
	slices.SortFunc(es, func(a, b Entry) int { return strings.Compare(a.Name, b.Name) })
}

// openRegular opens rel for reading after checking, before and after the
// open, that it is a regular file. It returns the size from the handle.
func (r *Root) openRegular(rel string) (int, int64, error) {
	dir, base := splitRel(rel)
	pfd, release, err := r.dirHandle(dir)
	if err != nil {
		return -1, 0, err
	}
	defer release()

	// Type check before opening, so devices, FIFOs and sockets are not
	// opened at all in the normal case.
	var st unix.Stat_t
	if err := fstatat(pfd, base, &st); err != nil {
		return -1, 0, mapErr(err)
	}
	switch kindOf(uint32(st.Mode)) {
	case KindFile:
	case KindSymlink:
		return -1, 0, ErrSymlink
	case KindDir:
		return -1, 0, ErrWrongType
	default:
		return -1, 0, ErrSpecial
	}

	fd, err := openNoatime(func(fl int) (int, error) {
		return openat(pfd, base, fl|unix.O_NOFOLLOW)
	}, fileFlags)
	if err != nil {
		return -1, 0, mapErr(classifyOpenErr(pfd, base, err))
	}
	// Type check on the handle: catches a swap since the fstatat above.
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return -1, 0, mapErr(err)
	}
	if kindOf(uint32(st.Mode)) != KindFile {
		unix.Close(fd)
		return -1, 0, ErrSpecial
	}
	return fd, st.Size, nil
}

// dirHandle returns a handle on directory dir (root-relative) usable as the
// dirfd of *at calls, and a function that releases it.
func (r *Root) dirHandle(dir string) (int, func(), error) {
	if dir == "." {
		return r.fd, func() {}, nil
	}
	fd, err := r.openBeneath(dir, pathDirFlags)
	if err != nil {
		return -1, nil, mapErr(err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || kindOf(uint32(st.Mode)) != KindDir {
		unix.Close(fd)
		if err != nil {
			return -1, nil, mapErr(err)
		}
		return -1, nil, ErrNotExist
	}
	return fd, func() { unix.Close(fd) }, nil
}

// openBeneath opens rel (valid, not ".") below the root without following
// a symlink in any component. flags must not contain O_NOFOLLOW; each path
// adds what it needs. It returns a raw errno for the caller to classify.
func (r *Root) openBeneath(rel string, flags int) (int, error) {
	if flags&writeFlags != 0 {
		panic("fsread: write flag requested")
	}
	if r.fast.Load() {
		fd, ok, err := r.fastOpen(rel, flags)
		// ENOTDIR from a single-call open does not say whether a symlink
		// was involved; the walk classifies it precisely.
		if ok && err != unix.ENOTDIR {
			return fd, err
		}
	}
	return r.walkOpen(rel, flags)
}

// walkOpen opens rel one component at a time with O_NOFOLLOW, each relative
// to the handle of its parent. Since ValidRel excludes "..", ".", empty
// elements and absolute paths, and no symlink is followed, every handle
// stays below the root.
func (r *Root) walkOpen(rel string, flags int) (int, error) {
	parts := strings.Split(rel, "/")
	dirfd, owned := r.fd, false
	defer func() {
		if owned {
			unix.Close(dirfd)
		}
	}()
	for _, el := range parts[:len(parts)-1] {
		fd, err := openat(dirfd, el, walkDirFlags|unix.O_NOFOLLOW)
		if err != nil {
			return -1, classifyOpenErr(dirfd, el, err)
		}
		if owned {
			unix.Close(dirfd)
		}
		dirfd, owned = fd, true
	}
	last := parts[len(parts)-1]
	fd, err := openat(dirfd, last, flags|unix.O_NOFOLLOW)
	if err != nil {
		return -1, classifyOpenErr(dirfd, last, err)
	}
	return fd, nil
}

// classifyOpenErr turns the platform's various "that was a symlink" answers
// to an O_NOFOLLOW open into ELOOP.
func classifyOpenErr(dirfd int, name string, err error) error {
	switch err {
	case unix.ELOOP, unix.EMLINK:
		return unix.ELOOP
	case unix.ENOTDIR:
		var st unix.Stat_t
		if fstatat(dirfd, name, &st) == nil && kindOf(uint32(st.Mode)) == KindSymlink {
			return unix.ELOOP
		}
	}
	return err
}

// readBounded reads from fd until EOF or until limit bytes are held, never
// asking the kernel for more than limit bytes in total.
func (r *Root) readBounded(fd int, limit int64) ([]byte, error) {
	buf := make([]byte, 0, min(limit, 64<<10))
	for int64(len(buf)) < limit {
		if err := r.checkDeadline(); err != nil {
			return buf, err
		}
		if len(buf) == cap(buf) {
			buf = slices.Grow(buf, int(min(int64(cap(buf)), limit-int64(len(buf)))))
		}
		want := min(int64(cap(buf)-len(buf)), limit-int64(len(buf)), readChunk)
		n, err := unix.Read(fd, buf[len(buf):len(buf)+int(want)])
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return buf, ErrIO
		}
		if n <= 0 {
			break
		}
		buf = buf[:len(buf)+n]
	}
	return buf, nil
}

// openNoatime calls open with flags plus the platform's no-atime flag, and
// again without it if the kernel refuses that flag for this file.
func openNoatime(open func(int) (int, error), flags int) (int, error) {
	if oNoatime != 0 {
		fd, err := open(flags | oNoatime)
		if err != unix.EPERM {
			return fd, err
		}
	}
	return open(flags)
}

func openat(dirfd int, name string, flags int) (int, error) {
	if flags&writeFlags != 0 {
		panic("fsread: write flag requested")
	}
	return retryEINTR(func() (int, error) { return unix.Openat(dirfd, name, flags, 0) })
}

func fstatat(dirfd int, name string, st *unix.Stat_t) error {
	_, err := retryEINTR(func() (int, error) {
		return 0, unix.Fstatat(dirfd, name, st, unix.AT_SYMLINK_NOFOLLOW)
	})
	return err
}

func retryEINTR(f func() (int, error)) (int, error) {
	for {
		n, err := f()
		if err != unix.EINTR {
			return n, err
		}
	}
}

func kindOf(mode uint32) Kind {
	switch mode & unix.S_IFMT {
	case unix.S_IFREG:
		return KindFile
	case unix.S_IFDIR:
		return KindDir
	case unix.S_IFLNK:
		return KindSymlink
	default:
		return KindOther
	}
}

func splitRel(rel string) (dir, base string) {
	i := strings.LastIndexByte(rel, '/')
	if i < 0 {
		return ".", rel
	}
	return rel[:i], rel[i+1:]
}

func plusOne(n int64) int64 {
	if n == math.MaxInt64 {
		return n
	}
	return n + 1
}

// mapErr converts an OS error to one of the package's sentinel errors. The
// OS error itself is dropped: its text can carry paths.
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	for _, s := range sentinels {
		if errors.Is(err, s) {
			return s
		}
	}
	var errno unix.Errno
	if !errors.As(err, &errno) {
		return ErrIO
	}
	switch {
	case errno == unix.ENOENT, errno == unix.ENOTDIR:
		return ErrNotExist
	case errno == unix.ELOOP, errno == unix.EMLINK:
		return ErrSymlink
	case errno == unix.EACCES, errno == unix.EPERM:
		return ErrPermission
	case errno == unix.ENAMETOOLONG:
		return ErrNameTooLong
	case errno == unix.EXDEV:
		return ErrUnsafePath
	case errno == unix.ENXIO, errno == unix.ENODEV, errno == unix.EOPNOTSUPP,
		errno == unix.ENOTSUP, errno == unix.ETXTBSY:
		return ErrSpecial
	default:
		return ErrIO
	}
}

var sentinels = []error{
	ErrNotExist, ErrSymlink, ErrSpecial, ErrWrongType, ErrUnsafePath, ErrPermission,
	ErrTooLarge, ErrLimit, ErrIO, ErrDeadline, ErrNameTooLong,
}
