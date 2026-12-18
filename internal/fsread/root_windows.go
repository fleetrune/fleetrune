//go:build windows

package fsread

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

type fileHandle = syscall.Handle

// Private requests. Only the metadata walk for expansion and profile
// checks accepts short names. KindDir asks for a listing.
const (
	traverseDir     Kind = -1
	inspectArgument Kind = -2
)

// Root is a confined, bounded, read-only view of one directory tree.
// It is safe for concurrent use.
type Root struct {
	fd       fileHandle
	deadline time.Time
	budget   int

	mu     sync.RWMutex // shared by operations, exclusive for Close
	closed bool

	bmu  sync.Mutex
	used int
}

// Open walks the root argument too. A link even in that path is refused.
func Open(root string, opts Options) (*Root, error) {
	r := &Root{deadline: opts.Deadline, budget: entryBudget(opts)}
	if err := r.checkDeadline(); err != nil {
		return nil, err
	}
	abs, err := localPath(root)
	if err != nil {
		return nil, err
	}
	if broadRoot(filepath.ToSlash(abs[3:])) {
		return nil, ErrUnsafePath
	}
	h, _, err := r.openPath(abs, traverseDir)
	if err == ErrWrongType {
		return nil, ErrSpecial
	}
	if err != nil {
		return nil, err
	}
	if err := r.checkProfile(h); err != nil {
		syscall.CloseHandle(h)
		return nil, err
	}
	r.fd = h
	return r, nil
}

// Device names stay reserved with an extension, even on systems that
// allow such names. Check the stem with IsLocal for COM¹, CONIN$, etc.
func validComponent(name string) bool {
	if name == "" || !utf8.ValidString(name) || strings.ContainsAny(name, "\\/:\x00*?\"<>|") ||
		strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") {
		return false
	}
	for _, c := range name {
		if c < 32 {
			return false
		}
	}
	stem, _, _ := strings.Cut(name, ".")
	stem = strings.TrimRight(stem, " ")
	switch strings.ToUpper(stem) {
	case "CLOCK$", "COM0", "LPT0":
		return false
	}
	return stem == "" || filepath.IsLocal(stem)
}

// Reject device and network namespaces and drive-relative paths before
// making the name absolute. Never let cleaning erase a refused component.
func localPath(path string) (string, error) {
	path = filepath.FromSlash(path)
	if path == "" || strings.HasPrefix(path, "\\") {
		return "", ErrUnsafePath
	}
	vol := filepath.VolumeName(path)
	if vol != "" && (len(vol) != 2 || !filepath.IsAbs(path)) {
		return "", ErrUnsafePath
	}
	for part := range strings.SplitSeq(path[len(vol):], "\\") {
		if part != "" && part != "." && !validComponent(part) {
			return "", ErrUnsafePath
		}
	}
	abs, err := filepath.Abs(path)
	if err != nil || len(abs) < 3 || abs[1:3] != ":\\" || !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", rune(abs[0])) {
		return "", ErrUnsafePath
	}
	for part := range strings.SplitSeq(abs[3:], "\\") {
		if part != "" && !validComponent(part) {
			return "", ErrUnsafePath
		}
	}
	return abs, nil
}

// Refuse drive roots, Users and its immediate children even without
// USERPROFILE. Check the original and expanded argument.
func broadRoot(rel string) bool {
	first, rest, _ := strings.Cut(rel, "/")
	return rel == "" || strings.EqualFold(first, "Users") && !strings.Contains(rest, "/")
}

// Compare the opened directory with each profile and its parents by
// identity. Two drive letters can name the same volume.
func (r *Root) checkProfile(h fileHandle) error {
	var root syscall.ByHandleFileInformation
	if syscall.GetFileInformationByHandle(h, &root) != nil {
		return ErrIO
	}
	home, _ := os.UserHomeDir()
	const token = syscall.Token(^uintptr(3)) // GetCurrentProcessToken pseudo-handle
	profile, _ := token.GetUserProfileDirectory()
	if profile == home {
		profile = ""
	}
	for _, path := range []string{home, profile} {
		if !filepath.IsAbs(path) {
			continue
		}
		p, err := localPath(filepath.Clean(path))
		if err != nil {
			continue
		}
		for ; len(p) > 3; p = filepath.Dir(p) {
			if err := r.checkDeadline(); err != nil {
				return err
			}
			dir, _, err := r.openPath(p, inspectArgument)
			if err != nil {
				continue
			}
			var info syscall.ByHandleFileInformation
			err = syscall.GetFileInformationByHandle(dir, &info)
			syscall.CloseHandle(dir)
			if err != nil {
				return ErrIO
			}
			if root.VolumeSerialNumber == info.VolumeSerialNumber &&
				root.FileIndexHigh == info.FileIndexHigh && root.FileIndexLow == info.FileIndexLow {
				return ErrUnsafePath
			}
		}
	}
	return nil
}

// Use the actual disk device, never a UNC provider, mapped drive, SUBST
// directory or an arbitrary DOS device. Only this first handle is absolute.
func (r *Root) openPath(abs string, want Kind) (fileHandle, int64, error) {
	device := driveDevice(abs[:2])
	number, ok := strings.CutPrefix(device, "\\Device\\HarddiskVolume")
	if !ok || number == "" || strings.Trim(number, "0123456789") != "" {
		return 0, 0, ErrUnsafePath
	}
	h, _, err := openNT(0, device+"\\", traverseDir, false)
	if err != nil {
		return 0, 0, err
	}
	defer syscall.CloseHandle(h)
	if !isNTFS(h) {
		return 0, 0, ErrUnsafePath
	}
	rel := filepath.ToSlash(abs[3:])
	// Profile comparisons need only the identity on the checked handle.
	if want == inspectArgument {
		return r.walk(h, rel, inspectArgument)
	}
	if rel != "" {
		rel, err = r.expandArgument(h, abs, rel)
		if err != nil {
			return 0, 0, err
		}
	}
	if want == traverseDir && broadRoot(rel) {
		return 0, 0, ErrUnsafePath
	}
	return r.walk(h, rel, want)
}

// GetLongPathNameW can look through junctions. Check every component
// for reparse points first, with metadata access only. Keep the final
// handle open during expansion so NTFS pins the directories above it.
// The result still goes through the full walk from the same volume.
func (r *Root) expandArgument(volume fileHandle, abs, rel string) (string, error) {
	h, _, err := r.walk(volume, rel, inspectArgument)
	if err != nil {
		return "", err
	}
	defer syscall.CloseHandle(h)
	const prefix = "\\\\?\\"
	p, err := syscall.UTF16PtrFromString(prefix + abs)
	if err != nil {
		return "", ErrUnsafePath
	}
	buf := make([]uint16, 512)
	n, err := syscall.GetLongPathName(p, &buf[0], uint32(len(buf)))
	if err == nil && n >= uint32(len(buf)) && n <= 32768 {
		buf = make([]uint16, n)
		n, err = syscall.GetLongPathName(p, &buf[0], n)
	}
	if err != nil || n == 0 || n >= uint32(len(buf)) {
		// Expanding a name may require list permission. The original
		// path still works if every component is already a long name.
		return rel, nil
	}
	long, ok := strings.CutPrefix(syscall.UTF16ToString(buf[:n]), prefix)
	if !ok || len(long) <= 3 || !strings.EqualFold(long[:3], abs[:3]) {
		return "", ErrUnsafePath
	}
	expanded := filepath.ToSlash(long[3:])
	if strings.Count(expanded, "/") != strings.Count(rel, "/") {
		return "", ErrUnsafePath
	}
	for part := range strings.SplitSeq(expanded, "/") {
		if !validComponent(part) {
			return "", ErrUnsafePath
		}
	}
	return expanded, nil
}

// walk borrows parent and returns a fresh handle, including for ".".
// An empty NT name reopens the directory itself with its own offset.
func (r *Root) walk(parent fileHandle, rel string, want Kind) (fileHandle, int64, error) {
	if rel == "." {
		rel = ""
	}
	first := parent
	defer func() {
		if parent != first {
			syscall.CloseHandle(parent)
		}
	}()
	for {
		if err := r.checkDeadline(); err != nil {
			return 0, 0, err
		}
		part, rest, more := strings.Cut(rel, "/")
		if !more {
			if want == inspectArgument {
				return openNT(parent, part, KindOther, true)
			}
			return openNT(parent, part, want, false)
		}
		next, _, err := openNT(parent, part, traverseDir, want == inspectArgument)
		if err == ErrWrongType {
			return 0, 0, ErrNotExist
		}
		if err != nil {
			return 0, 0, err
		}
		if parent != first {
			syscall.CloseHandle(parent)
		}
		parent, rel = next, rest
	}
}

// openNT accepts no access flags from callers. KindOther asks only for
// metadata. A reparse point is never returned, whatever its tag.
func openNT(parent fileHandle, name string, want Kind, allowShort bool) (fileHandle, int64, error) {
	if parent != 0 && name != "" && !validComponent(name) {
		return 0, 0, ErrUnsafePath
	}
	// A directory can be turned into a junction while held open.
	if parent != 0 {
		if _, err := checkedInfo(parent); err != nil {
			return 0, 0, err
		}
	}
	h, err := ntOpenReadOnly(parent, name, want)
	if err != nil {
		return 0, 0, err
	}
	info, err := checkedInfo(h)
	if err == nil && !allowShort && parent != 0 && name != "" && !longNameMatches(h, name) {
		err = ErrUnsafePath
	}
	if want == traverseDir {
		want = KindDir
	}
	if err == nil && want != KindOther && want != kindOf(info.FileAttributes) {
		err = ErrWrongType
	}
	if err != nil {
		syscall.CloseHandle(h)
		return 0, 0, err
	}
	return h, int64(info.FileSizeHigh)<<32 | int64(info.FileSizeLow), nil
}

func checkedInfo(h fileHandle) (syscall.ByHandleFileInformation, error) {
	var info syscall.ByHandleFileInformation
	if typ, err := syscall.GetFileType(h); err != nil || typ != syscall.FILE_TYPE_DISK {
		return info, ErrSpecial
	}
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil {
		return info, ErrIO
	}
	switch kindOf(info.FileAttributes) {
	case KindSymlink:
		return info, ErrSymlink
	case KindOther:
		return info, ErrSpecial
	}
	return info, nil
}

// Check the normalized long name of the opened object. A short name
// need not contain a tilde. Never use the returned path for another open.
func longNameMatches(h fileHandle, name string) bool {
	buf := make([]uint16, 512)
	n := finalName(h, buf)
	if n >= uint32(len(buf)) && n <= 32768 {
		buf = make([]uint16, n+1)
		n = finalName(h, buf)
	}
	return n > 0 && n < uint32(len(buf)) && strings.EqualFold(filepath.Base(syscall.UTF16ToString(buf[:n])), name)
}

func kindOf(attrs uint32) Kind {
	switch {
	case attrs&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0:
		return KindSymlink
	case attrs&(deviceFile|offlineFile|recallOnOpen|recallOnDataAccess) != 0:
		return KindOther
	case attrs&syscall.FILE_ATTRIBUTE_DIRECTORY != 0:
		return KindDir
	default:
		return KindFile
	}
}

func (r *Root) kind(rel string) (Kind, error) {
	if rel == "." {
		info, err := checkedInfo(r.fd)
		if err == ErrSymlink {
			return KindSymlink, nil
		}
		if err != nil {
			return KindOther, err
		}
		return kindOf(info.FileAttributes), nil
	}
	parent := r.fd
	if i := strings.LastIndexByte(rel, '/'); i >= 0 {
		d, _, err := r.walk(parent, rel[:i], traverseDir)
		if err != nil {
			return KindOther, err
		}
		defer syscall.CloseHandle(d)
		parent, rel = d, rel[i+1:]
	}
	h, _, err := openNT(parent, rel, KindOther, false)
	if err == ErrSymlink {
		return KindSymlink, nil
	}
	if err != nil {
		return KindOther, err
	}
	defer syscall.CloseHandle(h)
	var info syscall.ByHandleFileInformation
	if syscall.GetFileInformationByHandle(h, &info) != nil {
		return KindOther, ErrIO
	}
	return kindOf(info.FileAttributes), nil
}

func (r *Root) openRegular(rel string) (fileHandle, int64, error) {
	return r.walk(r.fd, rel, KindFile)
}
func (r *Root) openDir(rel string) (*os.File, error) {
	h, _, err := r.walk(r.fd, rel, KindDir)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), "fsread-dir"), nil
}

// Readdir on Windows gets attributes and long names from the directory
// handle. ModeSymlink alone misses reparse tags that are not name surrogates.
func (r *Root) readBatch(f *os.File, n int, out []Entry) ([]Entry, bool, error) {
	infos, err := f.Readdir(n)
	granted := r.reserve(len(infos))
	for _, fi := range infos[:granted] {
		a := fi.Sys().(*syscall.Win32FileAttributeData)
		out = append(out, Entry{fi.Name(), kindOf(a.FileAttributes)})
	}
	return out, granted < len(infos), err
}

func closeHandle(fd fileHandle) error { return syscall.CloseHandle(fd) }
func readHandle(fd fileHandle, p []byte) (int, error) {
	var n uint32
	err := syscall.ReadFile(fd, p, &n, nil)
	if err == syscall.ERROR_HANDLE_EOF {
		err = nil
	}
	return int(n), err
}
