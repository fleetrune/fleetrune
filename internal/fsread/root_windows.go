//go:build windows && confinedwindows

package fsread

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/windows"
)

const _ = windows.FleetRuneOffline

type fileHandle = windows.Handle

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
	if unsafeRoot(abs) {
		return nil, ErrUnsafePath
	}
	h, _, err := r.openPath(abs, KindDir)
	if err == ErrWrongType {
		return nil, ErrSpecial
	}
	if err != nil {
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

// Refuse the drive root, Users and each profile there even when
// USERPROFILE is unset. Also check the profile of the process token.
// The walk below rejects short names and links in the root itself.
func unsafeRoot(abs string) bool {
	parts := strings.Split(abs[3:], "\\")
	if abs[3:] == "" || len(parts) <= 2 && strings.EqualFold(parts[0], "Users") {
		return true
	}
	home, _ := os.UserHomeDir()
	profile, _ := windows.GetCurrentProcessToken().GetUserProfileDirectory()
	for _, p := range []string{home, profile} {
		if !filepath.IsAbs(p) {
			continue
		}
		for p = filepath.Clean(p); ; p = filepath.Dir(p) {
			if strings.EqualFold(abs, p) {
				return true
			}
			if filepath.Dir(p) == p {
				break
			}
		}
	}
	return false
}

// Use the actual disk device, never a UNC provider, mapped drive, SUBST
// directory or an arbitrary DOS device. Only this first handle is absolute.
func (r *Root) openPath(abs string, want Kind) (fileHandle, int64, error) {
	drive, _ := windows.UTF16PtrFromString(abs[:2])
	var target [512]uint16
	if _, err := windows.QueryDosDevice(drive, &target[0], uint32(len(target))); err != nil {
		return 0, 0, ErrUnsafePath
	}
	device := windows.UTF16ToString(target[:])
	number, ok := strings.CutPrefix(device, "\\Device\\HarddiskVolume")
	if !ok || number == "" || strings.Trim(number, "0123456789") != "" {
		return 0, 0, ErrUnsafePath
	}
	h, _, err := openNT(0, device+"\\", KindDir)
	if err != nil {
		return 0, 0, err
	}
	defer windows.CloseHandle(h)
	var fs [32]uint16
	if err := windows.GetVolumeInformationByHandle(h, nil, 0, nil, nil, nil, &fs[0], uint32(len(fs))); err != nil || windows.UTF16ToString(fs[:]) != "NTFS" {
		return 0, 0, ErrUnsafePath
	}
	return r.walk(h, filepath.ToSlash(abs[3:]), want)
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
			windows.CloseHandle(parent)
		}
	}()
	for {
		if err := r.checkDeadline(); err != nil {
			return 0, 0, err
		}
		part, rest, more := strings.Cut(rel, "/")
		if !more {
			return openNT(parent, part, want)
		}
		next, _, err := openNT(parent, part, KindDir)
		if err == ErrWrongType {
			return 0, 0, ErrNotExist
		}
		if err != nil {
			return 0, 0, err
		}
		if parent != first {
			windows.CloseHandle(parent)
		}
		parent, rel = next, rest
	}
}

// OBJECT_ATTRIBUTES has six pointer-sized slots including alignment
// padding on 64-bit Windows. TestWindowsObjectAttributesSize checks the ABI.
const objectAttributesSize = 6 * (strconv.IntSize / 8)

// openNT accepts no access flags from callers. KindOther asks only for
// metadata. A reparse point is never returned, whatever its tag.
func openNT(parent fileHandle, name string, want Kind) (fileHandle, int64, error) {
	if parent != 0 && name != "" && !validComponent(name) {
		return 0, 0, ErrUnsafePath
	}
	obj, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, 0, ErrNameTooLong
	}
	if parent != 0 && obj.Length > 2*255 {
		return 0, 0, ErrNameTooLong
	}
	oa := windows.OBJECT_ATTRIBUTES{Length: objectAttributesSize, RootDirectory: parent, ObjectName: obj, Attributes: windows.OBJ_CASE_INSENSITIVE}
	access := uint32(windows.SYNCHRONIZE | windows.FILE_READ_ATTRIBUTES)
	if want == KindDir || want == KindFile {
		access |= windows.FILE_READ_DATA
	}
	const share = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	const options = windows.FILE_OPEN_REPARSE_POINT | windows.FILE_SYNCHRONOUS_IO_NONALERT | windows.FILE_OPEN_NO_RECALL
	var h fileHandle
	err = windows.NtCreateFile(&h, access, &oa, &windows.IO_STATUS_BLOCK{}, nil, 0, share, windows.FILE_OPEN, options, 0, 0)
	if err != nil {
		switch err {
		case windows.STATUS_OBJECT_NAME_NOT_FOUND, windows.STATUS_OBJECT_PATH_NOT_FOUND, windows.STATUS_NOT_A_DIRECTORY, windows.STATUS_NO_SUCH_FILE:
			return 0, 0, ErrNotExist
		case windows.STATUS_ACCESS_DENIED, windows.STATUS_SHARING_VIOLATION:
			return 0, 0, ErrPermission
		case windows.STATUS_REPARSE_POINT_ENCOUNTERED:
			return 0, 0, ErrSymlink
		case windows.STATUS_NAME_TOO_LONG:
			return 0, 0, ErrNameTooLong
		}
		return 0, 0, ErrIO
	}
	fail := func(err error) (fileHandle, int64, error) { windows.CloseHandle(h); return 0, 0, err }
	var info windows.ByHandleFileInformation
	if typ, err := windows.GetFileType(h); err != nil || typ != windows.FILE_TYPE_DISK {
		return fail(ErrSpecial)
	}
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return fail(ErrIO)
	}
	k := kindOf(info.FileAttributes)
	switch k {
	case KindSymlink:
		return fail(ErrSymlink)
	case KindOther:
		return fail(ErrSpecial)
	}
	if parent != 0 && name != "" && !longNameMatches(h, name) {
		return fail(ErrUnsafePath)
	}
	if want != KindOther && want != k {
		return fail(ErrWrongType)
	}
	return h, int64(info.FileSizeHigh)<<32 | int64(info.FileSizeLow), nil
}

// Check the normalized long name of the opened object. A short name
// need not contain a tilde. Never use the returned path for another open.
func longNameMatches(h fileHandle, name string) bool {
	const volumeNameNone = 8
	buf := make([]uint16, 512)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), volumeNameNone)
	if err == nil && n >= uint32(len(buf)) && n <= 32768 {
		buf = make([]uint16, n+1)
		n, err = windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), volumeNameNone)
	}
	return err == nil && n > 0 && n < uint32(len(buf)) && strings.EqualFold(filepath.Base(windows.UTF16ToString(buf[:n])), name)
}

func kindOf(attrs uint32) Kind {
	switch {
	case attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
		return KindSymlink
	case attrs&(windows.FILE_ATTRIBUTE_DEVICE|windows.FILE_ATTRIBUTE_OFFLINE|windows.FILE_ATTRIBUTE_RECALL_ON_OPEN|windows.FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) != 0:
		return KindOther
	case attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0:
		return KindDir
	default:
		return KindFile
	}
}

func (r *Root) kind(rel string) (Kind, error) {
	if rel == "." {
		return KindDir, nil
	}
	parent := r.fd
	if i := strings.LastIndexByte(rel, '/'); i >= 0 {
		d, _, err := r.walk(parent, rel[:i], KindDir)
		if err != nil {
			return KindOther, err
		}
		defer windows.CloseHandle(d)
		parent, rel = d, rel[i+1:]
	}
	h, _, err := openNT(parent, rel, KindOther)
	if err == ErrSymlink {
		return KindSymlink, nil
	}
	if err != nil {
		return KindOther, err
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &info) != nil {
		return KindOther, ErrIO
	}
	return kindOf(info.FileAttributes), nil
}

func (r *Root) openRegular(rel string) (fileHandle, int64, error) { return r.walk(r.fd, rel, KindFile) }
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

func closeHandle(fd fileHandle) error { return windows.CloseHandle(fd) }
func readHandle(fd fileHandle, p []byte) (int, error) {
	var n uint32
	err := windows.ReadFile(fd, p, &n, nil)
	if err == windows.ERROR_HANDLE_EOF {
		err = nil
	}
	return int(n), err
}
