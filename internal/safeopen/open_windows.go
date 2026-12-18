//go:build windows

package safeopen

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// UseConfinedOpener lets the scanner use its NT handle walk for outside
// inputs and location checks too. Called once at package initialization.
// Importing fsread here would link site-reading code into the two programs
// with network access.
func UseConfinedOpener(open func(string, bool) (*os.File, error)) {
	if confined != nil || open == nil {
		panic("safeopen: invalid opener")
	}
	confined = open
}

var confined func(string, bool) (*os.File, error)

// Resolve on Windows checks metadata only. There is no link chain to
// resolve: even a final link supplied by the operator is refused.
func Resolve(path string) (string, error) {
	abs, err := absolute(path)
	if err != nil {
		return "", err
	}
	if _, err := Stat(abs); err != nil {
		return "", err
	}
	return abs, nil
}

// Stat returns identity from a handle so that os.SameFile need not
// reopen the path.
func Stat(path string) (os.FileInfo, error) {
	f, err := openPath(path, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotExist
		}
		if err == ErrNotRegular {
			return nil, err
		}
		return nil, ErrUnreadable
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, ErrUnreadable
	}
	return fi, nil
}

func absolute(path string) (string, error) {
	path = filepath.FromSlash(path)
	if path == "" || strings.HasPrefix(path, "\\") {
		return "", ErrNotRegular
	}
	vol := filepath.VolumeName(path)
	if vol != "" && (len(vol) != 2 || !filepath.IsAbs(path)) {
		return "", ErrNotRegular
	}
	if strings.ContainsAny(path[len(vol):], ":\x00") {
		return "", ErrNotRegular
	}
	if confined != nil {
		for part := range strings.SplitSeq(path, "\\") {
			if part == ".." {
				return "", ErrNotRegular
			}
		}
	}
	abs, err := filepath.Abs(path)
	if err != nil || len(abs) < 3 || abs[1:3] != ":\\" {
		return "", ErrNotRegular
	}
	return abs, nil
}

func openNoFollow(path string) (*os.File, error) { return openPath(path, true) }
func isNotRegularErr(err error) bool             { return err == ErrNotRegular }

func openPath(path string, read bool) (*os.File, error) {
	abs, err := absolute(path)
	if err != nil {
		return nil, err
	}
	if confined != nil {
		return confined(abs, read)
	}

	// The separate fetcher and uploader have no scan root. As on Unix
	// the operator controls the parent directory. Never follow a final
	// reparse point, even when it replaces a previously checked file.
	if len(abs) > 3 && !filepath.IsLocal(abs[3:]) {
		return nil, ErrNotRegular
	}
	p, err := syscall.UTF16PtrFromString("\\\\?\\" + abs)
	if err != nil {
		return nil, ErrNotRegular
	}
	var access uint32 // zero requests metadata only
	if read {
		access |= syscall.GENERIC_READ
	}
	const share = syscall.FILE_SHARE_READ | syscall.FILE_SHARE_WRITE | syscall.FILE_SHARE_DELETE
	const flags = syscall.FILE_FLAG_OPEN_REPARSE_POINT | syscall.FILE_FLAG_BACKUP_SEMANTICS
	h, err := syscall.CreateFile(p, access, share, nil, syscall.OPEN_EXISTING, flags, 0)
	if err != nil {
		return nil, err
	}
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil || info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		syscall.CloseHandle(h)
		return nil, ErrNotRegular
	}
	return os.NewFile(uintptr(h), abs), nil
}
