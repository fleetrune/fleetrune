//go:build linux || darwin

package outdir

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/fleetrune/fleetrune/internal/fsread"
	"github.com/fleetrune/fleetrune/internal/safeopen"
	"golang.org/x/sys/unix"
)

// EditJSON serialises read-modify-write operations in an existing, private
// directory. Lock the directory, not the file that the rename replaces.
// A missing file reaches edit as nil. An empty file is still an input.
func EditJSON(path string, limit int64, edit func([]byte) ([]byte, error)) error {
	parent, name := filepath.Split(path)
	if !ValidName(name) {
		return ErrBadName
	}
	if parent == "" {
		parent = "."
	}
	dir, err := editParent(parent)
	if err != nil {
		return err
	}
	root, held, err := hold(parent, nil)
	if err != nil {
		return err
	}
	defer root.Close()
	if !sameDir(dir, held) {
		return ErrNotWritable
	}
	if !outsideSites(parent, held) {
		return errors.New("keep the accepted file outside every site directory")
	}
	lock, err := root.Open(".")
	if err != nil {
		return ErrNotWritable
	}
	defer lock.Close()
	if unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return errors.New("could not lock the output directory for editing")
	}
	var data []byte
	st, err := root.Lstat(name)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil || !st.Mode().IsRegular():
		return safeopen.ErrNotRegular
	default:
		f, opened, err := safeopen.Open(path, limit)
		if err != nil {
			return err
		}
		defer f.Close()
		if !os.SameFile(st, opened) {
			return safeopen.ErrUnreadable
		}
		data, err = io.ReadAll(io.LimitReader(f, limit+1))
		if err != nil {
			return safeopen.ErrUnreadable
		}
		if int64(len(data)) > limit {
			return safeopen.ErrTooLarge
		}
	}
	out, err := edit(data)
	if err != nil {
		return err
	}
	current, err := root.Lstat(name)
	unchanged := errors.Is(err, os.ErrNotExist)
	if st != nil {
		unchanged = err == nil && os.SameFile(st, current) && st.Size() == current.Size() && st.ModTime().Equal(current.ModTime())
	}
	if !unchanged {
		return errors.New("the file changed during the edit")
	}
	return (&Dir{root: root}).Write(name, out)
}

func outsideSites(path string, held os.FileInfo) bool {
	safe := false
	return walkUp(path, func(fd, level int, st *unix.Stat_t) bool {
		safe = (level != 0 || sameDir(st, held)) && !fsread.PossibleSite(fd)
		return safe
	}) && safe
}

// Check the parent before creation and the held directory before writing.
func checkReportDir(path string, held os.FileInfo) error {
	dir, err := editParent(path)
	if err != nil {
		return err
	}
	if held == nil {
		held, err = os.Stat(path)
		if err != nil {
			return ErrNotWritable
		}
	}
	if !sameDir(dir, held) || !outsideSites(path, held) {
		return errors.New("keep client reports outside every site directory")
	}
	return nil
}

// editParent checks every part without following a link, including
// components before "..". Compare the result with the held directory.
func editParent(path string) (*unix.Stat_t, error) {
	const flags = dirSearch | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW
	start := "."
	if filepath.IsAbs(path) {
		start = "/"
		// The system aliases /tmp and /var on macOS point into /private.
		if runtime.GOOS == "darwin" && (strings.HasPrefix(path, "/tmp/") || strings.HasPrefix(path, "/var/")) {
			start = "/private"
		}
	}
	fd, err := unix.Open(start, flags, 0)
	if err != nil {
		return nil, ErrNotWritable
	}
	defer func() { unix.Close(fd) }()
	for part := range strings.SplitSeq(path, "/") {
		if part == "" || part == "." {
			continue
		}
		next, err := unix.Openat(fd, part, flags, 0)
		if err != nil {
			return nil, errors.New("use an existing directory without symbolic links")
		}
		unix.Close(fd)
		fd = next
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		return nil, ErrNotWritable
	}
	return &st, nil
}
