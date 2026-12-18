// Package fsread is the only package allowed to touch the scan target. It
// offers a small, bounded, read-only view confined to one root directory.
//
// All paths are relative to the root, slash-separated, and must be clean:
// no leading slash, no "..", no empty or "." elements (the root itself is ".").
// Implementations never follow symbolic links below the root, never open
// special files, and never write.
package fsread

import (
	"errors"
	"strings"
)

// Kind classifies a directory entry without following links.
type Kind int

const (
	KindOther   Kind = iota // device, FIFO, socket, anything else: never opened
	KindFile                // regular file
	KindDir                 // directory
	KindSymlink             // symbolic link or reparse point: never followed
)

// Entry is one directory entry.
type Entry struct {
	Name string
	Kind Kind
}

// Errors returned by FS implementations. Callers map them to reason codes;
// they must not print wrapped OS errors.
var (
	ErrNotExist = errors.New("fsread: does not exist")
	ErrSymlink  = errors.New("fsread: symbolic link refused")
	ErrSpecial  = errors.New("fsread: not a regular file or directory")
	// ErrWrongType: a directory where a regular file was asked for, or the
	// reverse.
	ErrWrongType  = errors.New("fsread: directory in place of a file, or the reverse")
	ErrUnsafePath = errors.New("fsread: unsafe path")
	ErrPermission = errors.New("fsread: permission denied")
	ErrTooLarge   = errors.New("fsread: file exceeds size limit")
	ErrLimit      = errors.New("fsread: directory entry budget exhausted")
	ErrIO         = errors.New("fsread: read error")
	ErrDeadline   = errors.New("fsread: deadline exceeded")
	// ErrNameTooLong: a path or name is longer than the operating system
	// accepts (ENAMETOOLONG). It is not a safety refusal.
	ErrNameTooLong = errors.New("fsread: name too long")
)

// FS is the confined read-only filesystem view used by all parsers.
type FS interface {
	// Kind reports what rel is, without following a final symlink.
	// A missing path returns ErrNotExist.
	Kind(rel string) (Kind, error)

	// ReadHead returns at most max bytes from the start of the regular file
	// rel. truncated is true if the file is longer than max.
	ReadHead(rel string, max int64) (data []byte, truncated bool, err error)

	// ReadAll returns the whole regular file rel, or ErrTooLarge if it is
	// longer than max. Nothing is returned on ErrTooLarge.
	ReadAll(rel string, max int64) ([]byte, error)

	// ReadDir lists the directory rel, sorted by name. Every entry counts
	// against a per-FS budget (policy.MaxDirEntries); when the budget runs
	// out it returns the entries read so far together with ErrLimit.
	ReadDir(rel string) ([]Entry, error)
}

// ValidRel reports whether rel is an acceptable root-relative path.
func ValidRel(rel string) bool {
	if rel == "." {
		return true
	}
	if rel == "" || len(rel) > 4096 || strings.HasPrefix(rel, "/") || strings.ContainsAny(rel, "\\\x00") {
		return false
	}
	for _, el := range strings.Split(rel, "/") {
		if el == "" || el == "." || el == ".." || !validComponent(el) {
			return false
		}
	}
	return true
}

// Join joins root-relative path elements. Joining onto "." yields the element.
func Join(elem ...string) string {
	var parts []string
	for _, e := range elem {
		if e == "" || e == "." {
			continue
		}
		parts = append(parts, e)
	}
	if len(parts) == 0 {
		return "."
	}
	return strings.Join(parts, "/")
}

// SizeError records how large a refused file was observed to be. If it
// grew during the read, we know only the number of bytes read.
type SizeError struct {
	Size int64
}

func (e *SizeError) Error() string { return ErrTooLarge.Error() }
func (e *SizeError) Unwrap() error { return ErrTooLarge }

// A read that failed after consuming bytes still costs those bytes.
// ReadAll never gives the caller partial file contents.
type readError struct {
	error
	n int64
}

func (e *readError) Unwrap() error { return e.error }

func BytesRead(data []byte, err error) int64 {
	var e *readError
	if errors.As(err, &e) {
		return e.n
	}
	return int64(len(data))
}
