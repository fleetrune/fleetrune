// Package outdir is the only code in the fleetrune binary that writes files.
// It saves client reports and inventories and replaces the file
// for 'accept'. 'fleetrune scan' never calls it.
//
// On Windows Check and Open refuse with errors.ErrUnsupported. Checking
// the mode bits would say nothing about who can replace the directory.
//
// The rules:
//   - The directory must lie outside every scan root, judged by file
//     identity (internal/pathid), so a scan can never write into a site.
//   - It is created with mode 0700 when missing; its parent must exist.
//   - On Unix it must belong to the effective user, not be writable by group
//     or others, and lie below directories that other users cannot rename or
//     replace (owned by the effective user or root, and not writable by group
//     or others unless sticky, as /tmp is). These are checked on the opened
//     handle and, by handle, on every directory above it, before anything is
//     written; a missing directory is not created below an unsafe one.
//   - The directory is opened once and held (os.Root): every later file is
//     created and renamed relative to that handle, never by path again, so
//     replacing the path with a symlink into a site during a run does not
//     redirect the writes. The inside-a-site check is repeated on the
//     opened handle (walking its parents by handle on Unix).
//   - Files are named by the caller from a fixed grammar (ValidName) and
//     written atomically: a hidden temporary file (mode 0600) in the same
//     directory, synced, then renamed over the final name. A failed write
//     removes the temporary file and leaves any earlier file untouched.
//   - An earlier file can be renamed to NAME.json.old (Retire). Nothing that is
//     not a regular file is renamed or replaced by that.
//   - Errors are fixed sentinels: no OS error text or absolute path.
//
// The linker-reachability guard (tests/security/linkdeps_test.go and
// scripts/guard.sh) allows file-creating symbols in the fleetrune binary
// only when every caller is in this package.
package outdir

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/fleetrune/fleetrune/internal/pathid"
)

// Errors. They carry no path or OS error text.
var (
	ErrNotEmpty      = errors.New("must be new or empty")
	ErrEmpty         = errors.New("the output directory must not be empty")
	ErrInsideRoot    = errors.New("the output directory is inside a site directory that will be scanned")
	ErrNotDir        = errors.New("the output path exists and is not a directory")
	ErrParentMissing = errors.New("the output directory's parent does not exist")
	ErrNotWritable   = errors.New("the output directory is not writable")
	ErrBadName       = errors.New("invalid output file name")
	ErrWrite         = errors.New("the file could not be written")
	ErrNotRetired    = errors.New("the earlier file could not be renamed")
	// Refusals because other users could change or replace the files.
	ErrNotOwned         = errors.New("the output directory belongs to another user")
	ErrWritableByOthers = errors.New("the output directory can be written by group or others")
	ErrAncestorUnsafe   = errors.New("a directory above the output directory belongs to another user or can be written by group or others, so other users could replace the output directory")
)

// Dir is an output directory that passed the checks in Open. It holds the
// directory open; call Close when done.
type Dir struct{ root *os.Root }

// Close releases the directory handle.
func (d *Dir) Close() error { return d.root.Close() }

// normalize strips trailing separators: "out/" is the same directory as
// "out", also when it does not exist yet.
func normalize(path string) string {
	for len(path) > 1 && os.IsPathSeparator(path[len(path)-1]) && !os.IsPathSeparator(path[len(path)-2]) {
		path = path[:len(path)-1]
	}
	return path
}

// insideAny reports whether path lies inside one of roots. A root that
// cannot be examined (it does not exist) cannot contain path and is skipped;
// the scan of that root fails on its own.
func insideAny(path string, roots []string) bool {
	for _, r := range roots {
		if in, ok := pathid.Inside(path, r); ok && in {
			return true
		}
	}
	return false
}

// Check applies every rule Open enforces that needs no writing: location,
// type, owner and permissions (also of the directories above). It creates
// and writes nothing. exists reports whether the directory is there; a
// missing one would be created by Open.
func Check(path string, roots []string) (exists bool, err error) {
	if runtime.GOOS == "windows" {
		return false, errors.ErrUnsupported
	}
	if path == "" {
		return false, ErrEmpty
	}
	path = normalize(path)
	if insideAny(path, roots) {
		return false, ErrInsideRoot
	}
	st, err := os.Stat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		parent := filepath.Dir(path)
		if _, perr := os.Stat(parent); perr != nil {
			return false, ErrParentMissing
		}
		return false, checkSecureParent(parent)
	case err != nil:
		return false, ErrNotWritable
	case !st.IsDir():
		return false, ErrNotDir
	}
	root, held, err := hold(path, roots)
	if err != nil {
		return true, err
	}
	root.Close()
	// Permission bits say what the owner (checked above) may do; root may
	// write regardless.
	if os.Geteuid() != 0 && held.Mode().Perm()&0o300 != 0o300 {
		return true, ErrNotWritable
	}
	return true, nil
}

// hold opens path and proves, on the open handle, that it is the directory
// the path names, not inside a root and safe from other users.
func hold(path string, roots []string) (*os.Root, os.FileInfo, error) {
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, nil, ErrNotWritable
	}
	// The handle is what Write uses: check that it is the directory the
	// path named when it was checked, and that it is not inside a root.
	held, err := root.Stat(".")
	now, err2 := os.Stat(path)
	fail := func(e error) (*os.Root, os.FileInfo, error) {
		root.Close()
		return nil, nil, e
	}
	switch {
	case err != nil || err2 != nil || !os.SameFile(held, now):
		return fail(ErrNotWritable)
	case insideAny(path, roots), heldInside(path, held, roots):
		return fail(ErrInsideRoot)
	}
	if err := checkSecure(path, held); err != nil {
		return fail(err)
	}
	return root, held, nil
}

// Open runs Check, creates path (0700) when missing and proves it is
// writable with a temporary file that is removed again.
func Open(path string, roots []string) (*Dir, error) {
	return openDir(path, roots, inventories)
}

// OpenEmpty is Open for a rematch. There is no site root. The directory
// must be new or empty so a label cannot overwrite an input or another file.
func OpenEmpty(path string) (*Dir, error) {
	return openDir(path, nil, rematch)
}

// OpenReports requires a new or empty directory outside recognisable
// sites. As for accept, refuse symbolic links in the path.
func OpenReports(path string, roots []string) (*Dir, error) {
	return openDir(path, roots, reports)
}

type purpose int

const (
	inventories purpose = iota
	rematch
	reports
)

func openDir(path string, roots []string, use purpose) (*Dir, error) {
	exists, err := Check(path, roots)
	if err != nil {
		return nil, err
	}
	path = normalize(path)
	if use == reports && !exists {
		// Keep the original components. Cleaning link/.. would check
		// a different parent from the one used by Mkdir.
		parent, _ := filepath.Split(path)
		if parent == "" {
			parent = "."
		}
		if err := checkReportDir(parent, nil); err != nil {
			return nil, err
		}
	}
	if !exists {
		if err := os.Mkdir(path, 0o700); err != nil {
			return nil, ErrNotWritable
		}
		// Re-check after creating: the parent may be a symlink into a root.
		if insideAny(path, roots) {
			_ = os.Remove(path)
			return nil, ErrInsideRoot
		}
	}
	root, held, err := hold(path, roots)
	if err != nil {
		if !exists {
			_ = os.Remove(path)
		}
		return nil, err
	}
	if use == reports {
		if err := checkReportDir(path, held); err != nil {
			root.Close()
			return nil, err
		}
	}
	d := &Dir{root: root}
	if use != inventories {
		st, err := os.Lstat(path)
		if err != nil || !os.SameFile(st, held) || !d.empty() {
			root.Close()
			return nil, ErrNotEmpty
		}
	}
	name, f, err := d.createTemp(".fleetrune-probe-")
	if err != nil {
		root.Close()
		return nil, ErrNotWritable
	}
	f.Close()
	if err := root.Remove(name); err != nil {
		root.Close()
		return nil, ErrNotWritable
	}
	return d, nil
}

// empty checks the held directory without reading more than one name.
// A rematch must not replace an input or a file named by a hostile label.
func (d *Dir) empty() bool {
	f, err := d.root.Open(".")
	if err != nil {
		return false
	}
	defer f.Close()
	_, err = f.Readdirnames(1)
	return err == io.EOF
}

// createTemp creates a new hidden file (mode 0600, O_EXCL) in the held
// directory.
func (d *Dir) createTemp(prefix string) (string, *os.File, error) {
	for range 10 {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", nil, err
		}
		name := prefix + hex.EncodeToString(b[:]) + ".tmp"
		f, err := d.root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		return name, f, err
	}
	return "", nil, ErrWrite
}

// MaxNameLen bounds an output file name.
const MaxNameLen = 120

// ValidName reports whether name is a safe output file name: the
// identifier grammar ([A-Za-z0-9_][A-Za-z0-9._-]*) followed by ".json".
// It cannot name a hidden file, a directory or a path.
func ValidName(name string) bool {
	return validName(name, ".json")
}

func validName(name, ext string) bool {
	if len(name) <= len(ext) || len(name) > MaxNameLen || filepath.Ext(name) != ext {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || (i > 0 && (c == '.' || c == '-'))
		if !ok {
			return false
		}
	}
	return true
}

// Write stores data as name in the directory, atomically. An existing file
// of that name is replaced; a symlink of that name is replaced, never
// followed.
func (d *Dir) Write(name string, data []byte) error {
	if !ValidName(name) {
		return ErrBadName
	}
	return d.write(name, data)
}

// WriteReport writes one client report with the same rules as Write.
func (d *Dir) WriteReport(name string, data []byte) error {
	if !validName(name, ".md") {
		return ErrBadName
	}
	return d.write(name, data)
}

func (d *Dir) write(name string, data []byte) error {
	tmp, f, err := d.createTemp(".fleetrune-")
	if err != nil {
		return ErrWrite
	}
	ok := false
	defer func() {
		if !ok {
			_ = d.root.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		f.Close()
		return ErrWrite
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return ErrWrite
	}
	if err := f.Close(); err != nil {
		return ErrWrite
	}
	if err := d.root.Rename(tmp, name); err != nil {
		return ErrWrite
	}
	ok = true
	// Make the rename itself durable; best effort, as not every
	// filesystem can sync a directory.
	if df, err := d.root.Open("."); err == nil {
		_ = df.Sync()
		df.Close()
	}
	return nil
}

// RetiredSuffix is what Retire puts after the name of a file.
const RetiredSuffix = ".old"

// Retire renames the file name of an earlier run to name.old, in place of an
// older one of that name, so that it does not pass as a result of this run. It
// reports whether there was one. When either name belongs to something that is
// not a regular file, such as a symbolic link, nothing is changed.
func (d *Dir) Retire(name string) (bool, error) {
	if !ValidName(name) {
		return false, ErrBadName
	}
	st, err := d.root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil || !st.Mode().IsRegular() {
		return false, ErrNotRetired
	}
	if st, err = d.root.Lstat(name + RetiredSuffix); err == nil && !st.Mode().IsRegular() || err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, ErrNotRetired
	}
	if err := d.root.Rename(name, name+RetiredSuffix); err != nil {
		return false, ErrNotRetired
	}
	return true, nil
}
