package fsread

import (
	"sort"
	"strings"
)

// MemFS is an in-memory FS for parser unit tests. Keys of Files are clean
// root-relative paths; parent directories are implied. Symlinks, Special and
// Denied mark paths that should behave as a symlink, a special file, or an
// unreadable entry. Budget, when > 0, caps the total entries ReadDir returns.
type MemFS struct {
	Files    map[string]string
	Dirs     map[string]bool // extra (possibly empty) directories
	Symlinks map[string]bool
	Special  map[string]bool
	Denied   map[string]bool
	Budget   int
	used     int
}

func (m *MemFS) isDir(rel string) bool {
	if rel == "." || m.Dirs[rel] {
		return true
	}
	prefix := rel + "/"
	for _, set := range []map[string]bool{m.Dirs, m.Symlinks, m.Special, m.Denied} {
		for p := range set {
			if strings.HasPrefix(p, prefix) {
				return true
			}
		}
	}
	for p := range m.Files {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

// Kind implements FS.
func (m *MemFS) Kind(rel string) (Kind, error) {
	if !ValidRel(rel) {
		return KindOther, ErrUnsafePath
	}
	// A symlinked parent is refused, as in the real implementation.
	if parts := strings.Split(rel, "/"); len(parts) > 1 {
		for i := 1; i < len(parts); i++ {
			if m.Symlinks[strings.Join(parts[:i], "/")] {
				return KindOther, ErrSymlink
			}
		}
	}
	switch {
	case m.Symlinks[rel]:
		return KindSymlink, nil
	case m.Special[rel]:
		return KindOther, nil
	}
	if _, ok := m.Files[rel]; ok {
		return KindFile, nil
	}
	if m.isDir(rel) {
		return KindDir, nil
	}
	return KindOther, ErrNotExist
}

func (m *MemFS) open(rel string) (string, error) {
	if !ValidRel(rel) {
		return "", ErrUnsafePath
	}
	// Refuse if any path element is a symlink.
	parts := strings.Split(rel, "/")
	for i := 1; i <= len(parts); i++ {
		if m.Symlinks[strings.Join(parts[:i], "/")] {
			return "", ErrSymlink
		}
	}
	if m.Special[rel] {
		return "", ErrSpecial
	}
	if m.Denied[rel] {
		return "", ErrPermission
	}
	s, ok := m.Files[rel]
	if !ok {
		if m.isDir(rel) {
			return "", ErrWrongType
		}
		return "", ErrNotExist
	}
	return s, nil
}

// ReadHead implements FS.
func (m *MemFS) ReadHead(rel string, max int64) ([]byte, bool, error) {
	s, err := m.open(rel)
	if err != nil {
		return nil, false, err
	}
	if int64(len(s)) > max {
		return []byte(s[:max]), true, nil
	}
	return []byte(s), false, nil
}

// ReadAll implements FS.
func (m *MemFS) ReadAll(rel string, max int64) ([]byte, error) {
	s, err := m.open(rel)
	if err != nil {
		return nil, err
	}
	if int64(len(s)) > max {
		return nil, &SizeError{Size: int64(len(s))}
	}
	return []byte(s), nil
}

// ReadDir implements FS.
func (m *MemFS) ReadDir(rel string) ([]Entry, error) {
	if !ValidRel(rel) {
		return nil, ErrUnsafePath
	}
	parts := strings.Split(rel, "/")
	for i := 1; i <= len(parts); i++ {
		if m.Symlinks[strings.Join(parts[:i], "/")] {
			return nil, ErrSymlink
		}
	}
	if m.Denied[rel] {
		return nil, ErrPermission
	}
	if !m.isDir(rel) {
		if _, ok := m.Files[rel]; ok {
			return nil, ErrWrongType
		}
		return nil, ErrNotExist
	}
	prefix := ""
	if rel != "." {
		prefix = rel + "/"
	}
	seen := map[string]Kind{}
	add := func(p string, leaf Kind) {
		if !strings.HasPrefix(p, prefix) || p == rel {
			return
		}
		rest := p[len(prefix):]
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			name := rest[:i]
			if _, ok := seen[name]; !ok {
				seen[name] = KindDir
			}
			return
		}
		seen[rest] = leaf
	}
	for p := range m.Files {
		add(p, KindFile)
	}
	for p := range m.Dirs {
		add(p, KindDir)
	}
	for p := range m.Denied {
		if _, isFile := m.Files[p]; !isFile {
			add(p, KindDir)
		}
	}
	for p := range m.Special {
		add(p, KindOther)
	}
	for p := range m.Symlinks {
		add(p, KindSymlink)
	}
	names := make([]string, 0, len(seen))
	for n := range seen {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]Entry, 0, len(names))
	for _, n := range names {
		if m.Budget > 0 && m.used >= m.Budget {
			return out, ErrLimit
		}
		m.used++
		out = append(out, Entry{Name: n, Kind: seen[n]})
	}
	return out, nil
}
