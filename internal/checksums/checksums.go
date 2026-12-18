// Package checksums reads a local core checksums response for one release.
package checksums

import (
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/optionfile"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/safeopen"
)

// File holds only the core entries, in path order.
type File struct {
	Version string
	Entries []Entry
	path    string
}

type Entry struct {
	Path string
	MD5  [md5.Size]byte
}

func Load(path string, roots []string) (*File, error) {
	// In FIPS-only mode Write returns an error and Sum would panic.
	if _, err := md5.New().Write(nil); err != nil {
		return nil, errors.New("MD5 is disabled by the runtime")
	}
	data, resolved, err := optionfile.ReadRegular(path, roots, policy.MaxChecksumBytes)
	if err != nil {
		return nil, err
	}
	f, err := Parse(data, filepath.Base(resolved))
	if err != nil {
		return nil, err
	}
	f.path = resolved
	return f, nil
}

func (f *File) CheckOutside(root string) error {
	return optionfile.CheckOutside(f.path, []string{root})
}

var (
	errInvalid = errors.New("invalid core checksums file (expected one release and a non-empty map of core paths to MD5 checksums)")
	errVersion = errors.New("the response has no version. Save it as checksums-VERSION-LOCALE.json")
	filename   = regexp.MustCompile(`^(checksums-)?([0-9]+(\.[0-9]+)+)(-[a-z]{2,3}(_[A-Za-z0-9]+)*)?\.json$`)
	relative   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)+$`)
)

// Parse accepts the flat response, or one version key around the response
// or the map. Read tokens so even a duplicate with a JSON escape is refused.
func Parse(data []byte, name string) (*File, error) {
	if len(data) > policy.MaxChecksumBytes {
		return nil, safeopen.ErrTooLarge
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	token := func() json.Token { v, _ := dec.Token(); return v }
	if token() != json.Delim('{') {
		return nil, errInvalid
	}
	key, _ := token().(string)
	if key != "checksums" && !policy.CoreRelease(key) {
		return nil, errInvalid
	}
	if token() != json.Delim('{') {
		return nil, errInvalid
	}
	first, _ := token().(string)
	depth := 2
	version := ""
	switch {
	case key != "checksums":
		version = key
		if first == "checksums" {
			depth++
		}
	case policy.CoreRelease(first):
		version = first
		depth++
	default:
		m := filename.FindStringSubmatch(name)
		if m == nil || !policy.CoreRelease(m[2]) {
			return nil, errVersion
		}
		version = m[2]
	}
	if depth == 3 {
		if token() != json.Delim('{') {
			return nil, errInvalid
		}
		first, _ = token().(string)
	}
	f := &File{Version: version}
	seen := map[string]bool{}
	for path := first; ; {
		if len(seen) >= policy.MaxChecksumEntries {
			return nil, safeopen.ErrTooLarge
		}
		if seen[path] || len(path) > policy.MaxIdentifierLen {
			return nil, errInvalid
		}
		seen[path] = true
		sum, _ := token().(string)
		e := Entry{Path: path}
		if len(sum) != md5.Size*2 {
			return nil, errInvalid
		}
		if _, err := hex.Decode(e.MD5[:], []byte(sum)); err != nil {
			return nil, errInvalid
		}
		switch {
		case policy.CorePath(path):
			f.Entries = append(f.Entries, e)
		case (strings.HasPrefix(path, "wp-content/") || strings.HasPrefix(path, "wp-includes/js/dist/vendor/")) && relative.MatchString(path):
		// Bundled content and vendor directories are outside the read policy.
		default:
			return nil, errInvalid
		}
		if !dec.More() {
			break
		}
		path, _ = token().(string)
	}
	for range depth {
		if token() != json.Delim('}') {
			return nil, errInvalid
		}
	}
	if _, err := dec.Token(); err != io.EOF || len(f.Entries) == 0 {
		return nil, errInvalid
	}
	slices.SortFunc(f.Entries, func(a, b Entry) int { return strings.Compare(a.Path, b.Path) })
	return f, nil
}
