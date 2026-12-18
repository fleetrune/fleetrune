// Package checksums reads a local core checksums response for one release.
package checksums

import (
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report/textfmt"
	"github.com/fleetrune/fleetrune/internal/safeopen"
)

// File holds only the core entries, in path order.
type File struct {
	Version          string
	Entries          []Entry
	Locale           string
	NotCompared      int
	NotComparedPaths []string
	path             string
}

type Entry struct {
	Path string
	MD5  [md5.Size]byte
}

var (
	errInvalid = errors.New("invalid core checksums file (expected one release and a non-empty map of safe relative paths to MD5 checksums)")
	errVersion = errors.New("expected checksums-VERSION.json or checksums-VERSION-LOCALE.json for a response without a version")
	filename   = regexp.MustCompile(`^(checksums-)?([0-9]+(\.[0-9]+)+)(-[a-z]{2,3}(_[A-Za-z0-9]+)*)?\.json$`)
)

func releaseKey(key string) bool {
	v, locale, has := strings.Cut(key, "-")
	return policy.CoreRelease(v) && (!has || policy.CoreLocale(locale))
}

// Parse accepts the flat response, or one version key around the response
// or the map. Read tokens so even a duplicate with a JSON escape is refused.
func Parse(data []byte, name string) (*File, error) {
	if len(data) > policy.MaxChecksumBytes {
		return nil, safeopen.ErrTooLarge
	}
	if !utf8.Valid(data) {
		return nil, errInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	token := func() json.Token { v, _ := dec.Token(); return v }
	if token() != json.Delim('{') {
		return nil, errInvalid
	}
	key, _ := token().(string)
	if key != "checksums" && !releaseKey(key) {
		return nil, errInvalid
	}
	if token() != json.Delim('{') {
		return nil, errInvalid
	}
	first, _ := token().(string)
	value := token()
	depth := 2
	version := ""
	m := filename.FindStringSubmatch(name)
	switch {
	case key != "checksums":
		version = key
		if first == "checksums" && value == json.Delim('{') {
			depth++
		}
	case value == json.Delim('{') && releaseKey(first):
		version = first
		depth++
	default:
		if m == nil || !policy.CoreRelease(m[2]) {
			return nil, errVersion
		}
		version = m[2]
	}
	if depth == 3 {
		first, _ = token().(string)
		value = token()
	}
	version, locale, _ := strings.Cut(version, "-")
	f := &File{Version: version, Locale: locale, NotComparedPaths: []string{}}
	if m != nil && m[4] != "" {
		if locale != "" && locale != m[4][1:] {
			return nil, errInvalid
		}
		f.Locale = m[4][1:]
		if !policy.CoreLocale(f.Locale) {
			return nil, errVersion
		}
	}
	seen := map[string]bool{}
	for path := first; ; {
		if len(seen) >= policy.MaxChecksumEntries {
			return nil, safeopen.ErrTooLarge
		}
		if seen[path] || !policy.ChecksumPath(path) {
			return nil, errInvalid
		}
		seen[path] = true
		sum, _ := value.(string)
		e := Entry{Path: path}
		if len(sum) != md5.Size*2 {
			return nil, errInvalid
		}
		if _, err := hex.Decode(e.MD5[:], []byte(sum)); err != nil {
			return nil, errInvalid
		}
		if policy.CorePath(path) {
			f.Entries = append(f.Entries, e)
		} else {
			f.NotCompared++
			if policy.ExcludedPath(path) {
				f.NotComparedPaths = append(f.NotComparedPaths, path)
			}
		}
		if !dec.More() {
			break
		}
		path, _ = token().(string)
		value = token()
	}
	for range depth {
		if token() != json.Delim('}') {
			return nil, errInvalid
		}
	}
	if _, err := dec.Token(); err != io.EOF || len(seen) == 0 {
		return nil, errInvalid
	}
	if len(f.Entries) == 0 {
		return nil, errors.New("the checksum file must list at least one core path FleetRune compares")
	}
	slices.SortFunc(f.Entries, func(a, b Entry) int { return textfmt.NaturalCompare(a.Path, b.Path) })
	slices.SortFunc(f.NotComparedPaths, textfmt.NaturalCompare)
	return f, nil
}
