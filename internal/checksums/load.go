package checksums

import (
	"crypto/md5"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/optionfile"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/safeopen"
)

// Source holds one explicit file or a directory of responses. Load checks
// them all before scan-all writes its first inventory.
type Source struct {
	Files     []*File
	directory bool
	path      string
}

func Load(path string, roots []string, left int) (*Source, error) {
	if _, err := md5.New().Write(nil); err != nil {
		return nil, errors.New("MD5 is disabled by the runtime")
	}
	resolved, err := safeopen.Resolve(path)
	if err != nil {
		return nil, err
	}
	if err = optionfile.CheckOutside(resolved, roots); err != nil {
		return nil, err
	}
	st, err := os.Lstat(resolved)
	if err != nil {
		return nil, safeopen.ErrUnreadable
	}
	src := &Source{directory: st.IsDir(), path: resolved}
	paths := []string{path}
	if src.directory {
		names, err := safeopen.Names(resolved, policy.MaxChecksumDirEntries)
		if errors.Is(err, safeopen.ErrTooLarge) {
			return nil, errors.New("too many directory entries (limit 256)")
		}
		if err != nil {
			return nil, err
		}
		slices.Sort(names)
		paths = nil
		for _, name := range names {
			if strings.HasSuffix(name, ".json") {
				paths = append(paths, filepath.Join(resolved, name))
			}
		}
	}
	if len(paths) > left {
		return nil, errors.New("too many checksum files (limit 16 per run)")
	}
	for _, p := range paths {
		data, target, err := optionfile.Read(p, roots, policy.MaxChecksumBytes)
		if err != nil {
			return nil, err
		}
		name := filepath.Base(p)
		if src.directory && !strings.HasPrefix(name, "checksums-") {
			name = ""
		}
		if !filename.MatchString(name) && !src.directory {
			name = filepath.Base(target)
		}
		f, err := Parse(data, name)
		if err != nil {
			return nil, err
		}
		f.path = target
		for _, other := range src.Files {
			if f.Locale == other.Locale && advisory.SameRelease(model.ComponentCore, f.Version, other.Version) {
				return nil, errors.New("more than one checksum file for the same version and locale")
			}
		}
		src.Files = append(src.Files, f)
	}
	return src, nil
}

func (s *Source) CheckOutside(root string) error {
	if err := optionfile.CheckOutside(s.path, []string{root}); err != nil {
		return err
	}
	for _, f := range s.Files {
		if err := optionfile.CheckOutside(f.path, []string{root}); err != nil {
			return err
		}
	}
	return nil
}

// Select prefers a known locale, then a file without one. Never guess
// between two locales when version.php gives none.
func (s *Source) Select(version *string, locale string) (*File, string) {
	if version == nil {
		return nil, model.ReasonUnknownVersion
	}
	var generic, single *File
	count := 0
	for _, f := range s.Files {
		if !advisory.SameRelease(model.ComponentCore, *version, f.Version) {
			continue
		}
		count++
		single = f
		if f.Locale == locale {
			return f, ""
		}
		if f.Locale == "" {
			generic = f
		}
	}
	if generic != nil {
		return generic, ""
	}
	if locale == "" && count == 1 {
		return single, ""
	}
	if count != 0 {
		return nil, model.ReasonLocaleMismatch
	}
	if s.directory {
		return nil, model.ReasonNoChecksums
	}
	return nil, model.ReasonVersionMismatch
}
