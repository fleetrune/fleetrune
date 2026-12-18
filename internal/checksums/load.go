package checksums

import (
	"crypto/md5"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/optionfile"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report/textfmt"
	"github.com/fleetrune/fleetrune/internal/safeopen"
)

// Source holds one explicit file or a directory of responses. Load checks
// them all before scan-all writes its first inventory.
type Source struct {
	Files     []*File
	directory bool
	path      string
}

// Budget is shared by all the sources of a run.
type Budget struct {
	files int
	bytes int
}

func fileError(path string, err error) error {
	return fmt.Errorf("%q: %w", textfmt.Sanitize(filepath.Base(path)), err)
}

func (b *Budget) Load(path string, roots []string) (*Source, error) {
	if _, err := md5.New().Write(nil); err != nil {
		return nil, fileError(path, errors.New("MD5 is disabled by the runtime"))
	}
	resolved, err := safeopen.Resolve(path)
	if err != nil {
		return nil, fileError(path, err)
	}
	if err = optionfile.CheckOutside(resolved, roots); err != nil {
		return nil, fileError(path, err)
	}
	st, err := os.Lstat(resolved)
	if err != nil {
		return nil, fileError(path, safeopen.ErrUnreadable)
	}
	src := &Source{directory: st.IsDir(), path: resolved}
	paths := []string{path}
	if src.directory {
		names, err := safeopen.Names(resolved, policy.MaxChecksumDirEntries)
		if errors.Is(err, safeopen.ErrTooLarge) {
			return nil, fileError(path, fmt.Errorf("too many directory entries (limit %d)", policy.MaxChecksumDirEntries))
		}
		if err != nil {
			return nil, fileError(path, err)
		}
		slices.Sort(names)
		paths = nil
		for _, name := range names {
			if strings.HasPrefix(name, "checksums-") && len(name) >= len("checksums-.json") && strings.HasSuffix(name, ".json") {
				paths = append(paths, filepath.Join(resolved, name))
			}
		}
	}
	for _, p := range paths {
		if b.files >= policy.MaxChecksumFiles {
			return nil, fileError(path, fmt.Errorf("too many checksum files (limit %d per run)", policy.MaxChecksumFiles))
		}
		left := policy.MaxChecksumInputBytes - b.bytes
		data, target, err := optionfile.Read(p, roots, int64(min(left, policy.MaxChecksumBytes)))
		if errors.Is(err, safeopen.ErrTooLarge) && left < policy.MaxChecksumBytes {
			return nil, fileError(p, fmt.Errorf("checksum files exceed %d MiB in total", policy.MaxChecksumInputBytes>>20))
		}
		if err != nil {
			return nil, fileError(p, err)
		}
		b.bytes += len(data)
		b.files++
		name := filepath.Base(p)
		if !filename.MatchString(name) && !src.directory {
			name = filepath.Base(target)
		}
		f, err := Parse(data, name)
		if err != nil {
			return nil, fileError(p, err)
		}
		f.path = target
		for _, other := range src.Files {
			if f.Locale == other.Locale && advisory.SameRelease(model.ComponentCore, f.Version, other.Version) {
				return nil, fileError(p, errors.New("more than one checksum file for the same version and locale"))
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

// Select prefers the package locale, then a file without one.
func (s *Source) Select(version *string, locale string) (*File, string) {
	if version == nil {
		return nil, model.ReasonUnknownVersion
	}
	var generic *File
	found := false
	for _, f := range s.Files {
		if !advisory.SameRelease(model.ComponentCore, *version, f.Version) {
			continue
		}
		found = true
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
	if found {
		return nil, model.ReasonLocaleMismatch
	}
	if s.directory {
		return nil, model.ReasonNoChecksums
	}
	return nil, model.ReasonVersionMismatch
}
