// Package releases reads a local snapshot of the public directories.
package releases

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"time"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/advisory/jsonguard"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/optionfile"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report"
	"github.com/fleetrune/fleetrune/internal/safeopen"
)

const Format = "fleetrune-releases"
const Version = "1.0"

type File struct {
	Format      string           `json:"format"`
	Version     string           `json:"version"`
	GeneratedAt string           `json:"generated_at"`
	Sources     []Source         `json:"sources"`
	Core        Core             `json:"core"`
	Plugins     map[string]Entry `json:"plugins"`
	Themes      map[string]Entry `json:"themes"`
	path, name  string
}

type Source struct {
	Name           string           `json:"name"`
	Complete       bool             `json:"complete"`
	Records        int              `json:"records"`
	Directory      *DirectoryCounts `json:"directory,omitempty" optional:"true"`
	InvalidReasons []string         `json:"invalid_reasons,omitempty" optional:"true"`
}

// Only these fixed descriptions may reach inspect. Keep them beside
// directory, so the file stays within the same JSON depth limit.
const (
	MaxInvalidReasons = 5
	RowType           = "row is not an object"
	SlugType          = "slug is not a string"
	SlugEmpty         = "slug missing or empty"
	SlugLong          = "slug too long"
	SlugPrefix        = "invalid slug prefix"
	SlugCharacters    = "slug has invalid characters"
	VersionType       = "version is not a string"
	VersionEmpty      = "version missing or empty"
	VersionLong       = "version too long"
	VersionDigit      = "version has no digit"
	VersionCharacters = "version has invalid characters"
)

func (s Source) validReasons() bool {
	if s.InvalidReasons == nil {
		return true // older files have only the invalid count
	}
	n := len(s.InvalidReasons)
	if s.Directory == nil || n == 0 || n > MaxInvalidReasons || n > s.Directory.Invalid {
		return false
	}
	for i, reason := range s.InvalidReasons {
		switch reason {
		case RowType, SlugType, SlugEmpty, SlugLong, SlugPrefix, SlugCharacters,
			VersionType, VersionEmpty, VersionLong, VersionDigit, VersionCharacters:
		default:
			return false
		}
		if slices.Contains(s.InvalidReasons[:i], reason) {
			return false
		}
	}
	return true
}

// DirectoryCounts records the largest total seen while paging and the
// rows that did not add a slug. Older complete files have no counts.
type DirectoryCounts struct {
	Results    int `json:"results"`
	Duplicates int `json:"duplicates"`
	Invalid    int `json:"invalid"`
}

func (s Source) valid() bool {
	d := s.Directory
	if s.Records < 1 || s.Records > policy.MaxReleaseEntries || !s.validReasons() {
		return false
	}
	if d == nil {
		return s.Complete
	}
	const limit = policy.MaxReleasePages * policy.ReleasePageSize
	if s.Name == "core" || d.Results < s.Records || d.Results > policy.MaxReleaseEntries ||
		d.Duplicates < 0 || d.Duplicates > limit || d.Invalid < 0 || d.Invalid > limit {
		return false
	}
	rows := s.Records + d.Duplicates + d.Invalid
	return rows <= limit && d.Invalid*10 <= rows && s.Complete == (s.Records == d.Results) && s.Coverage().Covered()
}

// Coverage also handles older complete files without directory counts.
func (s Source) Coverage() model.DirectoryCoverage {
	total := s.Records
	if s.Directory != nil {
		total = s.Directory.Results
	}
	return model.DirectoryCoverage{Records: s.Records, Results: total}
}

type Core struct {
	Latest   string            `json:"latest"`
	Branches map[string]string `json:"branches"`
}

type Entry struct {
	Latest      *string `json:"latest"`
	RequiresWP  *string `json:"requires_wp"`
	RequiresPHP *string `json:"requires_php"`
	Tested      *string `json:"tested"`
	LastUpdated *string `json:"last_updated"`
}

var ErrInvalid = errors.New("invalid or incomplete release data")
var errGenerated = errors.New("release generated_at is before 2003-01-01 or more than 24 hours in the future")

func decoder(r io.Reader) *json.Decoder {
	return json.NewDecoder(jsonguard.New(r, jsonguard.Limits{MaxBytes: policy.MaxReleaseBytes, MaxDepth: 4, MaxString: 2048, MaxSpace: 4096, MaxScalar: 32, ValueDepth: 3, MaxValueBytes: 16384}))
}

// Recognise reads only as far as the top-level format field. Skip values
// token by token since a directory can fill most of the file.
func Recognise(path string) bool {
	in, _, err := safeopen.Open(path, policy.MaxReleaseBytes)
	if err != nil {
		return false
	}
	defer in.Close()
	return recognise(in)
}

func recognise(r io.Reader) bool {
	d := decoder(r)
	if !delim(d, '{') {
		return false
	}
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return false
		}
		if key == "format" {
			v, err := d.Token()
			return err == nil && v == Format
		}
		depth := 0
		for {
			v, err := d.Token()
			if err != nil {
				return false
			}
			switch v {
			case json.Delim('{'), json.Delim('['):
				depth++
			case json.Delim('}'), json.Delim(']'):
				depth--
			}
			if depth == 0 {
				break
			}
		}
	}
	return false
}

func Load(path string, roots []string, now time.Time) (*File, error) {
	resolved, err := safeopen.Resolve(path)
	if err != nil {
		return nil, err
	}
	if err := optionfile.CheckOutside(resolved, roots); err != nil {
		return nil, err
	}
	in, _, err := safeopen.Open(resolved, policy.MaxReleaseBytes)
	if err != nil {
		return nil, err
	}
	defer in.Close()
	f, err := read(in, now)
	if err != nil {
		return nil, err
	}
	f.path, f.name = resolved, filepath.Base(path)
	// Never carry separators, control characters or a drive prefix into an inventory.
	if !advisory.ValidIdentifier(f.name) {
		f.name = "withheld"
	}
	return f, nil
}

func (f *File) CheckOutside(root string) error {
	return optionfile.CheckOutside(f.path, []string{root})
}

// Read streams directory entries. A duplicate key, unknown field or a
// mismatch with any count refuses the whole file.
func Read(r io.Reader) (*File, error) {
	return read(r, time.Now())
}

func read(r io.Reader, now time.Time) (*File, error) {
	d := decoder(r)
	f := &File{Plugins: map[string]Entry{}, Themes: map[string]Entry{}}
	f.Core.Branches = map[string]string{}
	directory := func(entries map[string]Entry) bool {
		return object(d, func(slug string) bool {
			if _, dup := entries[slug]; dup || !advisory.ValidIdentifier(slug) || slug != model.LowerASCII(slug) || len(f.Plugins)+len(f.Themes) >= policy.MaxReleaseEntries {
				return false
			}
			var e Entry
			if !strict(d, &e) {
				return false
			}
			for _, v := range []*string{e.Latest, e.RequiresWP, e.RequiresPHP, e.Tested} {
				if v != nil && !advisory.ValidVersion(*v) {
					return false
				}
			}
			if e.LastUpdated != nil && !ValidUpdated(*e.LastUpdated) {
				return false
			}
			entries[slug] = e
			return true
		})
	}
	ok := fields(d, map[string]func() bool{
		"format":  func() bool { return d.Decode(&f.Format) == nil && f.Format == Format },
		"version": func() bool { return d.Decode(&f.Version) == nil && f.Version == Version },
		"generated_at": func() bool {
			return d.Decode(&f.GeneratedAt) == nil && ValidUpdated(f.GeneratedAt)
		},
		"sources": func() bool {
			if !delim(d, '[') {
				return false
			}
			for d.More() {
				var s Source
				if len(f.Sources) >= 3 || !strict(d, &s) || !s.valid() {
					return false
				}
				f.Sources = append(f.Sources, s)
			}
			return delim(d, ']')
		},
		"core": func() bool {
			return fields(d, map[string]func() bool{
				"latest": func() bool { return d.Decode(&f.Core.Latest) == nil && model.CoreBranch(f.Core.Latest) != "" },
				"branches": func() bool {
					return object(d, func(k string) bool {
						var v string
						if len(f.Core.Branches) >= 256 || f.Core.Branches[k] != "" || d.Decode(&v) != nil || k == "" || model.CoreBranch(v) != k {
							return false
						}
						f.Core.Branches[k] = v
						return true
					})
				},
			})
		},
		"plugins": func() bool { return directory(f.Plugins) },
		"themes":  func() bool { return directory(f.Themes) },
	})
	if !ok || len(f.Sources) != 3 {
		return nil, ErrInvalid
	}
	generated, _ := time.Parse(time.RFC3339, f.GeneratedAt)
	if !model.ValidReleaseTime(generated, now) {
		return nil, errGenerated
	}
	counts := map[string]int{"core": 1, "plugins": len(f.Plugins), "themes": len(f.Themes)}
	total := 0
	for _, s := range f.Sources {
		if s.Directory != nil {
			total += s.Directory.Results
		} else if s.Name != "core" {
			total += s.Records
		}
		if total > policy.MaxReleaseEntries || counts[s.Name] != s.Records {
			return nil, ErrInvalid
		}
		delete(counts, s.Name)
	}
	for _, v := range f.Core.Branches {
		if n, _ := advisory.CompareReleases(v, f.Core.Latest); n > 0 {
			return nil, ErrInvalid
		}
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, ErrInvalid
	}
	return f, nil
}

func strict(d *json.Decoder, v any) bool {
	var raw json.RawMessage
	return d.Decode(&raw) == nil && report.DecodeStrict(raw, v, "release record") == nil
}

func delim(d *json.Decoder, want json.Delim) bool {
	t, err := d.Token()
	return err == nil && t == want
}

func object(d *json.Decoder, visit func(string) bool) bool {
	if !delim(d, '{') {
		return false
	}
	for d.More() {
		k, err := d.Token()
		name, ok := k.(string)
		if err != nil || !ok || !visit(name) {
			return false
		}
	}
	return delim(d, '}')
}

func fields(d *json.Decoder, required map[string]func() bool) bool {
	return object(d, func(name string) bool {
		read := required[name]
		delete(required, name)
		return read != nil && read()
	}) && len(required) == 0
}

// ValidUpdated accepts only the UTC timestamp written by the fetcher.
func ValidUpdated(v string) bool {
	const layout = "2006-01-02T15:04:05Z"
	_, err := time.Parse(layout, v)
	return err == nil && len(v) == len(layout)
}

// Write re-reads the normalized snapshot under the scanner's limits.
func Write(w io.Writer, f *File) error {
	data, err := json.Marshal(f)
	if err != nil || len(data) >= policy.MaxReleaseBytes {
		return advisory.ErrDatasetTooLarge
	}
	// The fetcher stamps the file with its own clock.
	generated, _ := time.Parse(time.RFC3339, f.GeneratedAt)
	if _, err := read(bytes.NewReader(data), generated); err != nil {
		return ErrInvalid
	}
	if _, err := w.Write(append(data, '\n')); err != nil {
		return advisory.ErrDatasetWrite
	}
	return nil
}

func (f *File) Stale(now time.Time, maxAge time.Duration) bool {
	if maxAge == 0 {
		maxAge = policy.DefaultMaxAdvisoryAge
	}
	return advisory.IsStale(advisory.Header{FetchedAt: f.GeneratedAt}, now, maxAge)
}

// Apply adds only release information. Never borrow a public version for
// software with its own update source.
func (f *File) Apply(inv *model.Inventory, hints model.ReleaseHints, maxAge time.Duration) {
	inv.Extend12()
	now, _ := time.Parse(time.RFC3339, inv.CollectedAt)
	generated, _ := time.Parse(time.RFC3339, f.GeneratedAt)
	inv.ReleaseData = &model.ReleaseMeta{
		GeneratedAt: f.GeneratedAt, Age: int(now.Unix() - generated.Unix()),
		Stale: f.Stale(now, maxAge), File: f.name,
	}
	state := func(typ string, installed, latest *string, invalid bool) string {
		if invalid {
			return model.ReleaseNotComparable
		}
		return advisory.ReleaseState(typ, installed, latest)
	}
	latest := f.Core.Latest
	core := &model.CoreRelease{Latest: latest, State: state(model.ComponentCore, inv.WordPress.Version, &latest, hints.InvalidCore)}
	if v := inv.WordPress.Version; v != nil {
		if branch, ok := f.Core.Branches[model.InstalledBranch(*v)]; ok {
			core.BranchLatest = &branch
		}
	}
	// Read requires latest to be at least as new as every branch.
	inv.WordPress.Release = core
	for _, s := range f.Sources {
		switch s.Name {
		case "plugins":
			inv.ReleaseData.Plugins = s.Coverage()
		case "themes":
			inv.ReleaseData.Themes = s.Coverage()
		}
	}
	lookup := func(typ string, entries map[string]Entry, slug string, v *string, reason string, invalid bool) *model.Release {
		if reason != "" {
			return &model.Release{State: model.ReleaseOwnSource, Reason: &reason}
		}
		e, ok := entries[slug]
		if !ok {
			return &model.Release{State: model.ReleaseNotListed}
		}
		return &model.Release{Latest: e.Latest, State: state(typ, v, e.Latest, invalid), RequiresWP: e.RequiresWP, RequiresPHP: e.RequiresPHP}
	}
	folders := inv.PluginFolders()
	for i := range inv.Plugins {
		p := &inv.Plugins[i]
		slug := model.SoftwareSlug(model.ComponentPlugin, p.Slug, &p.EntryID)
		p.Release = lookup(model.ComponentPlugin, f.Plugins, slug, p.Version, p.ReleaseReason(folders), hints.InvalidPlugins[p.EntryID])
		if note := p.ReleaseNote(folders); note != "" {
			p.Release.Note = &note
		}
	}
	for i := range inv.Themes {
		t := &inv.Themes[i]
		slug := model.MatchSlug(model.ComponentTheme, t.Slug)
		_, listed := f.Themes[slug]
		t.Release = lookup(model.ComponentTheme, f.Themes, slug, t.Version, t.ReleaseReason(listed, hints.CustomThemes[t.Slug]), hints.InvalidThemes[t.Slug])
	}
	for i := range inv.Composer {
		inv.Composer[i].Release = &model.Release{State: model.ReleaseOwnSource, Reason: model.Str(model.ReleaseComposer)}
	}
}
