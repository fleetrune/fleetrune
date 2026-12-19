// Package releases reads a local snapshot of the public directories. Only
// complete snapshots can say that a slug is missing.
package releases

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"regexp"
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
	Name     string `json:"name"`
	Complete bool   `json:"complete"`
	Records  int    `json:"records"`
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
var head = regexp.MustCompile(`^\s*\{\s*"format"\s*:\s*"fleetrune-releases"`)

func Recognise(start []byte) bool { return head.Match(start) }

func Load(path string, roots []string) (*File, error) {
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
	f, err := Read(in)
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
	d := json.NewDecoder(jsonguard.New(r, jsonguard.Limits{MaxBytes: policy.MaxReleaseBytes, MaxDepth: 4, MaxString: 2048, MaxSpace: 4096, MaxScalar: 32, ValueDepth: 3, MaxValueBytes: 16384}))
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
			if d.Decode(&f.GeneratedAt) != nil {
				return false
			}
			_, err := time.Parse("2006-01-02T15:04:05Z", f.GeneratedAt)
			return err == nil && len(f.GeneratedAt) == 20
		},
		"sources": func() bool {
			if !delim(d, '[') {
				return false
			}
			for d.More() {
				var s Source
				if len(f.Sources) >= 3 || !strict(d, &s) || !s.Complete || s.Records < 1 {
					return false
				}
				f.Sources = append(f.Sources, s)
			}
			return delim(d, ']')
		},
		"core": func() bool {
			return fields(d, map[string]func() bool{
				"latest": func() bool { return d.Decode(&f.Core.Latest) == nil && Branch(f.Core.Latest) != "" },
				"branches": func() bool {
					return object(d, func(k string) bool {
						var v string
						if len(f.Core.Branches) >= 256 || f.Core.Branches[k] != "" || d.Decode(&v) != nil || k == "" || Branch(v) != k {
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
	counts := map[string]int{"core": 1, "plugins": len(f.Plugins), "themes": len(f.Themes)}
	for _, s := range f.Sources {
		if counts[s.Name] != s.Records {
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

var numbered = regexp.MustCompile(`^([0-9]+\.[0-9]+)(\.[0-9]+)?$`)

// Branch returns the major.minor of a numbered core release, or "".
func Branch(v string) string {
	if len(v) <= policy.MaxVersionLen {
		if m := numbered.FindStringSubmatch(v); m != nil {
			return m[1]
		}
	}
	return ""
}

var updated = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}([ T][0-9]{1,2}:[0-9]{2}(:[0-9]{2})?( (am|pm) GMT| GMT|Z)?)?$`)

func ValidUpdated(v string) bool { return updated.MatchString(v) }

// Write re-reads the normalized snapshot under the scanner's limits.
func Write(w io.Writer, f *File) error {
	data, err := json.Marshal(f)
	if err != nil || len(data) >= policy.MaxReleaseBytes {
		return advisory.ErrDatasetTooLarge
	}
	if _, err := Read(bytes.NewReader(data)); err != nil {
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
	state := func(installed, latest *string, invalid bool) string {
		if invalid {
			return model.ReleaseNotComparable
		}
		return advisory.ReleaseState(installed, latest)
	}
	latest := f.Core.Latest
	inv.WordPress.Release = &model.Release{Latest: &latest, State: state(inv.WordPress.Version, &latest, hints.InvalidCore)}
	lookup := func(entries map[string]Entry, slug string, v *string, custom, invalid bool) *model.Release {
		if custom {
			return &model.Release{State: model.ReleaseOwnSource}
		}
		e, ok := entries[slug]
		if !ok {
			return &model.Release{State: model.ReleaseNotListed}
		}
		return &model.Release{Latest: e.Latest, State: state(v, e.Latest, invalid), RequiresWP: e.RequiresWP, RequiresPHP: e.RequiresPHP}
	}
	for i := range inv.Plugins {
		p := &inv.Plugins[i]
		slug := model.SoftwareSlug(model.ComponentPlugin, p.Slug, &p.EntryID)
		custom := p.Kind != model.PluginStandard || p.OriginHint == model.OriginCustomUpdateSource
		p.Release = lookup(f.Plugins, slug, p.Version, custom, hints.InvalidPlugins[p.EntryID])
	}
	for i := range inv.Themes {
		t := &inv.Themes[i]
		t.Release = lookup(f.Themes, model.MatchSlug(model.ComponentTheme, t.Slug), t.Version, hints.CustomThemes[t.Slug], hints.InvalidThemes[t.Slug])
	}
	for i := range inv.Composer {
		inv.Composer[i].Release = &model.Release{State: model.ReleaseOwnSource}
	}
}
