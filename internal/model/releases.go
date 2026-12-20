package model

import (
	"fmt"
	"iter"
	"regexp"
	"strings"
	"time"

	"github.com/fleetrune/fleetrune/internal/policy"
)

// ReleaseHints keeps only the facts needed during a scan. A malformed
// header and a missing one both give a null installed version in JSON.
type ReleaseHints struct {
	CustomThemes   map[string]bool // by theme slug
	InvalidThemes  map[string]bool
	InvalidPlugins map[string]bool // by standard plugin entry ID
	InvalidCore    bool
}

// ReleaseMeta describes the directory snapshot at scan time.
type ReleaseMeta struct {
	GeneratedAt string            `json:"generated_at"`
	Age         int               `json:"age"` // signed seconds
	Stale       bool              `json:"stale"`
	File        string            `json:"file"`
	Plugins     DirectoryCoverage `json:"plugins"`
	Themes      DirectoryCoverage `json:"themes"`
}

// DirectoryCoverage compares distinct slugs with the highest reported total.
type DirectoryCoverage struct {
	Records int `json:"records"`
	Results int `json:"results"`
}

// Covered uses the exact counts, before rounding for display.
func (d DirectoryCoverage) Covered() bool {
	return d.Records > 0 && d.Records <= d.Results && d.Results <= policy.MaxReleaseEntries &&
		d.Records*100 >= d.Results*99
}

func (d DirectoryCoverage) Percent() string {
	if d.Records == d.Results {
		return "100%"
	}
	// Do not round a small gap away.
	if d.Records*2000 >= d.Results*1999 {
		return "over 99.9%"
	}
	return fmt.Sprintf("%.1f%%", 100*float64(d.Records)/float64(d.Results))
}

// CoreRelease keeps the installed branch separate from the newest offer.
type CoreRelease struct {
	Latest       string  `json:"latest"`
	BranchLatest *string `json:"branch_latest,omitempty" since:"1.2" optional:"true"`
	State        string  `json:"state"`
	RequiresWP   *string `json:"requires_wp"`
	RequiresPHP  *string `json:"requires_php"`
}

// The fleet groups sites by the newest release across all branches.
func (r *CoreRelease) comparison() *Release {
	if r == nil {
		return nil
	}
	return &Release{Latest: &r.Latest, State: r.State}
}

var numbered = regexp.MustCompile(`^([0-9]+\.[0-9]+)(\.[0-9]+)?$`)

// CoreBranch returns the major.minor of a numbered core release, or "".
func CoreBranch(v string) string {
	if len(v) <= policy.MaxVersionLen {
		if m := numbered.FindStringSubmatch(v); m != nil {
			return m[1]
		}
	}
	return ""
}

// InstalledBranch also recognises a leading v and development suffixes.
// Directory offers themselves must be numbered releases.
func InstalledBranch(v string) string {
	if strings.HasPrefix(v, "v") || strings.HasPrefix(v, "V") {
		v = v[1:]
	}
	number, _, _ := strings.Cut(v, "-")
	return CoreBranch(number)
}

// ValidReleaseTime bounds the generation time relative to the reader's clock.
func ValidReleaseTime(generated, now time.Time) bool {
	return generated.Year() >= 2003 && !generated.After(now.Add(policy.MaxClockSkew))
}

// Release describes a listed version, independently of any advisory.
type Release struct {
	Latest      *string `json:"latest"`
	State       string  `json:"state"`
	Reason      *string `json:"reason,omitempty" since:"1.2" optional:"true"`
	Note        *string `json:"note,omitempty" since:"1.2" optional:"true"`
	RequiresWP  *string `json:"requires_wp"`
	RequiresPHP *string `json:"requires_php"`
}

const (
	ReleaseAvailable     = "update_available"
	ReleaseCurrent       = "up_to_date"
	ReleaseAhead         = "newer_than_listed"
	ReleaseNotListed     = "not_listed"
	ReleaseOwnSource     = "not_checked_source"
	ReleaseUnknown       = "version_unknown"
	ReleaseNotComparable = "not_comparable"
)

const (
	ReleaseSingleFile  = "identity uncertain: single-file plugin"
	ReleaseMainUnknown = "main file unknown: several plugin entries in this folder"
	ReleaseExtraEntry  = "identity uncertain: extra plugin entry"
	ReleaseNestedTheme = "identity uncertain: nested theme"
	ReleaseChildTheme  = "identity uncertain: child theme"
	ReleaseCustom      = "custom update source"
	ReleaseMustUse     = "must-use plugin"
	ReleaseComposer    = "Composer package"
)

type PluginFolder struct {
	entries, matches int
	main             string
}

// PluginFolders keeps single files and must-use plugins out of the count.
func (inv *Inventory) PluginFolders() map[string]PluginFolder {
	folders := map[string]PluginFolder{}
	for _, p := range inv.Plugins {
		_, file, ok := strings.Cut(p.EntryID, "/")
		if p.Kind != PluginStandard || !ok {
			continue
		}
		f := folders[p.Slug]
		f.entries++
		if strings.EqualFold(file, p.Slug+".php") {
			f.matches++
			f.main = p.EntryID
		}
		folders[p.Slug] = f
	}
	return folders
}

// ReleaseNote keeps every candidate visible when there is no unique main file.
func (p Plugin) ReleaseNote(folders map[string]PluginFolder) string {
	f := folders[p.Slug]
	if p.Kind == PluginStandard && strings.Contains(p.EntryID, "/") && f.entries > 1 && f.matches != 1 && p.OriginHint != OriginCustomUpdateSource {
		return ReleaseMainUnknown
	}
	return ""
}

// ReleaseReason says why a folder or file cannot identify a public plugin.
func (p Plugin) ReleaseReason(folders map[string]PluginFolder) string {
	f := folders[p.Slug]
	switch {
	case p.Kind != PluginStandard:
		return ReleaseMustUse
	case !strings.Contains(p.EntryID, "/") && p.EntryID != "hello.php":
		return ReleaseSingleFile
	case strings.Contains(p.EntryID, "/") && f.matches == 1 && p.EntryID != f.main:
		return ReleaseExtraEntry
	case p.OriginHint == OriginCustomUpdateSource:
		return ReleaseCustom
	}
	return ""
}

func (t Theme) ReleaseReason(listed, custom bool) string {
	switch {
	case strings.Contains(t.Slug, "/"):
		return ReleaseNestedTheme
	case t.Parent != nil && listed:
		return ReleaseChildTheme
	case custom:
		return ReleaseCustom
	}
	return ""
}

// Installation is one component, including those without a directory source.
type Installation struct {
	Type, Slug       string
	EntryID, Version *string
	Release          *Release
	Active           *bool
	Plugin           *Plugin // for grouping entry files, nil for other types
}

// Installations visits components in inventory order.
func (inv *Inventory) Installations() iter.Seq[Installation] {
	return func(yield func(Installation) bool) {
		if !inv.WordPress.Component && !yield(Installation{ComponentCore, "wordpress", nil, inv.WordPress.Version, inv.WordPress.Release.comparison(), nil, nil}) {
			return
		}
		for i := range inv.Plugins {
			p := &inv.Plugins[i]
			if !yield(Installation{ComponentPlugin, p.Slug, &p.EntryID, p.Version, p.Release, p.Active, p}) {
				return
			}
		}
		for _, t := range inv.Themes {
			if !yield(Installation{ComponentTheme, t.Slug, nil, t.Version, t.Release, t.Active, nil}) {
				return
			}
		}
		for i := range inv.Composer {
			p := &inv.Composer[i]
			if !yield(Installation{ComponentComposer, p.Name, nil, &p.Version, p.Release, nil, nil}) {
				return
			}
		}
	}
}
