package report

import (
	"fmt"
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/model"
	tf "github.com/fleetrune/fleetrune/internal/report/textfmt"
)

// ReleaseCoverage counts installed entries, including ones whose release
// could not be checked. The latest can be known without an installed version.
type ReleaseCoverage struct {
	Total          int `json:"total"`
	Known          int `json:"known"`
	OwnSource      int `json:"not_checked_source"`
	NotListed      int `json:"not_listed"`
	NoData         int `json:"no_data"`
	Unknown        int `json:"version_unknown"`
	NotComparable  int `json:"not_comparable"`
	Updates        int `json:"updates"`
	CoreBehind     int `json:"core_behind"`
	CoreNewerMajor int `json:"core_newer_major"`
	StaleSites     int `json:"stale_sites"`

	updates, sites  int // distinct site and component pairs, and sites behind
	plugins, themes model.DirectoryCoverage
	mixed           bool
}

const (
	BranchBehind     = "behind"
	BranchNewerMajor = "newer_major"
)

// BranchStatus distinguishes core updates only when the file lists the
// installed branch. A development build can be ahead of that listing.
func BranchStatus(wp model.WordPress) string {
	r := wp.Release
	if r == nil || r.BranchLatest == nil || r.State != model.ReleaseAvailable {
		return ""
	}
	switch advisory.ReleaseState(model.ComponentCore, wp.Version, r.BranchLatest) {
	case model.ReleaseAvailable:
		return BranchBehind
	case model.ReleaseCurrent:
		if model.CoreBranch(r.Latest) != model.CoreBranch(*r.BranchLatest) {
			return BranchNewerMajor
		}
	}
	return ""
}

func (c *ReleaseCoverage) Add(inv *model.Inventory) {
	c.AddSelected(inv, nil)
}

// AddSelected counts only matching entries. The age and completeness
// of the release data still apply to the whole site.
func (c *ReleaseCoverage) AddSelected(inv *model.Inventory, active *bool) {
	if active == nil {
		switch BranchStatus(inv.WordPress) {
		case BranchBehind:
			c.CoreBehind++
		case BranchNewerMajor:
			c.CoreNewerMajor++
		}
	}
	if m := inv.ReleaseData; m != nil {
		if m.Stale {
			c.StaleSites++
		}
		// Different sites may have been scanned with different files.
		keepLowest := func(low *model.DirectoryCoverage, d model.DirectoryCoverage) {
			if low.Results == 0 {
				*low = d
				return
			}
			a, b := int64(d.Records)*int64(low.Results), int64(low.Records)*int64(d.Results)
			c.mixed = c.mixed || a != b
			if a < b {
				*low = d
			}
		}
		keepLowest(&c.plugins, m.Plugins)
		keepLowest(&c.themes, m.Themes)
	}
	behind := map[[2]string]bool{}
	for item := range inv.Installations() {
		if active != nil && (item.Active == nil || *item.Active != *active) {
			continue
		}
		c.Total++
		r := item.Release
		if r == nil {
			c.NoData++
			continue
		}
		if r.Latest != nil {
			c.Known++
		}
		switch r.State {
		case model.ReleaseOwnSource:
			c.OwnSource++
		case model.ReleaseNotListed:
			c.NotListed++
		case model.ReleaseUnknown:
			c.Unknown++
		case model.ReleaseNotComparable:
			c.NotComparable++
		case model.ReleaseAvailable:
			c.Updates++
			behind[[2]string{item.Type, item.Slug}] = true
		}
	}
	if len(behind) > 0 {
		c.updates += len(behind)
		c.sites++
	}
}

// UpdateCounts counts a plugin once per site even with several entry files.
func (c ReleaseCoverage) UpdateCounts() (int, int) { return c.updates, c.sites }

func (c ReleaseCoverage) Text() string {
	s := fmt.Sprintf("Compared with WordPress.org: %s · Not in the directory: %s · Not checked (own update source, must-use, uncertain): %s.", FormatInt(c.Known), FormatInt(c.NotListed), FormatInt(c.OwnSource))
	s += c.DirectoryText()
	if c.NoData > 0 {
		s += " " + plural(c.NoData, "component", "components") + " without a release file."
	}
	if c.NotListed > 0 {
		s += " A missing slug may be private, closed or missed by the fetch."
	}
	if c.Unknown+c.NotComparable > 0 {
		s += fmt.Sprintf(" %d versions unknown or not comparable.", c.Unknown+c.NotComparable)
	}
	if c.StaleSites > 0 {
		s += fmt.Sprintf(" Sites with stale release data: %d.", c.StaleSites)
	}
	return s
}

// DirectoryText describes the share of each public directory saved.
func (c ReleaseCoverage) DirectoryText() string {
	if c.plugins.Results == 0 {
		return ""
	}
	label := "Release data"
	if c.mixed {
		label = "Lowest coverage"
	}
	return fmt.Sprintf(" %s: %s of the plugin directory, %s of the theme directory.", label, c.plugins.Percent(), c.themes.Percent())
}

const textReleaseStale = "The release data was older than the allowed age when this scan ran. Fetch a new file with "

func releaseDate(inv *model.Inventory) string {
	m := inv.ReleaseData
	from, _ := ParseTime(m.GeneratedAt)
	to, _ := ParseTime(inv.CollectedAt)
	date := FormatTime(m.GeneratedAt)
	if m.Stale {
		return "Compared with release data from " + date + ", " + Age(from, to) + " old — newer releases may be missing."
	}
	if from.After(to) {
		return "Release data generated " + date + " (" + Age(to, from) + " after this scan). Check the clocks."
	}
	return "Release data generated " + date + " (" + Age(from, to) + " before this scan)."
}

func releaseLines(inv *model.Inventory) []string {
	const limit = 20
	var coverage ReleaseCoverage
	coverage.Add(inv)
	lines := []string{releaseDate(inv), fmt.Sprintf("Components with a newer release: %d.", coverage.Updates)}
	// A current core branch still belongs in the report, but does
	// not take a place from an available update.
	if core := inv.WordPress.Release; core.BranchLatest != nil && core.State != model.ReleaseAvailable {
		lines = append(lines, coreReleaseLine(inv.WordPress))
	}
	names := NamesOf(inv.Plugins)
	var updates []model.Installation
	for item := range inv.Installations() {
		if item.Release.State == model.ReleaseAvailable {
			updates = append(updates, item)
		}
	}
	slices.SortStableFunc(updates, func(a, b model.Installation) int {
		if a.Type != b.Type {
			return strings.Compare(a.Type, b.Type)
		}
		return tf.NaturalCompare(a.Slug, b.Slug)
	})
	fixes := releaseFixes(inv)
	shown := map[string]bool{}
	for _, item := range updates[:min(limit, len(updates))] {
		if item.Type == model.ComponentPlugin {
			shown[item.Slug] = true
		}
		note := ""
		key := componentKey(item.Type, item.Slug, item.EntryID, deref(item.Version))
		if v := fixes[key]; v != "" {
			if order, ok := advisory.CompareReleases(v, *item.Release.Latest); ok && order < 0 {
				note = " (" + v + " clears the known findings)"
			}
		}
		r := item.Release
		if item.Type == model.ComponentCore && inv.WordPress.Release.BranchLatest != nil {
			lines = append(lines, strings.TrimSuffix(coreReleaseLine(inv.WordPress), ".")+note+".")
			continue
		}
		line := names.name(item.Type, item.Slug, item.EntryID, deref(item.Version), "", false) + " " + *item.Version + " → " + *r.Latest + note
		if v := r.RequiresWP; v != nil {
			line += ", requires WordPress " + *v
			if core := inv.WordPress.Version; core != nil {
				if n, ok := advisory.CompareReleases(*core, *v); ok && n < 0 {
					line += " (installed core is older)"
				}
			} else {
				line += " (installed core unknown)"
			}
		}
		if v := r.RequiresPHP; v != nil {
			line += ", requires PHP " + *v
		}
		if r.Note != nil {
			line += ", " + *r.Note
		}
		lines = append(lines, line)
	}
	if len(updates) > limit {
		lines = append(lines, fmt.Sprintf("%d more.", len(updates)-limit))
	}
	for _, p := range inv.Plugins {
		if r := p.Release; r.Note != nil && r.State != model.ReleaseAvailable {
			lines = append(lines, p.EntryID+" (plugin): "+*r.Note+".")
		}
	}
	if coverage.OwnSource > 0 {
		compared := map[string]bool{}
		custom := map[string]bool{}
		for _, p := range inv.Plugins {
			if p.OriginHint == model.OriginCustomUpdateSource {
				custom[p.EntryID] = true
			}
			if p.Kind == model.PluginStandard && p.Release.Latest != nil && strings.Contains(p.EntryID, "/") {
				compared[p.Slug] = true
			}
		}
		for item := range inv.Installations() {
			if r := item.Release; r.Reason != nil && strings.HasPrefix(*r.Reason, "identity uncertain:") {
				name := item.Slug
				if item.EntryID != nil {
					name = *item.EntryID
				}
				if *r.Reason == model.ReleaseExtraEntry && compared[item.Slug] && !custom[name] {
					where := pick(shown[item.Slug], "above", "with WordPress.org")
					lines = append(lines, name+" (plugin): second plugin file of "+item.Slug+" (compared "+where+"); not compared separately.")
					continue
				}
				lines = append(lines, name+" ("+item.Type+"): "+*r.Reason+". Check its origin.")
			}
		}
	}
	lines = append(lines, coverage.Text())
	if coverage.Updates > 0 {
		lines = append(lines, "Requirements are for the listed release. PHP and compatibility were not checked. See vulnerabilities separately for fixes.")
	}
	return lines
}

// Only a target checked against all records can clear the known
// findings. Include accepted findings and leave out partial fixes.
func releaseFixes(inv *model.Inventory) map[string]string {
	fixes := map[string]string{}
	for _, u := range componentUpdates(inv.Findings, inv.Extended(), Options{}.updates(inv)) {
		if u.unfixed > 0 || u.malicious {
			continue
		}
		key := componentKey(u.typ, u.slug, u.entry, u.installed)
		if u.confirmed {
			fixes[key] = u.target
		} else if u.found != nil && u.found.State == advisory.Clean {
			fixes[key] = u.found.Version
		}
	}
	return fixes
}

func coreReleaseLine(wp model.WordPress) string {
	branch := *wp.Release.BranchLatest
	line := fmt.Sprintf("WordPress %s: %s is the newest %s release", *wp.Version, branch, model.CoreBranch(branch))
	if branch == wp.Release.Latest {
		return line + " and the newest release overall."
	}
	return line + "; " + wp.Release.Latest + " is the newest release."
}
