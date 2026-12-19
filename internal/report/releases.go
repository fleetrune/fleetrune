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
	switch BranchStatus(inv.WordPress) {
	case BranchBehind:
		c.CoreBehind++
	case BranchNewerMajor:
		c.CoreNewerMajor++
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
	for item := range inv.Installations() {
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
		}
	}
}

func (c ReleaseCoverage) Text() string {
	s := fmt.Sprintf("Release data known for %d of %d components (%d could not be checked: own update source, uncertain identity or outside the directories; %d not listed).", c.Known, c.Total, c.OwnSource, c.NotListed)
	if c.plugins.Results > 0 {
		label := "Release data"
		if c.mixed {
			label = "Lowest coverage"
		}
		s += fmt.Sprintf(" %s: %s of the plugin directory, %s of the theme directory.", label, c.plugins.Percent(), c.themes.Percent())
	}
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

const textReleaseStale = "The release data was older than the allowed age when this scan ran. Fetch a new file with fleetrune-advisories fetch --source=releases --out-dir=DIR."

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
	for _, item := range updates[:min(limit, len(updates))] {
		r := item.Release
		if item.Type == model.ComponentCore && inv.WordPress.Release.BranchLatest != nil {
			lines = append(lines, coreReleaseLine(inv.WordPress))
			continue
		}
		line := names.name(item.Type, item.Slug, item.EntryID, deref(item.Version), "", false) + " " + *item.Version + " → " + *r.Latest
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
		for item := range inv.Installations() {
			if r := item.Release; r.Reason != nil && strings.HasPrefix(*r.Reason, "identity uncertain:") {
				name := item.Slug
				if item.EntryID != nil {
					name = *item.EntryID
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

func coreReleaseLine(wp model.WordPress) string {
	branch := *wp.Release.BranchLatest
	line := fmt.Sprintf("WordPress %s: %s is the newest %s release", *wp.Version, branch, model.CoreBranch(branch))
	if branch == wp.Release.Latest {
		return line + " and the newest release overall."
	}
	return line + "; " + wp.Release.Latest + " is the newest release."
}
