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
	Total         int `json:"total"`
	Known         int `json:"known"`
	OwnSource     int `json:"not_checked_source"`
	NotListed     int `json:"not_listed"`
	NoData        int `json:"no_data"`
	Unknown       int `json:"version_unknown"`
	NotComparable int `json:"not_comparable"`
	Updates       int `json:"updates"`
	StaleSites    int `json:"stale_sites"`
}

func (c *ReleaseCoverage) Add(inv *model.Inventory) {
	if inv.ReleaseData != nil && inv.ReleaseData.Stale {
		c.StaleSites++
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
	s := fmt.Sprintf("Release data known for %d of %d components (%d could not be checked: own update source or outside the directories; %d not listed).", c.Known, c.Total, c.OwnSource, c.NotListed)
	if c.NoData > 0 {
		s += fmt.Sprintf(" %d without a release file.", c.NoData)
	}
	if c.NotListed > 0 {
		s += " A missing slug may have been closed or never listed."
	}
	if c.Unknown+c.NotComparable > 0 {
		s += fmt.Sprintf(" %d versions unknown or not comparable.", c.Unknown+c.NotComparable)
	}
	if c.StaleSites > 0 {
		s += fmt.Sprintf(" Sites with stale release data: %d.", c.StaleSites)
	}
	return s
}

func releaseLines(inv *model.Inventory) []string {
	const limit = 20
	var coverage ReleaseCoverage
	coverage.Add(inv)
	lines := []string{fmt.Sprintf("Components with a newer release: %d.", coverage.Updates)}
	dups := duplicateSlugs(inv.Plugins)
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
		line := componentName(item.Type, item.Slug, item.EntryID, dups) + " " + *item.Version + " → " + *r.Latest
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
		lines = append(lines, line)
	}
	if len(updates) > limit {
		lines = append(lines, fmt.Sprintf("%d more.", len(updates)-limit))
	}
	lines = append(lines, coverage.Text())
	if coverage.Updates > 0 {
		lines = append(lines, "Requirements are for the listed release. PHP and compatibility were not checked. See vulnerabilities separately for fixes.")
	}
	return lines
}
