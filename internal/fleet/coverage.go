package fleet

import (
	"cmp"
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
)

// CoverageList counts a slug once per site, even with several entry files.
// Without a saved comparison there is no way to tell from the findings.
type CoverageList struct {
	ActivationLists
	Checked         int              `json:"checked"`
	WithoutCoverage []string         `json:"without_coverage"`
	Components      []CoverageRow    `json:"components"`
	NotChecked      []NotChecked     `json:"not_checked"`
	IncompleteLists []IncompleteList `json:"incomplete_lists"`
}

type CoverageRow struct {
	ComponentType string `json:"component_type"`
	Slug          string `json:"slug"`
	Site          string `json:"site"`
	Directory     string `json:"directory"`
}

// Coverage lists installed plugins and themes with no advisory record.
func Coverage(sites []Site) CoverageList {
	l := CoverageList{ActivationLists: listsOf(sites), WithoutCoverage: []string{}, Components: []CoverageRow{}, NotChecked: []NotChecked{}, IncompleteLists: []IncompleteList{}}
	for _, s := range sites {
		c := s.Inv.PluginCoverage
		if c == nil {
			l.WithoutCoverage = append(l.WithoutCoverage, s.Name)
			continue
		}
		l.Checked++
		// A component scan covers only the type found in the repository.
		site := !s.Inv.WordPress.Component
		missing, incomplete := listGaps(s, site || s.Inv.Plugins != nil, site || s.Inv.Themes != nil, false)
		l.NotChecked = append(l.NotChecked, missing...)
		l.IncompleteLists = append(l.IncompleteLists, incomplete...)
		add := func(typ string, slugs, absent []string) {
			for _, slug := range slugs {
				state := "not_checked"
				if absent != nil {
					state = "not_confirmed"
					if _, ok := slices.BinarySearch(absent, slug); ok {
						state = model.ReleaseNotListed
					}
				}
				l.Components = append(l.Components, CoverageRow{typ, slug, s.Name, state})
			}
		}
		var absent model.Slugs
		if c.NotListed != nil {
			absent = *c.NotListed
		}
		add(model.ComponentPlugin, c.Plugins, absent.Plugins)
		add(model.ComponentTheme, c.Themes, absent.Themes)
	}
	l.sort(strings.Compare)
	return l
}

func (l CoverageList) sort(name nameCmp) {
	slices.SortFunc(l.Components, func(a, b CoverageRow) int {
		return cmp.Or(name(a.ComponentType, b.ComponentType), name(a.Slug, b.Slug), name(a.Site, b.Site))
	})
	slices.SortFunc(l.WithoutCoverage, name)
	slices.SortStableFunc(l.NotChecked, func(a, b NotChecked) int { return name(a.Site, b.Site) })
	slices.SortStableFunc(l.IncompleteLists, func(a, b IncompleteList) int { return name(a.Site, b.Site) })
}

func (l CoverageList) gaps() []string {
	lines := listGapText(l.NotChecked, l.IncompleteLists, joinNames)
	if len(l.WithoutCoverage) > 0 {
		lines = append(lines, "No saved coverage for "+joinNames(l.WithoutCoverage)+". Scan with --plugin-coverage and --advisories.")
	}
	return lines
}

func (l CoverageList) overview() string {
	return "Plugins and themes with no advisory record. Saved coverage for " + plural(l.Checked, "site", "sites") + "."
}

func (r CoverageRow) directoryText() string {
	switch r.Directory {
	case model.ReleaseNotListed:
		return "not on WordPress.org"
	case "not_checked":
		return "could not be checked"
	default:
		return "absence not confirmed"
	}
}

// Keep the list date and warnings with each view, including when a
// display filter leaves the site without rows. Never show the file name.
type ActivationLists struct {
	Lists []string `json:"activation_lists,omitempty"`
}

func listsOf(sites []Site) ActivationLists {
	var a ActivationLists
	for _, s := range sites {
		a.add(s.Name, s.Inv)
	}
	slices.Sort(a.Lists)
	return a
}

func (a *ActivationLists) add(name string, inv *model.Inventory) {
	if inv != nil && inv.WPCLI != nil {
		a.Lists = append(a.Lists, name+": "+report.ActivationList(inv))
	}
}

func (a ActivationLists) listNotes() []string { return sortedNames(a.Lists) }

func listNotes(v any) []string {
	if x, ok := v.(interface{ listNotes() []string }); ok {
		return x.listNotes()
	}
	return nil
}
