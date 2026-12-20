package fleet

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
	tf "github.com/fleetrune/fleetrune/internal/report/textfmt"
)

// CoverageList counts a slug once per site, even with several entry files.
// Without a saved comparison there is no way to tell from the findings.
type CoverageList struct {
	ActivationLists
	BySite          bool `json:"-"`
	sites           []Site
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
	l := CoverageList{sites: sites, ActivationLists: listsOf(sites), WithoutCoverage: []string{}, Components: []CoverageRow{}, NotChecked: []NotChecked{}, IncompleteLists: []IncompleteList{}}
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
	s := "Saved coverage for " + plural(l.Checked, "site", "sites") + "."
	if l.BySite {
		return "Plugins and themes with no advisory record. " + s
	}
	return s + " Each plugin or theme counts once per site."
}

func (r CoverageRow) directoryText() string {
	switch r.Directory {
	case model.ReleaseNotListed:
		return "not found in the release data, may be premium or removed"
	case "not_checked":
		return "no release data"
	default:
		return "may be listed or use its own update source"
	}
}

// The saved rows answer a narrower question than the totals: which
// names had no advisory record? Keep these rows for CSV, JSON and --by=site.
func (l CoverageList) rows() ([3]string, [][3]string) {
	var rows [][3]string
	if l.BySite {
		for _, r := range l.Components {
			rows = append(rows, [3]string{report.ComponentLabel(r.ComponentType, r.Slug), r.Site, r.directoryText()})
		}
		return [3]string{"Component", "Site", "Public directory"}, rows
	}
	totals := map[string]coverageCount{}
	for _, site := range l.sites {
		countCoverage(totals, site.Inv)
	}
	for _, r := range l.Components {
		if r.Directory == model.ReleaseNotListed {
			name := report.ComponentLabel(r.ComponentType, r.Slug)
			n := totals[name]
			n.absent++
			totals[name] = n
		}
	}
	for name, n := range totals {
		rows = append(rows, [3]string{name, report.FormatInt(n.sites), n.text()})
	}
	slices.SortFunc(rows, func(a, b [3]string) int { return tf.NaturalCompare(a[0], b[0]) })
	return [3]string{"Component", "Sites", "Coverage"}, rows
}

type coverageCount struct {
	sites, checked, manual, missing, unknown, absent int
}

// Count each installed name once. If one of several entries needs a
// comparison by hand, the plugin as a whole still needs it.
func countCoverage(totals map[string]coverageCount, inv *model.Inventory) {
	manual := map[string]bool{}
	if a := inv.Advisories; a != nil {
		for _, u := range a.Undetermined {
			manual[report.ComponentLabel(u.ComponentType, u.Slug)] = true
		}
	}
	installed := map[string]bool{}
	for x := range inv.Installations() {
		if x.Type != model.ComponentPlugin && x.Type != model.ComponentTheme {
			continue
		}
		name := report.ComponentLabel(x.Type, x.Slug)
		installed[name] = true
		if x.Version == nil {
			manual[name] = true
		}
	}
	missing := map[string]bool{}
	if c := inv.PluginCoverage; c != nil {
		for _, slug := range c.Plugins {
			missing[report.ComponentLabel(model.ComponentPlugin, slug)] = true
		}
		for _, slug := range c.Themes {
			missing[report.ComponentLabel(model.ComponentTheme, slug)] = true
		}
	}
	for name := range installed {
		n := totals[name]
		n.sites++
		switch {
		case inv.PluginCoverage == nil:
			n.unknown++
		case missing[name]:
			n.missing++
		case manual[name]:
			n.manual++
		default:
			n.checked++
		}
		totals[name] = n
	}
}

func (n coverageCount) text() string {
	var parts []string
	add := func(count int, label string) {
		if count > 0 {
			parts = append(parts, report.FormatInt(count)+" "+label)
		}
	}
	add(n.checked, "checked")
	add(n.manual, "to check by hand")
	add(n.missing, "with no advisory record")
	add(n.unknown, "without saved coverage")
	status := strings.Join(parts, ", ")
	if n.absent > 0 {
		status += ". Also not found in the release data on " + plural(n.absent, "site", "sites") + ". It may be premium or removed."
	}
	return status
}

// Keep the list date and warnings with each view, including when a
// display filter leaves the site without rows. Never show the file name.
type ActivationLists struct {
	Lists []string `json:"activation_lists,omitempty"`
	notes []string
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
		a.Lists = append(a.Lists, name+": "+activationListJSON(inv))
		a.notes = append(a.notes, name+": "+report.ActivationList(inv))
	}
}

// activationListJSON keeps the original wording and whole days in
// activation_lists. A consumer of the JSON can already rely on them.
func activationListJSON(inv *model.Inventory) string {
	m := inv.WPCLI
	collected, _ := report.ParseTime(inv.CollectedAt)
	exported, _ := report.ParseTime(m.ExportedAt)
	days := (collected.Unix() - exported.Unix()) / 86400
	if collected.Before(exported.AddDate(0, 0, int(days))) {
		days--
	}
	age := plural(int(days), "day", "days") + " old"
	if exported.After(collected) {
		age = "after the scan"
	}
	line := "activation list from " + exported.Format(time.DateOnly) + " (" + age + "); " + plural(m.Unmatched, "name", "names") + " did not match"
	if m.Stale {
		line += " (stale)"
	}
	if deref(m.Warning) == model.WPCLIDropPHP {
		line += ". For a single-file plugin, drop .php from the name"
	}
	return line + "."
}

func (a ActivationLists) listNotes() []string { return sortedNames(a.notes) }

func listNotes(v any) []string {
	if x, ok := v.(interface{ listNotes() []string }); ok {
		return x.listNotes()
	}
	return nil
}
