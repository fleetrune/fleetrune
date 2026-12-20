package fleet

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
)

type ReleaseList struct {
	ActivationLists
	Activation
	Coverage     report.ReleaseCoverage `json:"coverage"`
	Components   []ComponentRelease     `json:"components"`
	PartialSites int                    `json:"partial_sites"`

	all             bool
	hasNew          bool
	markNew         bool
	staleSites      []string
	excluded        []ComponentRelease
	excludedUpdates int
	warnings        []string
}

type ComponentRelease struct {
	ComponentType string         `json:"component_type"`
	Slug          string         `json:"slug"`
	Latest        *string        `json:"latest"`
	BranchLatest  *string        `json:"branch_latest"`
	BranchStatus  *string        `json:"branch_status"`
	Note          *string        `json:"note"`
	Coverage      string         `json:"coverage"`
	Versions      []VersionCount `json:"versions"`
	SitesBehind   []string       `json:"sites_behind"`

	newSites map[string]bool
}

// Updates keeps different directory results apart. In particular a public
// plugin and a private one with the same slug never share a latest version.
func Updates(sites []Site) ReleaseList {
	return Activation{}.SelectUpdates(sites, nil, true)
}

// SelectUpdates compares each entry before grouping versions. A new
// entry can be behind even when another in the same folder already was.
// A nil previous list means no comparison.
func (filter Activation) SelectUpdates(sites, previous []Site, all bool) ReleaseList {
	if previous == nil {
		return filter.releaseList(sites, nil, all)
	}
	var fresh, stale []Site
	for _, site := range sites {
		if m := site.Inv.ReleaseData; m != nil && m.Stale {
			stale = append(stale, site)
		} else {
			fresh = append(fresh, site)
		}
	}
	list := filter.releaseList(fresh, previous, all)
	if len(stale) > 0 {
		excluded := filter.releaseList(stale, nil, all)
		list.ActivationLists = listsOf(sites)
		list.excluded = excluded.Components
		list.excludedUpdates, _ = excluded.Coverage.UpdateCounts()
		list.PartialSites += excluded.PartialSites
		for _, site := range stale {
			m := site.Inv.ReleaseData
			list.warnings = append(list.warnings, fmt.Sprintf("%s: not counted: release data is stale (%.10s, %s)",
				site.Name, m.GeneratedAt, plural(m.Age/86400, "day", "days")))
		}
	}
	return list
}

func (filter Activation) releaseList(sites, previous []Site, all bool) ReleaseList {
	old := map[string]*model.Inventory{}
	for _, site := range previous {
		// An earlier stale comparison cannot confirm an update.
		if m := site.Inv.ReleaseData; m != nil && !m.Stale {
			old[site.Name] = site.Inv
		}
	}
	keyOf := func(item model.Installation) [4]string {
		return [4]string{item.Type, item.Slug, deref(item.EntryID), deref(item.Release.Latest)}
	}
	type group struct {
		ComponentRelease
		pairs  [][2]*string
		behind map[string]bool
	}
	groups := map[[7]string]*group{}
	list := ReleaseList{ActivationLists: listsOf(sites), Activation: filter, all: all, markNew: len(previous) > 0, Components: []ComponentRelease{}}
	for i := range sites {
		site := &sites[i]
		list.Coverage.AddSelected(site.Inv, filter.Active)
		if m := site.Inv.ReleaseData; m != nil && m.Stale {
			list.staleSites = append(list.staleSites, site.Name)
		}
		if site.Inv.Status == model.StatusPartial {
			list.PartialSites++
		}
		known := map[[4]string]bool{}
		if before := old[site.Name]; before != nil {
			for item := range before.Installations() {
				if r := item.Release; r != nil && r.State == model.ReleaseAvailable {
					known[keyOf(item)] = true
				}
			}
		}
		// An extra entry with the main file's version adds no installed
		// version. Keep it in the coverage counts, and keep a separate
		// unchecked result if it names a different version.
		main := map[string]string{}
		if all {
			for _, p := range site.Inv.Plugins {
				if p.Kind == model.PluginStandard && strings.EqualFold(p.EntryID, p.Slug+"/"+p.Slug+".php") {
					main[p.Slug] = deref(p.Version)
				}
			}
		}
		for item := range site.Inv.Installations() {
			if !filter.matches(item.Active) {
				continue
			}
			r := item.Release
			if !all && (r == nil || r.State != model.ReleaseAvailable) {
				continue
			}
			if r != nil && deref(r.Reason) == model.ReleaseExtraEntry {
				if v, ok := main[item.Slug]; ok && v == deref(item.Version) {
					continue
				}
			}
			var latest, branch, note *string
			var status string
			if item.Type == model.ComponentCore && r != nil {
				branch = site.Inv.WordPress.Release.BranchLatest
				status = report.BranchStatus(site.Inv.WordPress)
			}
			coverage := "no_data"
			if r != nil {
				latest, note = r.Latest, r.Note
				coverage = r.State
				switch r.State {
				case model.ReleaseCurrent, model.ReleaseAhead, model.ReleaseAvailable:
					coverage = "compared"
				}
			}
			key := [7]string{item.Type, item.Slug, optStr(latest), coverage, optStr(branch), status, optStr(note)}
			g := groups[key]
			if g == nil {
				g = &group{
					ComponentRelease: ComponentRelease{
						ComponentType: item.Type, Slug: item.Slug, Latest: latest,
						BranchLatest: branch, Note: note,
						Coverage: coverage, SitesBehind: []string{},
					},
					behind: map[string]bool{},
				}
				if status != "" {
					g.BranchStatus = &status
				}
				groups[key] = g
			}
			g.pairs = append(g.pairs, [2]*string{&site.Name, item.Version})
			if r == nil || r.State != model.ReleaseAvailable {
				continue
			}
			if previous != nil && !known[keyOf(item)] {
				list.hasNew = true
				if list.markNew {
					if g.newSites == nil {
						g.newSites = map[string]bool{}
					}
					g.newSites[site.Name] = true
				}
			}
			if !g.behind[site.Name] {
				g.behind[site.Name] = true
				g.SitesBehind = append(g.SitesBehind, site.Name)
			}
		}
	}
	for _, g := range groups {
		g.Versions = countVersions(g.ComponentType, g.pairs)
		slices.Sort(g.SitesBehind)
		list.Components = append(list.Components, g.ComponentRelease)
	}
	sortReleases(list.Components, strings.Compare)
	return list
}

// HasStale reports sites excluded from the comparison.
func (l ReleaseList) HasStale() bool { return len(l.warnings) > 0 }

// HasNew reports a newly available release confirmed with fresh data.
func (l ReleaseList) HasNew() bool { return l.hasNew }

func sortReleases(rows []ComponentRelease, name nameCmp) {
	slices.SortFunc(rows, func(a, b ComponentRelease) int {
		return cmp.Or(
			cmp.Compare(len(b.SitesBehind), len(a.SitesBehind)),
			strings.Compare(a.ComponentType, b.ComponentType), name(a.Slug, b.Slug),
			strings.Compare(a.Slug, b.Slug),
			strings.Compare(optStr(a.Latest), optStr(b.Latest)),
			strings.Compare(a.Coverage, b.Coverage),
			strings.Compare(optStr(a.BranchLatest), optStr(b.BranchLatest)),
			strings.Compare(optStr(a.BranchStatus), optStr(b.BranchStatus)),
			strings.Compare(optStr(a.Note), optStr(b.Note)),
		)
	})
}

func (s FleetSummary) updateCount() string {
	c := *s.ReleaseCoverage
	c.StaleSites = 0 // Name the sites instead of giving just the count.
	return "Updates: " + updateHeadline(c, false, 0) + " " + c.Text() + staleReleaseText(s.staleReleases)
}

func staleReleaseText(names []string) string {
	if len(names) == 0 {
		return ""
	}
	return " Sites with stale release data: " + strings.Join(sortedNames(names), ", ") + "."
}

func updateHeadline(c report.ReleaseCoverage, stale bool, excluded int) string {
	n, sites := c.UpdateCounts()
	s := plural(n, "update", "updates") + " on " + plural(sites, "site", "sites") + "."
	if stale {
		s = plural(n, "confirmed update", "confirmed updates")
		if n == 0 {
			s += " (release data stale)"
		} else {
			s += " on " + plural(sites, "site", "sites")
		}
		s += ". " + plural(excluded, "update", "updates") + " from stale data not counted."
	}
	if c.CoreBehind+c.CoreNewerMajor > 0 {
		s += fmt.Sprintf(" Core sites: %d behind on their own branch, %d current on their branch with a newer major available.", c.CoreBehind, c.CoreNewerMajor)
	}
	return s
}

func (l ReleaseList) overview() string {
	c := l.Coverage
	s := updateHeadline(c, l.HasStale(), l.excludedUpdates)
	if l.Active != nil {
		s = l.note() + " " + s
	}
	if l.hasNew && l.markNew {
		s += " * new since the previous run."
	}
	if !l.all {
		s += " To list the rest, run fleetrune fleet updates DIR --all."
	}
	s += c.DirectoryText()
	s += staleReleaseText(l.staleSites)
	if l.PartialSites > 0 {
		s += fmt.Sprintf(" Partial sites: %d. Some components may be missing.", l.PartialSites)
	}
	return s
}

func (l ReleaseList) rest() string {
	c := l.Coverage
	unknown := c.Unknown + c.NotComparable
	current := c.Total - c.Updates - c.NotListed - c.OwnSource - c.NoData - unknown
	return fmt.Sprintf("Other entries: %d current or ahead, %d missing from the WordPress.org list, %s could not be checked, %d versions unknown or not comparable, %d without release data.",
		current, c.NotListed, plural(c.OwnSource, "item", "items"), unknown, c.NoData)
}

// releaseRows keeps conflicting public releases, branches and private
// copies separate under a single component name.
func releaseRows(components []ComponentRelease) [][4]string {
	type key struct{ typ, slug string }
	var order []key
	groups := map[key][]ComponentRelease{}
	for _, c := range components {
		k := key{c.ComponentType, c.Slug}
		if groups[k] == nil {
			order = append(order, k)
		}
		groups[k] = append(groups[k], c)
	}
	var rows [][4]string
	for _, k := range order {
		name := report.ComponentLabel(k.typ, k.slug)
		for _, c := range groups[k] {
			sites := slices.Clone(c.SitesBehind)
			for i, site := range sites {
				if c.newSites[site] {
					sites[i] += "*"
				}
			}
			rows = append(rows, [4]string{name, c.latestText(), versionList(c.Versions), strings.Join(sites, ", ")})
			name = ""
		}
	}
	return rows
}

func (c ComponentRelease) latestText() string {
	s := c.listedText()
	if c.Note != nil {
		return s + " (" + *c.Note + ")"
	}
	if c.BranchLatest != nil {
		s += " (branch " + *c.BranchLatest + ")"
		switch optStr(c.BranchStatus) {
		case report.BranchBehind:
			s += " behind on own branch"
		case report.BranchNewerMajor:
			s += " current on branch, newer major available"
		}
	}
	return s
}

func (c ComponentRelease) listedText() string {
	switch c.Coverage {
	case "no_data":
		return "no data"
	case model.ReleaseNotListed:
		return "missing from the WordPress.org list"
	case model.ReleaseOwnSource:
		return "could not be checked"
	case model.ReleaseUnknown:
		return verText(c.Latest) + " (installed unknown)"
	case model.ReleaseNotComparable:
		return verText(c.Latest) + " (not comparable)"
	}
	return verText(c.Latest)
}
