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
	Coverage     report.ReleaseCoverage `json:"coverage"`
	Components   []ComponentRelease     `json:"components"`
	PartialSites int                    `json:"partial_sites"`

	all     bool
	hasNew  bool
	markNew bool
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
	return SelectUpdates(sites, nil, true)
}

// SelectUpdates compares each entry before grouping versions. A new
// entry can be behind even when another in the same folder already was.
// A nil previous list means no comparison.
func SelectUpdates(sites, previous []Site, all bool) ReleaseList {
	old := map[string]*model.Inventory{}
	for _, site := range previous {
		old[site.Name] = site.Inv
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
	list := ReleaseList{all: all, markNew: len(previous) > 0, Components: []ComponentRelease{}}
	for i := range sites {
		site := &sites[i]
		list.Coverage.Add(site.Inv)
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

// HasNew reports a newly available release since the earlier list.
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

func updateCount(c report.ReleaseCoverage) string {
	return "Updates: " + updateHeadline(c) + " " + c.Text()
}

func updateHeadline(c report.ReleaseCoverage) string {
	n, sites := c.UpdateCounts()
	s := plural(n, "update", "updates") + " on " + plural(sites, "site", "sites") + "."
	if c.CoreBehind+c.CoreNewerMajor > 0 {
		s += fmt.Sprintf(" Core sites: %d behind on their own branch, %d current on their branch with a newer major available.", c.CoreBehind, c.CoreNewerMajor)
	}
	return s
}

func (l ReleaseList) overview() string {
	c := l.Coverage
	s := updateHeadline(c)
	if l.hasNew && l.markNew {
		s += " * new since the previous run."
	}
	if !l.all {
		s += " To list the rest, run fleetrune fleet updates DIR --all."
	}
	s += c.DirectoryText()
	if c.StaleSites > 0 {
		s += fmt.Sprintf(" Sites with stale release data: %d.", c.StaleSites)
	}
	if l.PartialSites > 0 {
		s += fmt.Sprintf(" Partial sites: %d. Some components may be missing.", l.PartialSites)
	}
	return s
}

func (l ReleaseList) rest() string {
	c := l.Coverage
	unknown := c.Unknown + c.NotComparable
	current := c.Total - c.Updates - c.NotListed - c.OwnSource - c.NoData - unknown
	return fmt.Sprintf("Other entries: %d current or ahead, %d not listed, %d unchecked, %d unknown, %d no data.",
		current, c.NotListed, c.OwnSource, unknown, c.NoData)
}

// releaseRows keeps conflicting public releases, branches and private
// copies separate under a single component name.
func (l ReleaseList) releaseRows() [][4]string {
	type key struct{ typ, slug string }
	var order []key
	groups := map[key][]ComponentRelease{}
	for _, c := range l.Components {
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
		return "not listed"
	case model.ReleaseOwnSource:
		return "unchecked"
	case model.ReleaseUnknown:
		return verText(c.Latest) + " (installed unknown)"
	case model.ReleaseNotComparable:
		return verText(c.Latest) + " (not comparable)"
	}
	return verText(c.Latest)
}
