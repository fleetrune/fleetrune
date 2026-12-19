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
}

// Updates keeps different directory results apart. In particular a public
// plugin and a private one with the same slug never share a latest version.
func Updates(sites []Site) ReleaseList {
	type group struct {
		ComponentRelease
		pairs  [][2]*string
		behind map[string]bool
	}
	groups := map[[7]string]*group{}
	list := ReleaseList{Components: []ComponentRelease{}}
	for i := range sites {
		site := &sites[i]
		list.Coverage.Add(site.Inv)
		if site.Inv.Status == model.StatusPartial {
			list.PartialSites++
		}
		for item := range site.Inv.Installations() {
			r := item.Release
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
			if r != nil && r.State == model.ReleaseAvailable && !g.behind[site.Name] {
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
	s := fmt.Sprintf("Updates: %d installed components with a newer release. ", c.Updates)
	if c.CoreBehind+c.CoreNewerMajor > 0 {
		s += fmt.Sprintf("Core sites: %d behind on their own branch, %d current on their branch with a newer major available. ", c.CoreBehind, c.CoreNewerMajor)
	}
	return s + c.Text()
}

func (l ReleaseList) overview() string {
	s := updateCount(l.Coverage)
	if l.PartialSites > 0 {
		s += fmt.Sprintf(" Partial sites: %d. Some components may be missing.", l.PartialSites)
	}
	return s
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
		return "release could not be checked"
	case model.ReleaseUnknown:
		return verText(c.Latest) + " (installed unknown)"
	case model.ReleaseNotComparable:
		return verText(c.Latest) + " (not comparable)"
	}
	return verText(c.Latest)
}
