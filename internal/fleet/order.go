package fleet

import (
	"cmp"
	"maps"
	"slices"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
	tf "github.com/fleetrune/fleetrune/internal/report/textfmt"
)

// Every view is built in byte order (strings.Compare on names), which JSON
// and CSV print unchanged. Text and Markdown show the same rows in natural
// order ("shop-2" before "shop-10"): Render passes the view through
// displayOrder first.

// nameCmp orders site names, slugs, entry IDs and advisory IDs.
type nameCmp func(a, b string) int

func sortSites(s []SiteSummary, name nameCmp) {
	slices.SortStableFunc(s, func(a, b SiteSummary) int {
		if c := cmp.Compare(exposureGroup(a), exposureGroup(b)); c != 0 {
			return c
		}
		exploited := func(s SiteSummary) bool { return s.KnownExploited != nil && *s.KnownExploited > 0 }
		if x, y := exploited(a), exploited(b); x != y {
			if x {
				return -1
			}
			return 1
		}
		if a.Findings != nil && b.Findings != nil {
			for _, sev := range []string{model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow, model.SeverityUnknown} {
				if c := cmp.Compare(b.Findings.Get(sev), a.Findings.Get(sev)); c != 0 {
					return c
				}
			}
		}
		return name(a.Name, b.Name)
	})
}

func sortExposures(x []ComponentExposure, name nameCmp) {
	for i := range x {
		slices.SortFunc(x[i].Sites, name)
	}
	// What attackers use comes first, as in report.CompareUrgent.
	rank := func(e ComponentExposure) int {
		if e.KnownExploited > 0 || e.Malicious {
			return 0
		}
		return 1
	}
	slices.SortFunc(x, func(a, b ComponentExposure) int {
		return cmp.Or(
			cmp.Compare(rank(a), rank(b)),
			cmp.Compare(model.SeverityRank(b.Worst), model.SeverityRank(a.Worst)),
			cmp.Compare(len(b.Sites), len(a.Sites)),
			cmp.Compare(b.Findings, a.Findings),
			name(a.ComponentType, b.ComponentType),
			name(a.Slug, b.Slug),
		)
	})
}

func sortHits(h []Hit, name nameCmp) {
	slices.SortStableFunc(h, func(a, b Hit) int {
		return cmp.Or(name(a.Site, b.Site), name(a.ComponentType, b.ComponentType),
			name(a.Slug, b.Slug), name(deref(a.EntryID), deref(b.EntryID)))
	})
}

func sortUsage(u []ComponentUsage, name nameCmp) {
	slices.SortFunc(u, func(a, b ComponentUsage) int {
		return cmp.Or(cmp.Compare(b.Sites, a.Sites), name(a.ComponentType, b.ComponentType), name(a.Slug, b.Slug))
	})
}

func sortFleetFindings(f []FleetFinding, name nameCmp) {
	slices.SortStableFunc(f, func(a, b FleetFinding) int { return compareFleetFinding(a, b, name) })
}

func compareFleetFinding(a, b FleetFinding, name nameCmp) int {
	return cmp.Or(
		report.CompareUrgent(a.Finding, b.Finding),
		cmp.Compare(model.SeverityRank(b.Severity), model.SeverityRank(a.Severity)),
		name(a.ComponentType, b.ComponentType),
		name(a.Slug, b.Slug),
		name(a.Site, b.Site),
		name(deref(a.EntryID), deref(b.EntryID)),
		name(a.AdvisoryID, b.AdvisoryID),
	)
}

func sortChanges(l []Change, name nameCmp) {
	slices.SortFunc(l, func(x, y Change) int {
		return cmp.Or(cmp.Compare(changeRank(x.ComponentType), changeRank(y.ComponentType)),
			name(x.Slug, y.Slug), name(deref(x.EntryID), deref(y.EntryID)))
	})
}

// sortedNames returns a copy of names in natural order.
func sortedNames(names []string) []string {
	out := slices.Clone(names)
	slices.SortFunc(out, tf.NaturalCompare)
	return out
}

// sortedMissed is the same for sites whose result misses findings.
func sortedMissed(missed []PartlyChecked) []PartlyChecked {
	out := slices.Clone(missed)
	slices.SortStableFunc(out, func(a, b PartlyChecked) int { return tf.NaturalCompare(a.Site, b.Site) })
	return out
}

// versionSites returns a copy of v with each version's sites in natural
// order; the versions themselves stay newest first.
func versionSites(v []VersionCount) []VersionCount {
	out := slices.Clone(v)
	for i := range out {
		out[i].Sites = sortedNames(out[i].Sites)
	}
	return out
}

// displayOrder returns a view with its rows and name lists in natural
// order, for text and Markdown. The view passed in is not changed.
func displayOrder(v any) any {
	nat := tf.NaturalCompare
	switch x := v.(type) {
	case CoverageList:
		x.Components = slices.Clone(x.Components)
		x.WithoutCoverage = slices.Clone(x.WithoutCoverage)
		x.NotChecked = slices.Clone(x.NotChecked)
		x.IncompleteLists = slices.Clone(x.IncompleteLists)
		x.sort(nat)
		return x
	case ReleaseList:
		ordered := func(rows []ComponentRelease) []ComponentRelease {
			rows = slices.Clone(rows)
			for i, c := range rows {
				rows[i].Versions = versionSites(c.Versions)
				rows[i].SitesBehind = sortedNames(c.SitesBehind)
			}
			sortReleases(rows, nat)
			return rows
		}
		x.Components = ordered(x.Components)
		x.excluded = ordered(x.excluded)
		x.warnings = sortedNames(x.warnings)
		return x
	case FleetSummary:
		x.missed = sortedMissed(x.missed)
		x.Sites = slices.Clone(x.Sites)
		sortSites(x.Sites, nat)
		x.TopComponents = slices.Clone(x.TopComponents)
		for i := range x.TopComponents {
			x.TopComponents[i].Sites = slices.Clone(x.TopComponents[i].Sites)
		}
		sortExposures(x.TopComponents, nat)
		x.CoreVersions = versionSites(x.CoreVersions)
		return x
	case FindResult:
		x.missed = sortedMissed(x.missed)
		x.Hits = slices.Clone(x.Hits)
		sortHits(x.Hits, nat)
		x.NotChecked = slices.Clone(x.NotChecked)
		slices.SortStableFunc(x.NotChecked, func(a, b NotChecked) int { return nat(a.Site, b.Site) })
		x.IncompleteLists = slices.Clone(x.IncompleteLists)
		slices.SortStableFunc(x.IncompleteLists, func(a, b IncompleteList) int { return nat(a.Site, b.Site) })
		return x
	case ComponentMatrix:
		x.missed = sortedMissed(x.missed)
		x.Components = slices.Clone(x.Components)
		for i := range x.Components {
			x.Components[i].Versions = versionSites(x.Components[i].Versions)
		}
		sortUsage(x.Components, nat)
		x.NotChecked = slices.Clone(x.NotChecked)
		slices.SortStableFunc(x.NotChecked, func(a, b NotChecked) int { return nat(a.Site, b.Site) })
		x.IncompleteLists = slices.Clone(x.IncompleteLists)
		slices.SortStableFunc(x.IncompleteLists, func(a, b IncompleteList) int { return nat(a.Site, b.Site) })
		return x
	case FindingList:
		x.Findings = slices.Clone(x.Findings)
		sortFleetFindings(x.Findings, nat)
		x.Accepted = slices.Clone(x.Accepted)
		sortFleetFindings(x.Accepted, nat)
		if x.MinSeverity != MinExploited {
			x.manual = make(map[string][]report.ManualCheck)
			x.Attribution = slices.Clone(x.Attribution)
			for _, site := range slices.Sorted(maps.Keys(x.sites)) {
				inv := x.sites[site]
				for _, d := range report.Datasets(inv) {
					if len(d.Undetermined) == 0 {
						continue
					}
					checks := report.NamesIn(inv).ManualChecks(d.Undetermined, x.Advisory, x.MinSeverity)
					if len(checks) != 0 {
						x.manual[site] = append(x.manual[site], checks...)
						x.manualSummary.Add(checks)
						x.Attribution = addTexts(x.Attribution, []string{d.Attribution})
					}
				}
			}
		}
		if x.BySite != nil {
			x.groupBySite(nat)
		}
		x.NotChecked = sortedNames(x.NotChecked)
		x.ComposerNotChecked = sortedNames(x.ComposerNotChecked)
		x.ExploitedNotChecked = sortedNames(x.ExploitedNotChecked)
		x.ComposerUnchecked = sortedNames(x.ComposerUnchecked)
		x.PartlyChecked = slices.Clone(x.PartlyChecked)
		slices.SortStableFunc(x.PartlyChecked, func(a, b PartlyChecked) int { return nat(a.Site, b.Site) })
		return x
	case FleetDiff:
		x.Sites = slices.Clone(x.Sites)
		slices.SortStableFunc(x.Sites, func(a, b SiteDiff) int { return nat(a.Site, b.Site) })
		x.NotLoaded = sortedNames(x.NotLoaded)
		return x
	case DiffResult:
		for _, l := range []*[]Change{&x.Added, &x.Removed, &x.Updated, &x.Spellings, &x.NotSeen, &x.NotKnown} {
			*l = slices.Clone(*l)
			sortChanges(*l, nat)
		}
		for _, l := range []*[]model.Finding{&x.Resolved, &x.NoLongerInData, &x.Unconfirmed, &x.New, &x.Exploited, &x.Suspended, &x.Accepted, &x.Expired, &x.Withdrawn} {
			*l = report.SortFindingsDisplay(*l)
		}
		return x
	}
	return v
}
