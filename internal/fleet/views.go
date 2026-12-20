package fleet

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
)

// ---------------------------------------------------------------- summary

// SiteSummary is one row of the fleet summary.
type SiteSummary struct {
	AdvisoryDates   []AdvisoryDate         `json:"advisory_dates,omitempty"`
	Updates         *int                   `json:"updates"`
	CoreDifferences *int                   `json:"core_differences"`
	Name            string                 `json:"name"`
	File            string                 `json:"file"`
	WordPress       *string                `json:"wordpress"`
	Plugins         *int                   `json:"plugins"`  // null when the plugin list is unavailable
	Themes          *int                   `json:"themes"`   // null when the theme list is unavailable
	Findings        *report.SeverityCounts `json:"findings"` // null when no advisory dataset was used
	Undetermined    int                    `json:"undetermined"`
	Status          string                 `json:"status"`
	// WithoutFix is how many of the rated findings list no fixed version
	// above the installed one; null when the site was not checked.
	WithoutFix       *int     `json:"findings_without_fix"`
	IncompleteChecks []string `json:"incomplete_checks"`
	CollectedAt      string   `json:"collected_at"`
	Rematched        bool     `json:"rematched"`
	MatchedAt        *string  `json:"matched_at"`
	DatasetFetchedAt *string  `json:"dataset_fetched_at"`
	DatasetStale     bool     `json:"dataset_stale"`
	// AcceptedFindings counts the accepted findings, which Findings and
	// WithoutFix leave out; null when no advisory dataset was used.
	AcceptedFindings *report.SeverityCounts `json:"accepted_findings"`
	// ExpiredAcceptances is how many of Findings count again because their
	// acceptance has expired.
	ExpiredAcceptances int `json:"expired_acceptances"`
	// ComposerDatasetFetchedAt is when the advisory data for Composer packages
	// was fetched; null without such data. DatasetFetchedAt is
	// about core, plugins and themes, and DatasetStale and Undetermined are
	// about both.
	ComposerDatasetFetchedAt *string `json:"composer_dataset_fetched_at"`
	// ComposerUnchecked says that Composer packages were listed but not checked
	// for vulnerabilities, so Findings says nothing about them.
	ComposerUnchecked bool `json:"composer_listed_not_checked"`
	// KnownExploited is how many of Findings are on the list of known
	// exploited vulnerabilities; null when the site was scanned without one,
	// so that nothing is known.
	KnownExploited *int `json:"known_exploited"`
	// SuspendedAcceptances is how many of Findings count in spite of an
	// acceptance, because they are known to be exploited.
	SuspendedAcceptances int `json:"suspended_acceptances"`
	// ExploitedListFetchedAt is when that list was fetched, null without one;
	// ExploitedListStale says that it was too old at scan time.
	ExploitedListFetchedAt *string `json:"exploited_list_fetched_at"`
	ExploitedListStale     bool    `json:"exploited_list_stale"`

	// MissingSoftware is how many plugins and themes composer.lock names that
	// the scan did not find, so that they were not checked; null when a list
	// for it is not available.
	MissingSoftware *int `json:"missing_software"`

	optionalLockMissing bool
	composerListed      bool // the site has a list of Composer packages
	noComposerLock      bool // it was asked for, and the site has no composer.lock
	notFound            bool // to be named for MissingSoftware
}

// Totals sums the summary rows.
type Totals struct {
	SitesWithCoreDifferences *int                  `json:"sites_with_core_differences"`
	Sites                    int                   `json:"sites"`
	Partial                  int                   `json:"partial"`
	NoDataset                int                   `json:"no_dataset"`
	SitesWithFindings        int                   `json:"sites_with_findings"`
	Plugins                  int                   `json:"plugins"`
	Themes                   int                   `json:"themes"`
	Findings                 report.SeverityCounts `json:"findings"`
	WithoutFix               int                   `json:"findings_without_fix"`
	// See SiteSummary.
	AcceptedFindings   report.SeverityCounts `json:"accepted_findings"`
	ExpiredAcceptances int                   `json:"expired_acceptances"`
	// ComposerChecked is how many sites had their Composer packages checked
	// (a site without a list of them had none to check and is not counted),
	// ComposerOnly how many of those had nothing else checked.
	ComposerChecked int `json:"composer_checked"`
	ComposerOnly    int `json:"composer_only"`
	// ExploitedChecked is how many sites were compared with the list of known
	// exploited vulnerabilities. KnownExploited counts those sites only.
	ExploitedChecked     int `json:"exploited_checked"`
	KnownExploited       int `json:"known_exploited"`
	SuspendedAcceptances int `json:"suspended_acceptances"`
	// SitesWithUrgent is how many sites have an open critical or high finding.
	SitesWithUrgent int `json:"sites_with_critical_or_high"`
	// Repeated is how many of the rated open findings repeat another one of
	// the same site and advisory, because the plugin has several main files.
	Repeated int `json:"findings_repeated"`
}

// ExpiringAcceptance is an acceptance that counts today and ends soon.
type ExpiringAcceptance struct {
	ComponentType string   `json:"component_type"`
	Slug          string   `json:"slug"`
	AdvisoryID    string   `json:"advisory_id"`
	CVE           *string  `json:"cve"`
	Expires       string   `json:"expires"`
	Sites         []string `json:"sites"`
}

// ComponentExposure is one vulnerable component across the fleet.
type ComponentExposure struct {
	ComponentType string   `json:"component_type"`
	Slug          string   `json:"slug"`
	Sites         []string `json:"sites"`
	Findings      int      `json:"findings"`
	Worst         string   `json:"worst_severity"`
	// FixedIn is the newest fixed version listed by the matched advisories
	// (display ordering); null when none lists a fix.
	FixedIn          *string  `json:"fixed_in"`
	FixedInSpellings []string `json:"fixed_in_spellings"`
	// FixedInBranchDependent: FixedIn only fixes its own branch (see
	// model.Finding.FixedVersionBranchDependent).
	FixedInBranchDependent bool `json:"fixed_in_branch_dependent"`
	// SomeUnfixed is true when at least one matched advisory lists no fix.
	SomeUnfixed bool `json:"some_unfixed"`
	// Malicious is true for a package that is malware: the answer is to remove
	// it, not to update it.
	Malicious bool `json:"malicious"`
	// KnownExploited is how many of Findings are known to be exploited, on the
	// sites that were compared with the list.
	KnownExploited int `json:"known_exploited"`
	// UpdateTo is the version that clears all findings of the component that
	// have a fix, on every one of Sites; null when an inventory does not say so
	// (one of format 1.0 never does) or the sites need different versions.
	UpdateTo          *string  `json:"update_to"`
	UpdateToSpellings []string `json:"update_to_spellings"`

	updates []target
	to      target // what updates say together
	atLeast string // without UpdateTo: the highest version that a site needs
}

// VersionCount is one version and the sites that run it.
type VersionCount struct {
	Version   *string    `json:"version"` // null = unknown
	Spellings []Spelling `json:"spellings"`
	Count     int        `json:"count"`
	Sites     []string   `json:"sites"`
}

// Spelling gives the sites for each spelling when a release has several.
type Spelling struct {
	Version string   `json:"version"`
	Sites   []string `json:"sites"`
}

// CoverageLine gives the counts for a brief, without any site names.
func CoverageLine(sites []Site) string {
	var totals report.CoverageTotals
	for _, site := range sites {
		totals.Add(site.Inv)
	}
	return totals.String()
}

// FleetSummary is the overview of all loaded sites.
type FleetSummary struct {
	ActivationLists
	staleReleases   []string
	ReleaseCoverage *report.ReleaseCoverage `json:"release_coverage"`
	Sites           []SiteSummary           `json:"sites"`
	Totals          Totals                  `json:"totals"`
	TopComponents   []ComponentExposure     `json:"top_components"`
	CoreVersions    []VersionCount          `json:"core_versions"`
	// TopComponents leaves out informational notices (no severity rating)
	// and accepted findings.
	// Attribution lists the distinct attribution texts of the advisory data
	// behind the findings shown; [] when no finding is shown.
	Attribution []string `json:"attribution"`
	// Expiring are the acceptances that end within policy.ExpiresSoonDays,
	// the first one first.
	Expiring []ExpiringAcceptance `json:"acceptances_expiring"`

	coverage report.CoverageTotals
	missed   []PartlyChecked // see missedOf
}

// AdvisoryDate is one source in a scan with several WordPress datasets.
type AdvisoryDate struct {
	Source    string `json:"source"`
	FetchedAt string `json:"fetched_at"`
	Stale     bool   `json:"stale"`
}

// attributions returns the attribution texts that cover one finding of inv: of
// the data it comes from, and of other data that reports the same.
func attributions(inv *model.Inventory, f model.Finding) []string {
	var out []string
	add := func(a *model.AdvisoryMeta) {
		if a != nil && a.Attribution != "" {
			out = append(out, a.Attribution)
		}
	}
	composer := f.ComponentType == model.ComponentComposer
	if !composer {
		add(inv.Advisories)
		for i := range inv.AdditionalAdvisories {
			add(&inv.AdditionalAdvisories[i])
		}
	}
	if composer || f.ReportedByComposer() {
		add(inv.ComposerAdvisories)
	}
	return out
}

// attribution returns the distinct attribution texts of the shown findings, in
// first-seen order.
func attribution(sites []Site, shown func(Site, model.Finding) bool) []string {
	out := []string{}
	for _, s := range sites {
		for _, f := range s.Inv.Findings {
			if shown(s, f) {
				out = addTexts(out, attributions(s.Inv, f))
			}
		}
	}
	return out
}

func addTexts(to, texts []string) []string {
	for _, t := range texts {
		if !slices.Contains(to, t) {
			to = append(to, t)
		}
	}
	return to
}

// complete returns f with empty lists instead of null ones, which a finding
// from an inventory of schema 1.0 has.
func complete(f model.Finding) model.Finding {
	if f.OtherCVEs == nil {
		f.OtherCVEs = []string{}
	}
	if f.AlsoReported == nil {
		f.AlsoReported = []model.OtherReport{}
	}
	return f
}

// rated counts findings other than informational notices.
func rated(c *report.SeverityCounts) int {
	if c == nil {
		return 0
	}
	return c.Total() - c.Unknown
}

// repeated counts extra records for rated open findings, excluded from totals.
func repeated(names report.ComponentNames, fs []model.Finding) int {
	n := 0
	for _, g := range names.Groups(fs) {
		if f := g.Counted(fs); f.Accepted == nil && !report.IsInformational(f) {
			n += len(g.Entries) - 1
		}
	}
	return n
}

func intp(n int) *int { return &n }

// Summary builds the fleet overview. Sites are ordered worst first: most
// critical findings, then high, medium, low, unrated; sites that were not
// checked for vulnerabilities come after every site with findings and before
// clean sites, because unknown is not safe; then by name. now decides which
// acceptances end soon; AsOf has to take care of those that have ended.
func Summary(sites []Site, now time.Time) FleetSummary {
	s := FleetSummary{ActivationLists: listsOf(sites), missed: missedOf(sites), Expiring: expiring(sites, now), Sites: []SiteSummary{}, TopComponents: []ComponentExposure{}, CoreVersions: []VersionCount{}}
	if slices.ContainsFunc(sites, func(s Site) bool { return s.Inv.ReleaseData != nil }) {
		s.ReleaseCoverage = &report.ReleaseCoverage{}
	}
	for _, site := range sites {
		inv := site.Inv
		s.coverage.Add(inv)
		row := SiteSummary{
			Name:             site.Name,
			File:             report.DisplayPath(site.Path),
			WordPress:        inv.WordPress.Version,
			Status:           inv.Status,
			IncompleteChecks: []string{},
			CollectedAt:      inv.CollectedAt,
			Rematched:        inv.Rematched,
			DatasetStale:     report.IsStale(inv),

			ComposerUnchecked:   ComposerUnchecked(inv),
			composerListed:      inv.Composer != nil,
			optionalLockMissing: optionalLockMissing(inv),
			noComposerLock:      noLockfile(inv),
			MissingSoftware:     missingSoftware(inv),
			notFound:            hasMissing(inv),
		}
		if inv.Rematched {
			row.MatchedAt = &inv.MatchedAt
		}
		if inv.ChecksumsRequested() && s.Totals.SitesWithCoreDifferences == nil {
			s.Totals.SitesWithCoreDifferences = intp(0)
		}
		if x := inv.CoreChecksums; x != nil {
			row.CoreDifferences = intp(x.Changes())
			if *row.CoreDifferences > 0 {
				(*s.Totals.SitesWithCoreDifferences)++
			}
		}
		if inv.Plugins != nil {
			row.Plugins = intp(len(inv.Plugins))
			s.Totals.Plugins += len(inv.Plugins)
		}
		if inv.Themes != nil {
			row.Themes = intp(len(inv.Themes))
			s.Totals.Themes += len(inv.Themes)
		}
		for _, c := range report.IncompleteChecks(inv) {
			row.IncompleteChecks = append(row.IncompleteChecks, c.ID)
		}
		if inv.Findings != nil {
			open, accepted := report.CountedFindings(inv)
			c, ac := report.CountFindings(open), report.CountFindings(accepted)
			row.Findings, row.AcceptedFindings = &c, &ac
			row.WithoutFix = intp(report.WithoutFix(open))
			row.ExpiredAcceptances = len(report.WithExpired(open))
			s.Totals.WithoutFix += *row.WithoutFix
			s.Totals.ExpiredAcceptances += row.ExpiredAcceptances
			if l := inv.KnownExploited; l != nil {
				row.KnownExploited = intp(len(report.WithExploited(open)))
				row.SuspendedAcceptances = len(report.WithSuspended(open))
				row.ExploitedListFetchedAt, row.ExploitedListStale = &l.FetchedAt, l.Stale
				s.Totals.ExploitedChecked++
				s.Totals.KnownExploited += *row.KnownExploited
				s.Totals.SuspendedAcceptances += row.SuspendedAcceptances
			}
			for _, d := range report.Datasets(inv) {
				row.Undetermined += len(d.Undetermined)
				if len(inv.AdditionalAdvisories) > 0 {
					row.AdvisoryDates = append(row.AdvisoryDates, AdvisoryDate{d.Source, d.FetchedAt, d.Stale})
				}
			}
			if inv.Advisories != nil {
				row.DatasetFetchedAt = &inv.Advisories.FetchedAt
				for i := range inv.AdditionalAdvisories {
					date := &inv.AdditionalAdvisories[i].FetchedAt
					if *date < *row.DatasetFetchedAt {
						row.DatasetFetchedAt = date
					}
				}
			}
			if inv.ComposerAdvisories != nil {
				row.ComposerDatasetFetchedAt = &inv.ComposerAdvisories.FetchedAt
				if inv.Composer != nil {
					s.Totals.ComposerChecked++
					if inv.Advisories == nil {
						s.Totals.ComposerOnly++
					}
				}
			}
			addCounts(&s.Totals.Findings, c)
			addCounts(&s.Totals.AcceptedFindings, ac)
			if rated(&c) > 0 {
				s.Totals.SitesWithFindings++
			}
			if c.Critical+c.High > 0 {
				s.Totals.SitesWithUrgent++
			}
			s.Totals.Repeated += repeated(report.NamesOf(inv.Plugins), inv.Findings)
		} else {
			s.Totals.NoDataset++
		}
		if inv.Status == model.StatusPartial {
			s.Totals.Partial++
		}
		if s.ReleaseCoverage != nil {
			before := s.ReleaseCoverage.Updates
			s.ReleaseCoverage.Add(inv)
			if inv.ReleaseData != nil {
				count := s.ReleaseCoverage.Updates - before
				row.Updates = &count
				if inv.ReleaseData.Stale {
					s.staleReleases = append(s.staleReleases, row.Name)
				}
			}
		}
		s.Sites = append(s.Sites, row)
	}
	s.Totals.Sites = len(s.Sites)
	sortSites(s.Sites, strings.Compare)
	s.TopComponents = exposures(sites)
	s.CoreVersions = coreVersions(sites)
	s.Attribution = attribution(sites, func(Site, model.Finding) bool { return true })
	// The summary names every source of a multi-dataset scan even
	// when there were no findings.
	for _, site := range sites {
		if len(site.Inv.AdditionalAdvisories) > 0 {
			for _, d := range report.Datasets(site.Inv) {
				if d.Attribution != "" {
					s.Attribution = addTexts(s.Attribution, []string{d.Attribution})
				}
			}
		}
	}
	return s
}

// exposureGroup: 0 = has possible vulnerabilities, 1 = core, plugins and
// themes not checked, 2 = checked, none found (informational notices only count
// as none).
func exposureGroup(s SiteSummary) int {
	switch {
	case rated(s.Findings) > 0:
		return 0
	case s.DatasetFetchedAt == nil:
		return 1
	}
	return 2
}

func exposures(sites []Site) []ComponentExposure {
	idx := map[string]*ComponentExposure{}
	fixes := map[string]Spellings{}
	var keys []string
	for _, site := range sites {
		seen, to := map[string]bool{}, updatesOf(site.Inv)
		for _, group := range report.NamesOf(site.Inv.Plugins).Groups(site.Inv.Findings) {
			f := group.Counted(site.Inv.Findings)
			if f.Severity == model.SeverityUnknown || f.Accepted != nil {
				continue // neither an informational notice nor an accepted finding is open
			}
			k := f.ComponentType + "\x00" + f.Slug
			e := idx[k]
			if e == nil {
				e = &ComponentExposure{ComponentType: f.ComponentType, Slug: f.Slug, Sites: []string{}}
				idx[k] = e
				keys = append(keys, k)
			}
			if !seen[k] {
				e.Sites = append(e.Sites, site.Name)
				seen[k] = true
			}
			e.Findings++
			if model.SeverityRank(f.Severity) > model.SeverityRank(e.Worst) || e.Worst == "" {
				e.Worst = f.Severity
			}
			e.Malicious = e.Malicious || f.Malicious
			if f.KnownExploited != nil {
				e.KnownExploited++
			}
			// Compare every entry's fix, even when it did not add to the count.
			for _, i := range group.Entries {
				f := site.Inv.Findings[i]
				if u := to(f); u.version != "" {
					u.site = site.Name
					e.updates = append(e.updates, u)
				}
				switch {
				case f.FixedVersion == nil:
					e.SomeUnfixed = true
				case e.FixedIn != nil && advisory.SameRelease(f.ComponentType, *f.FixedVersion, *e.FixedIn):
					fixes[k].Add(*f.FixedVersion, site.Name)
					e.FixedInBranchDependent = e.FixedInBranchDependent && f.FixedVersionBranchDependent
				case e.FixedIn == nil || advisory.HigherVersion(f.ComponentType, *e.FixedIn, *f.FixedVersion) != *e.FixedIn:
					v := *f.FixedVersion
					fixes[k] = Spellings{v: {site.Name}}
					e.FixedIn, e.FixedInBranchDependent = &v, f.FixedVersionBranchDependent
				}
			}
		}
	}
	out := make([]ComponentExposure, 0, len(keys))
	for _, k := range keys {
		e := idx[k]
		if e.FixedIn != nil {
			e.FixedIn = model.Str(fixes[k].Main(e.ComponentType))
		}
		e.FixedInSpellings = fixes[k].list()
		e.UpdateToSpellings = []string{}
		u := commonUpdate(e.ComponentType, e.updates)
		if e.to = u; u.sure {
			e.UpdateTo = &u.version
			e.UpdateToSpellings = u.spellings
		} else {
			e.atLeast = u.version
		}
		out = append(out, *e)
	}
	sortExposures(out, strings.Compare)
	return out
}

// countVersions groups (site, version) pairs and sorts newest first with
// unknown last. Each site is counted once per distinct version.
func countVersions(typ string, pairs [][2]*string) []VersionCount {
	type group struct {
		sites   []string
		written Spellings
	}
	groups := map[advisory.VersionKey]*group{}
	for _, p := range pairs {
		site, v := *p[0], deref(p[1])
		k := advisory.Key(typ, v)
		g := groups[k]
		if g == nil {
			g = &group{written: Spellings{}}
			groups[k] = g
		}
		g.sites = append(g.sites, site)
		g.written.Add(v, site)
	}
	out := make([]VersionCount, 0, len(groups))
	for _, g := range groups {
		slices.Sort(g.sites)
		vc := VersionCount{Sites: slices.Compact(g.sites), Spellings: []Spelling{}}
		vc.Count = len(vc.Sites)
		if v := g.written.Main(typ); v != "" {
			vc.Version = &v
		}
		for _, v := range g.written.list() {
			vc.Spellings = append(vc.Spellings, Spelling{v, g.written[v]})
		}
		out = append(out, vc)
	}
	slices.SortFunc(out, func(a, b VersionCount) int {
		return versionOrder(typ, deref(a.Version), deref(b.Version), true)
	})
	return out
}

// VersionOrder lists older versions first and unknown ones last. Byte
// order breaks ties between distinct tags without calling either newer.
func VersionOrder(typ, a, b string) int {
	return versionOrder(typ, a, b, false)
}

func versionOrder(typ, a, b string, newestFirst bool) int {
	x, y := advisory.Key(typ, a), advisory.Key(typ, b)
	if x.Comparable() != y.Comparable() {
		if x.Comparable() {
			return -1
		}
		return 1
	}
	d, _ := x.Compare(y)
	if newestFirst {
		d = -d
	}
	return cmp.Or(d, strings.Compare(a, b))
}

func coreVersions(sites []Site) []VersionCount {
	var pairs [][2]*string
	for i := range sites {
		if !sites[i].Inv.WordPress.Component {
			pairs = append(pairs, [2]*string{&sites[i].Name, sites[i].Inv.WordPress.Version})
		}
	}
	return countVersions(model.ComponentCore, pairs)
}

// ---------------------------------------------------------------- find

// Component types accepted by a Query besides the model's.
const (
	TypeComposer = "composer"
	TypeAny      = "any"
)

// Query selects components across the fleet.
type Query struct {
	Activation
	Type       string     `json:"type"` // plugin, theme, composer, core or any
	Slug       string     `json:"slug"` // exact or glob with '*', ASCII case-insensitive; composer: vendor/package
	Constraint Constraint `json:"constraint"`
}

// ParseQuery validates the parts of a find command. Without a type, a
// query with a '/' is a Composer package name (vendor/package) and anything
// else a plugin slug; --type=any searches every list.
func ParseQuery(typ, slug, constraint string) (Query, error) {
	if typ == "" {
		typ = model.ComponentPlugin
		if strings.Contains(slug, "/") {
			typ = TypeComposer
		}
	}
	switch typ {
	case model.ComponentPlugin, model.ComponentTheme, model.ComponentCore, TypeComposer, TypeAny:
	default:
		return Query{}, fmt.Errorf("invalid type (use plugin, theme, composer, core or any)")
	}
	if typ == model.ComponentCore && slug == "" {
		slug = "wordpress"
	}
	if slug == "" || len(slug) > 200 || strings.Trim(slug, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-/*") != "" {
		return Query{}, fmt.Errorf("invalid slug pattern (letters, digits, . _ - / and * only)")
	}
	c, err := ParseConstraint(constraint)
	if err != nil {
		return Query{}, err
	}
	return Query{Type: typ, Slug: slug, Constraint: c}, nil
}

// Hit is one component that matched a query.
type Hit struct {
	Site          string  `json:"site"`
	ComponentType string  `json:"component_type"` // plugin, theme, composer or core
	Slug          string  `json:"slug"`
	EntryID       *string `json:"entry_id"`
	Version       *string `json:"version"`
	Kind          string  `json:"kind"`     // plugin kind, composer group, else ""
	Findings      *int    `json:"findings"` // null when no dataset covered the component
	Worst         string  `json:"worst_severity"`
	// Undetermined is true when the scan could not compare this component's
	// version with the advisory data; Findings is then null, not 0.
	Undetermined bool `json:"undetermined"`
	// VersionUnknown marks hits included only because the version is unknown
	// while a version constraint was given: check them by hand.
	VersionUnknown bool `json:"version_unknown"`
	// AcceptedFindings counts the accepted findings, which Findings and
	// Worst leave out; null whenever Findings is.
	AcceptedFindings *int `json:"accepted_findings"`
	// KnownExploited is how many of Findings are known to be exploited; null
	// when Findings is, or when the site was scanned without the list.
	KnownExploited *int `json:"known_exploited"`

	// A review does not give the scanner a comparable version or a finding count.
	CheckedByHand bool `json:"checked_by_hand,omitempty"`
	reviewUntil   string

	corePackage bool // installs WordPress core, on a site whose packages were checked
}

// NotChecked names a site where a query could not be answered because the
// relevant component list is unavailable.
type NotChecked struct {
	Site string `json:"site"`
	List string `json:"list"` // plugins, themes or composer
}

// FindResult is the answer to a query.
type FindResult struct {
	ActivationLists
	Query      Query        `json:"query"`
	Hits       []Hit        `json:"hits"`
	NotChecked []NotChecked `json:"not_checked"`
	// Attribution: see FleetSummary. Set when a hit reports findings.
	Attribution []string `json:"attribution"`
	// Searched is how many inventories had at least one of the lists the query
	// asks for.
	Searched int `json:"inventories_searched"`
	// OtherVersions is how many sites have the component, but only in versions
	// that the constraint leaves out.
	OtherVersions int `json:"sites_with_other_versions"`
	// IncompleteLists are lists that were searched but miss something.
	IncompleteLists []IncompleteList `json:"incomplete_lists"`

	missed []PartlyChecked // see missedOf
}

// Find returns the components matching q on every site, ordered by site,
// type and slug. Components with an unknown version are included when a
// version constraint is given, flagged VersionUnknown.
func Find(sites []Site, q Query) []Hit { return Search(sites, q).Hits }

// Search is Find plus the sites where the answer is unknown.
func Search(sites []Site, q Query) FindResult {
	res := FindResult{ActivationLists: listsOf(sites), missed: missedOf(sites), Query: q, Hits: []Hit{}, NotChecked: []NotChecked{}, Attribution: []string{}, IncompleteLists: []IncompleteList{}}
	want := func(t string) bool {
		if q.Active != nil && t != model.ComponentTheme && t != model.ComponentPlugin {
			return false
		}
		return q.Type == TypeAny || q.Type == t || q.Type == ""
	}
	for _, site := range sites {
		inv := site.Inv
		before, other := len(res.Hits), false
		if want(model.ComponentCore) || want(model.ComponentPlugin) && inv.Plugins != nil || want(model.ComponentTheme) && inv.Themes != nil ||
			want(TypeComposer) && inv.Composer != nil {
			res.Searched++
		}
		// A site without a composer.lock has no packages to list, which matters
		// only to someone who asked for packages.
		missing, incomplete := listGaps(site, want(model.ComponentPlugin), want(model.ComponentTheme),
			q.Type == TypeComposer || want(TypeComposer) && !noLockfile(inv))
		res.NotChecked, res.IncompleteLists = append(res.NotChecked, missing...), append(res.IncompleteLists, incomplete...)
		var matched []model.Finding
		add := func(typ, slug string, entry, version *string, kind string) {
			if !globMatch(q.Slug, slug) {
				return
			}
			h := Hit{Site: site.Name, ComponentType: typ, Slug: slug, EntryID: entry, Version: version, Kind: kind}
			if !q.Constraint.IsZero() {
				if match, ok := q.Constraint.match(typ, deref(version)); !ok {
					h.VersionUnknown = true
				} else if !match {
					other = true
					return
				}
			}
			meta := inv.Advisories
			if typ == TypeComposer {
				meta = inv.ComposerAdvisories
				if report.IsCorePackage(slug) {
					h.corePackage = meta != nil
					meta = nil // the data has nothing about WordPress core
				}
			}
			if !checked(inv) {
				meta = nil
			}
			if meta != nil {
				for u := range report.Undetermined(inv) {
					if u.ComponentType == typ && u.Slug == slug && (u.InstalledVersion == nil || *u.InstalledVersion == deref(version)) && (entry == nil || u.EntryID == nil || *u.EntryID == *entry && !meansTwin(inv, slug, *entry, kind)) {
						h.Undetermined = true
						h.CheckedByHand, h.reviewUntil = u.CheckedByHand, u.Until
					}
				}
			}
			if meta != nil && !h.Undetermined {
				var fs []model.Finding
				if typ == TypeComposer {
					fs = report.PackageFindings(inv.Findings, model.ComposerPackage{Name: slug, Version: *version, Group: kind})
				} else {
					for _, f := range inv.Findings {
						if f.ComponentType == typ && f.Slug == slug && (entry == nil || f.EntryID == nil || *f.EntryID == *entry && f.InstalledVersion == *version) {
							fs = append(fs, f)
						}
					}
				}
				open, accepted := report.SplitAccepted(fs)
				h.Findings, h.AcceptedFindings = intp(len(open)), intp(len(accepted))
				h.Worst = report.CountFindings(open).Worst()
				if inv.KnownExploited != nil {
					h.KnownExploited = intp(len(report.WithExploited(open)))
				}
				matched = append(matched, fs...)
			}
			res.Hits = append(res.Hits, h)
		}
		if want(model.ComponentCore) && !inv.WordPress.Component {
			add(model.ComponentCore, "wordpress", nil, inv.WordPress.Version, "")
		}
		if want(model.ComponentPlugin) {
			for _, p := range inv.Plugins {
				if !q.matches(p.Active) {
					continue
				}
				add(model.ComponentPlugin, p.Slug, &p.EntryID, p.Version, p.Kind)
			}
		}
		if want(model.ComponentTheme) {
			for _, t := range inv.Themes {
				if !q.matches(t.Active) {
					continue
				}
				add(model.ComponentTheme, t.Slug, nil, t.Version, "")
			}
		}
		if want(TypeComposer) {
			for _, c := range inv.Composer {
				add(TypeComposer, c.Name, nil, &c.Version, c.Group)
			}
		}
		if other && len(res.Hits) == before {
			res.OtherVersions++
		}
		for _, f := range matched {
			res.Attribution = addTexts(res.Attribution, attributions(inv, f))
		}
	}
	sortHits(res.Hits, strings.Compare)
	return res
}

func optionalLockMissing(inv *model.Inventory) bool {
	return slices.ContainsFunc(inv.Checks, func(c model.Check) bool {
		return c.NoLockfile() && deref(c.Reason) == model.ReasonOptionalNotFound
	})
}

// noLockfile reports whether the scan looked for a composer.lock and there is none.
func noLockfile(inv *model.Inventory) bool {
	return slices.ContainsFunc(inv.Checks, model.Check.NoLockfile)
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// globMatch matches s against a pattern where '*' matches any run of
// characters (including '/'), ASCII case-insensitively.
func globMatch(pattern, s string) bool {
	pattern, s = strings.ToLower(pattern), strings.ToLower(s)
	// Not path.Match: its '*' stops at '/', and composer names contain one.
	if !strings.Contains(pattern, "*") {
		return pattern == s
	}
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for i := 1; i < len(parts)-1; i++ {
		j := strings.Index(s, parts[i])
		if j < 0 {
			return false
		}
		s = s[j+len(parts[i]):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}

// ---------------------------------------------------------------- components

// ComponentUsage is one plugin or theme across the fleet.
type ComponentUsage struct {
	ComponentType string         `json:"component_type"`
	Slug          string         `json:"slug"`
	Sites         int            `json:"sites"`
	Versions      []VersionCount `json:"versions"` // newest first, unknown last
}

// Drift reports whether sites run more than one distinct version (unknown
// counts as a distinct value).
func (c ComponentUsage) Drift() bool { return len(c.Versions) > 1 }

// ComponentMatrix is every distinct plugin and theme in the fleet.
type ComponentMatrix struct {
	ActivationLists
	Activation
	DriftOnly  bool             `json:"drift_only"`
	SiteCount  int              `json:"site_count"`
	Components []ComponentUsage `json:"components"`
	// NotChecked are the lists of plugins or themes that are not available,
	// IncompleteLists those that miss something.
	NotChecked      []NotChecked     `json:"not_checked"`
	IncompleteLists []IncompleteList `json:"incomplete_lists"`

	missed []PartlyChecked // see missedOf
}

// Components lists every distinct plugin and theme, by number of sites
// (descending), then type and slug. With driftOnly, only components whose
// sites run more than one distinct version are listed.
func Components(sites []Site, driftOnly bool) ComponentMatrix {
	return Activation{}.Components(sites, driftOnly)
}

func (filter Activation) Components(sites []Site, driftOnly bool) ComponentMatrix {
	type acc struct {
		typ, slug string
		pairs     [][2]*string
		sites     map[string]bool
	}
	idx := map[string]*acc{}
	var keys []string
	note := func(site *string, typ, slug string, v *string) {
		k := typ + "\x00" + slug
		a := idx[k]
		if a == nil {
			a = &acc{typ: typ, slug: slug, sites: map[string]bool{}}
			idx[k] = a
			keys = append(keys, k)
		}
		a.pairs = append(a.pairs, [2]*string{site, v})
		a.sites[*site] = true
	}
	for i := range sites {
		name := &sites[i].Name
		for _, p := range sites[i].Inv.Plugins {
			if !filter.matches(p.Active) {
				continue
			}
			note(name, model.ComponentPlugin, p.Slug, p.Version)
		}
		for _, t := range sites[i].Inv.Themes {
			if !filter.matches(t.Active) {
				continue
			}
			note(name, model.ComponentTheme, t.Slug, t.Version)
		}
	}
	m := ComponentMatrix{ActivationLists: listsOf(sites), Activation: filter, missed: missedOf(sites), DriftOnly: driftOnly, Components: []ComponentUsage{}, NotChecked: []NotChecked{}, IncompleteLists: []IncompleteList{}}
	for _, s := range sites {
		missing, incomplete := listGaps(s, true, true, false)
		m.NotChecked, m.IncompleteLists = append(m.NotChecked, missing...), append(m.IncompleteLists, incomplete...)
	}
	matched := map[string]bool{}
	for _, k := range keys {
		a := idx[k]
		u := ComponentUsage{ComponentType: a.typ, Slug: a.slug, Sites: len(a.sites), Versions: countVersions(a.typ, a.pairs)}
		if driftOnly && !u.Drift() {
			continue
		}
		m.Components = append(m.Components, u)
		for site := range a.sites {
			matched[site] = true
		}
	}
	m.SiteCount = len(matched)
	sortUsage(m.Components, strings.Compare)
	return m
}

// ---------------------------------------------------------------- findings

// FleetFinding is one finding on one site.
type FleetFinding struct {
	several bool
	Site    string `json:"site"`
	model.Finding

	target target
}

// MissingSoftware is a site with plugins and themes that only composer.lock has.
type MissingSoftware struct {
	Site  string `json:"site"`
	Count int    `json:"count"`

	cause string
}

// FindingList is every finding across the fleet at or above a severity, and
// those known to be exploited whatever their severity.
type FindingList struct {
	ActivationLists
	Activation
	Advisory    string         `json:"advisory,omitempty"`
	BySite      []SiteWork     `json:"by_site,omitzero"`
	CoreFiles   []CoreChange   `json:"core_files"`
	MinSeverity string         `json:"min_severity"`
	Findings    []FleetFinding `json:"findings"`
	// NotChecked are the sites whose core, plugins and themes were not checked,
	// ComposerNotChecked those whose Composer packages were not.
	NotChecked         []string `json:"not_checked"`
	ComposerNotChecked []string `json:"composer_not_checked"`
	// ExploitedNotChecked are the sites scanned without the list of known
	// exploited vulnerabilities.
	ExploitedNotChecked []string `json:"exploited_not_checked"`
	// ComposerUnchecked are those of ComposerNotChecked whose packages were
	// listed: there is something to check. For the others it is not known
	// whether the site has any.
	ComposerUnchecked []string `json:"composer_listed_not_checked"`
	// Attribution: see FleetSummary.
	Attribution []string `json:"attribution"`
	// Accepted are the accepted findings, chosen by the same rule. They are
	// not in Findings.
	Accepted []FleetFinding `json:"accepted_findings"`
	// LeftOut is how many open findings the filters keep out of Findings.
	// Repeated: see Totals.
	LeftOut  int `json:"findings_left_out"`
	Repeated int `json:"findings_repeated"`
	// PartlyChecked are the sites whose scan was partial. Includes incomplete core
	// comparisons even on sites without advisory data.
	PartlyChecked []PartlyChecked `json:"partly_checked"`
	// MissingSoftware are the sites where composer.lock names plugins or themes
	// that the scan did not find, so that they were not checked.
	MissingSoftware []MissingSoftware `json:"missing_software"`

	// Given is the --min-severity value to name in messages when it says more
	// than MinSeverity: "high,exploited" shows what "high" does.
	Given    string `json:"-"`
	WorkOnly bool   `json:"-"`

	noticesLeftOut int

	// Filled only by displayOrder. Machine-readable views list findings.
	manual        map[string][]report.ManualCheck
	manualSummary report.ManualSummary

	sites map[string]*model.Inventory // by name, for the attribution of CSV rows
}

// given is the --min-severity value that messages name.
func given(min, asGiven string) string {
	if asGiven != "" {
		return asGiven
	}
	return min
}

// MinExploited is the MinSeverity of a list that holds only findings known to be
// exploited.
const MinExploited = "exploited"

// ParseSeverity validates a severity for Findings ("" means all).
func ParseSeverity(s string) (string, error) {
	switch s {
	case "", model.SeverityUnknown, "informational", "unrated":
		return model.SeverityUnknown, nil
	case model.SeverityLow, model.SeverityMedium, model.SeverityHigh, model.SeverityCritical, MinExploited:
		return s, nil
	}
	return "", fmt.Errorf("invalid severity (use informational, low, medium, high, critical or exploited)")
}

// ComposerUnchecked reports whether a site's Composer packages were listed but
// not checked for vulnerabilities.
func ComposerUnchecked(inv *model.Inventory) bool {
	return len(inv.Composer) > 0 && inv.ComposerAdvisories == nil
}

// showsSeverity reports whether a list with this MinSeverity shows f. What is
// known to be exploited is always shown.
func showsSeverity(min string, f model.Finding) bool {
	return f.KnownExploited != nil || min != MinExploited && model.SeverityRank(f.Severity) >= model.SeverityRank(min)
}

// Findings flattens the findings of all sites, worst severity first, then
// component, site and advisory ID.
func Findings(sites []Site, minSeverity string) FindingList {
	return SelectFindings(sites, minSeverity, "", false)
}

// SelectFindings applies both display filters. Coverage still describes
// all the sites supplied, including ones without a match.
func SelectFindings(sites []Site, minSeverity, id string, bySite bool) FindingList {
	return Activation{}.SelectFindings(sites, minSeverity, id, bySite)
}

func (filter Activation) SelectFindings(sites []Site, minSeverity, id string, bySite bool) FindingList {
	if minSeverity == "" {
		minSeverity = model.SeverityUnknown
	}
	l := FindingList{ActivationLists: listsOf(sites), Activation: filter, Attribution: []string{}, Advisory: id, MinSeverity: minSeverity, Findings: []FleetFinding{}, NotChecked: []string{}, ComposerNotChecked: []string{}, ExploitedNotChecked: []string{}, ComposerUnchecked: []string{}, Accepted: []FleetFinding{},
		PartlyChecked: partlyChecked(sites), MissingSoftware: []MissingSoftware{}, sites: map[string]*model.Inventory{}}
	shown := func(f model.Finding) bool { return matchesID(f, id) && showsSeverity(minSeverity, f) }
	for _, s := range sites {
		view, selected := filter.forFindings(s.Inv)
		l.sites[s.Name] = view
		if s.Inv.KnownExploited == nil {
			l.ExploitedNotChecked = append(l.ExploitedNotChecked, s.Name)
		}
		if s.Inv.Advisories == nil || !checked(s.Inv) {
			l.NotChecked = append(l.NotChecked, s.Name)
		}
		if s.Inv.ComposerAdvisories == nil || !checked(s.Inv) {
			l.ComposerNotChecked = append(l.ComposerNotChecked, s.Name)
		}
		if ComposerUnchecked(s.Inv) {
			l.ComposerUnchecked = append(l.ComposerUnchecked, s.Name)
		}
		if hasMissing(s.Inv) {
			l.MissingSoftware = append(l.MissingSoftware, MissingSoftware{s.Name, *missingSoftware(s.Inv), missingCause(s.Inv, missingNames(s.Inv))})
		}
		var open []model.Finding
		to := updatesOf(s.Inv)
		for _, f := range s.Inv.Findings {
			if !selected(f) || !shown(f) {
				continue
			}
			l.Attribution = addTexts(l.Attribution, attributions(s.Inv, f))
			if f.Accepted != nil {
				l.Accepted = append(l.Accepted, FleetFinding{several: len(s.Inv.AdditionalAdvisories) > 0, Site: s.Name, Finding: complete(f), target: to(f)})
			} else {
				l.Findings = append(l.Findings, FleetFinding{several: len(s.Inv.AdditionalAdvisories) > 0, Site: s.Name, Finding: complete(f), target: to(f)})
				open = append(open, f)
			}
		}
		// Count groups, including the case where a single entry ID
		// names two installations and the filter selects only one.
		names := report.NamesOf(view.Plugins)
		before, _ := report.CountedFindings(s.Inv)
		after := names.Distinct(open)
		all, shownCount := report.CountFindings(before), report.CountFindings(after)
		l.LeftOut += rated(&all) - rated(&shownCount)
		l.noticesLeftOut += all.Unknown - shownCount.Unknown
		l.Repeated += repeated(names, open)
	}
	slices.Sort(l.NotChecked)
	slices.Sort(l.ComposerNotChecked)
	slices.Sort(l.ExploitedNotChecked)
	slices.Sort(l.ComposerUnchecked)
	slices.SortFunc(l.MissingSoftware, func(a, b MissingSoftware) int { return strings.Compare(a.Site, b.Site) })
	sortFleetFindings(l.Findings, strings.Compare)
	sortFleetFindings(l.Accepted, strings.Compare)
	if bySite {
		l.groupBySite(strings.Compare)
	}
	return l
}

// ---------------------------------------------------------------- diff

// Change is one component difference between two scans.
type Change struct {
	ComponentType string  `json:"component_type"` // core, plugin, theme or composer
	Slug          string  `json:"slug"`
	EntryID       *string `json:"entry_id"`
	Old           *string `json:"old_version"` // null when added or unknown
	New           *string `json:"new_version"` // null when removed or unknown
	// Direction is "upgrade" or "downgrade" by display ordering, "" when a
	// version is unknown or the order cannot be told.
	Direction     string `json:"direction"`
	NotComparable bool   `json:"not_comparable"`

	plugin *model.Plugin // distinguish plugin directories in client reports
}

// DiffResult compares two scans of one site.
type DiffResult struct {
	ActivationLists
	CoreFiles []CoreChange `json:"core_files"`
	Site      string       `json:"site"`
	BeforeAt  string       `json:"before_collected_at"`
	AfterAt   string       `json:"after_collected_at"`
	Core      *Change      `json:"core"` // null when unchanged
	Added     []Change     `json:"added"`
	Removed   []Change     `json:"removed"`
	Updated   []Change     `json:"updated"`
	Spellings []Change     `json:"spellings"`
	// NotSeen are components of the "before" scan that are not in the "after"
	// scan, whose list is missing or incomplete: no proof that they were
	// removed, so they are not in Removed. NotKnown is the same for Added, when
	// the list of the "before" scan is missing or incomplete.
	NotSeen  []Change `json:"not_seen_now"`
	NotKnown []Change `json:"not_known_before"`
	// FindingsCompared is false when no advisory dataset covers the same
	// components in both scans.
	FindingsCompared bool            `json:"findings_compared"`
	SameCollection   bool            `json:"same_collection"`
	NoLongerInData   []model.Finding `json:"findings_no_longer_in_data"`
	Resolved         []model.Finding `json:"findings_resolved"`
	New              []model.Finding `json:"findings_new"`
	Notes            []string        `json:"notes"`
	// Warnings are the notes a caller should also print on stderr: the
	// "before" scan is newer than the "after" scan, or the labels differ.
	Warnings []string `json:"warnings"`
	// Attribution: see FleetSummary. Covers the findings listed: the
	// "before" dataset for findings absent now, the "after" dataset for the others.
	Attribution []string `json:"attribution"`
	// Findings in both scans whose acceptance changed, as each scan judged
	// them on its own day: Accepted did not count as accepted before; Expired
	// was accepted before and its last day passed; Withdrawn was accepted
	// before and no entry covers it any more. The last two count again. A new
	// finding that is accepted at once is in New.
	Accepted  []model.Finding `json:"findings_accepted"`
	Expired   []model.Finding `json:"acceptances_expired"`
	Withdrawn []model.Finding `json:"acceptances_withdrawn"`
	// Findings in both scans that are known to be exploited only in the second.
	// Suspended are those whose acceptance no longer counts for that reason;
	// Exploited are the others.
	Exploited []model.Finding `json:"findings_now_exploited"`
	Suspended []model.Finding `json:"acceptances_suspended"`
	// Unconfirmed are findings of the "before" scan that are gone although the
	// "after" scan could not check the component: no proof that they are
	// resolved, so they are not in Resolved.
	Unconfirmed []model.Finding `json:"findings_unconfirmed"`

	raised        []RaisedFinding  // open findings in both scans whose severity is higher now; for FleetDiff
	before, after *model.Inventory // for the attribution of CSV rows
}

type item struct {
	typ, slug string
	entry     *string
	version   *string
	plugin    *model.Plugin
}

func items(inv *model.Inventory, composer bool) map[string]item {
	m := map[string]item{}
	for i := range inv.Plugins {
		p := &inv.Plugins[i]
		m["plugin\x00"+p.Kind+"\x00"+p.EntryID] = item{model.ComponentPlugin, p.Slug, &p.EntryID, p.Version, p}
	}
	for _, t := range inv.Themes {
		m["theme\x00"+t.Slug] = item{model.ComponentTheme, t.Slug, nil, t.Version, nil}
	}
	for _, c := range inv.Composer {
		if !composer {
			break
		}
		v := c.Version
		m["composer\x00"+strings.ToLower(c.Name)] = item{TypeComposer, c.Name, nil, &v, nil}
	}
	return m
}

// changedVersion separates changes in spelling from changes of release.
func (d *DiffResult) changedVersion(c Change) {
	if deref(c.Old) == deref(c.New) {
		return
	}
	old, now := advisory.Key(c.ComponentType, deref(c.Old)), advisory.Key(c.ComponentType, deref(c.New))
	order, ok := now.Compare(old)
	switch {
	case !ok:
		c.NotComparable = true
	case old == now:
		d.Spellings = append(d.Spellings, c)
		return
	case order > 0:
		c.Direction = "upgrade"
	case order < 0:
		c.Direction = "downgrade"
	}
	if c.ComponentType == model.ComponentCore {
		d.Core = &c
	} else {
		d.Updated = append(d.Updated, c)
	}
}

// findingKeys are the names a finding is recognised by in another scan: its
// own, and those of the reports merged into it, because the other scan may
// have used only one of the datasets. Names of components that were not
// checked in both scans are left out; a finding without any is not compared.
func findingKeys(f model.Finding, compared func(typ string) bool) []string {
	var out []string
	add := func(typ, slug, entry, id string) {
		if compared(typ) {
			if typ == TypeComposer {
				slug = strings.ToLower(slug)
			}
			out = append(out, typ+"\x00"+slug+"\x00"+entry+"\x00"+id)
		}
	}
	add(f.ComponentType, f.Slug, deref(f.EntryID), f.AdvisoryID)
	for _, r := range f.AlsoReported {
		entry := ""
		if r.ComponentType != TypeComposer {
			entry = deref(f.EntryID)
		}
		add(r.ComponentType, r.Slug, entry, r.AdvisoryID)
	}
	return out
}

func differentWordPressData(b, a *model.Inventory) bool {
	return differentData(b.Advisories, a.Advisories) || !slices.EqualFunc(b.AdditionalAdvisories, a.AdditionalAdvisories, func(x, y model.AdvisoryMeta) bool { return !differentData(&x, &y) })
}

// differentData compares what the inventory records about the dataset.
// Staleness and undetermined components depend on the scan itself.
func differentData(b, a *model.AdvisoryMeta) bool {
	return b != nil && a != nil && (b.Source != a.Source || b.Records != a.Records ||
		b.FetchedAt != a.FetchedAt || deref(b.FeedUpdatedAt) != deref(a.FeedUpdatedAt))
}

// sameCollection limits the first comparison of a stored list to that
// list. A new scan without a common dataset is still not comparable.
func sameCollection(b, a *model.Inventory) bool {
	return (a.Rematched || b.Rematched) && b.CollectedAt == a.CollectedAt &&
		deref(b.Label) == deref(a.Label) && b.WordPress.Layout == a.WordPress.Layout &&
		deref(b.WordPress.Version) == deref(a.WordPress.Version) &&
		(b.Plugins == nil) == (a.Plugins == nil) && slices.EqualFunc(b.Plugins, a.Plugins, func(x, y model.Plugin) bool {
		return x.Slug == y.Slug && x.EntryID == y.EntryID && x.Kind == y.Kind && x.OriginHint == y.OriginHint &&
			deref(x.Version) == deref(y.Version) && deref(x.RequiresPHP) == deref(y.RequiresPHP) &&
			deref(x.RequiresWordPress) == deref(y.RequiresWordPress)
	}) &&
		(b.Themes == nil) == (a.Themes == nil) && slices.EqualFunc(b.Themes, a.Themes, func(x, y model.Theme) bool {
		return x.Slug == y.Slug && deref(x.Version) == deref(y.Version) && deref(x.Parent) == deref(y.Parent) &&
			deref(x.RequiresPHP) == deref(y.RequiresPHP) && deref(x.RequiresWordPress) == deref(y.RequiresWordPress)
	}) &&
		(b.Composer == nil) == (a.Composer == nil) && slices.EqualFunc(b.Composer, a.Composer, func(x, y model.ComposerPackage) bool {
		// Compare installed packages, as for plugins and themes. Release
		// metadata has its own pointer in each decoded inventory.
		return x.Name == y.Name && x.Version == y.Version && x.Group == y.Group
	})
}

// Diff compares two scans of the same site, typically before and after a
// maintenance window.
func Diff(before, after Site) DiffResult {
	b, a := before.Inv, after.Inv
	name := after.Name
	if after.Inv.Label != nil {
		name = SafeName(*after.Inv.Label) // Load may have suffixed a duplicate label
	}
	d := DiffResult{ActivationLists: listsOf([]Site{after}),
		CoreFiles: coreChanges(name, b.CoreChecksums, a.CoreChecksums),
		Site:      name, BeforeAt: b.CollectedAt, AfterAt: a.CollectedAt,
		Added: []Change{}, Removed: []Change{}, Updated: []Change{}, Spellings: []Change{}, NotSeen: []Change{}, NotKnown: []Change{},
		Resolved: []model.Finding{}, NoLongerInData: []model.Finding{}, New: []model.Finding{}, Notes: []string{},
		Warnings: []string{}, Attribution: []string{},
		Accepted: []model.Finding{}, Expired: []model.Finding{}, Withdrawn: []model.Finding{},
		Exploited: []model.Finding{}, Suspended: []model.Finding{}, Unconfirmed: []model.Finding{},
		before: b, after: a,
	}
	d.changedVersion(Change{ComponentType: model.ComponentCore, Slug: "wordpress", Old: b.WordPress.Version, New: a.WordPress.Version})
	composer := (b.Composer == nil) == (a.Composer == nil)
	bi, ai := items(b, composer), items(a, composer)
	for k, x := range ai {
		y, ok := bi[k]
		switch {
		case !ok:
			c, to := Change{ComponentType: x.typ, Slug: x.slug, EntryID: x.entry, plugin: x.plugin, New: x.version}, &d.Added
			if !listComplete(b, x.typ) {
				to = &d.NotKnown
			}
			*to = append(*to, c)
		default:
			d.changedVersion(Change{ComponentType: x.typ, Slug: x.slug, EntryID: x.entry, plugin: x.plugin, Old: y.version, New: x.version})
		}
	}
	for k, y := range bi {
		if _, ok := ai[k]; !ok {
			c, to := Change{ComponentType: y.typ, Slug: y.slug, EntryID: y.entry, plugin: y.plugin, Old: y.version}, &d.Removed
			if !listComplete(a, y.typ) {
				to = &d.NotSeen
			}
			*to = append(*to, c)
		}
	}
	for _, l := range [][]Change{d.Added, d.Removed, d.Updated, d.Spellings, d.NotSeen, d.NotKnown} {
		sortChanges(l, strings.Compare)
	}
	d.SameCollection = sameCollection(b, a)
	if d.SameCollection {
		d.Notes = append(d.Notes, "Both reports use the same collection. Nothing changed on the site in this comparison. The site was not read again.")
	}
	d.Notes = append(d.Notes, seenNotes(d.components())...)
	if incompleteCore(a) {
		c := a.Checks[len(a.Checks)-1]
		d.Notes = append(d.Notes, "Core comparison incomplete ("+deref(c.Reason)+"). "+report.CheckExplanation(a, c))
	}

	wp, packages := b.Advisories != nil && a.Advisories != nil, b.ComposerAdvisories != nil && a.ComposerAdvisories != nil
	if d.SameCollection && checked(a) {
		// Every hit for a newly supplied dataset is new to this list.
		wp, packages = a.Advisories != nil, a.ComposerAdvisories != nil
	}
	if wp || packages {
		d.FindingsCompared = true
		wpChanged := differentWordPressData(b, a)
		packagesChanged := differentData(b.ComposerAdvisories, a.ComposerAdvisories)
		compared := func(typ string) bool {
			if typ == TypeComposer {
				return packages
			}
			return wp
		}
		pair := newTwins(b, a)
		bf, af := pair.index(b, compared), pair.index(a, compared)
		for _, f := range a.Findings {
			f = complete(f)
			keys := findingKeys(f, compared)
			if len(keys) == 0 {
				continue
			}
			// A finding about two plugins of one name is known when both had it.
			var olds []model.Finding
			known := true
			for _, kind := range pair.kinds(a, f) {
				old, ok := bf.find(keys, kind)
				known = known && ok
				olds = append(olds, old)
			}
			if !known {
				d.New = append(d.New, f)
				continue
			}
			was := func(is func(model.Finding) bool) bool { return slices.ContainsFunc(olds, is) }
			accepted := was(func(old model.Finding) bool { return old.Accepted != nil })
			for _, old := range olds {
				if f.Accepted == nil && model.SeverityRank(f.Severity) > model.SeverityRank(old.Severity) {
					d.raised = append(d.raised, RaisedFinding{Previous: old.Severity, Finding: f})
					break
				}
			}
			switch {
			case f.Accepted != nil:
				if was(func(old model.Finding) bool { return old.Accepted == nil }) {
					d.Accepted = append(d.Accepted, f)
				}
			case accepted && f.ExpiredAcceptance != nil:
				d.Expired = append(d.Expired, f)
			case accepted && f.SuspendedAcceptance != nil:
				d.Suspended = append(d.Suspended, f)
				continue
			case accepted:
				d.Withdrawn = append(d.Withdrawn, f)
			}
			if f.KnownExploited != nil && was(func(old model.Finding) bool { return old.KnownExploited == nil }) {
				d.Exploited = append(d.Exploited, f)
			}
		}
		for _, f := range b.Findings {
			keys := findingKeys(f, compared)
			there, unsure, unchanged := false, len(keys) == 0, false
			for _, kind := range pair.kinds(b, f) {
				if _, ok := af.find(keys, kind); ok {
					there = true
				} else {
					checked, same := checkedNow(b, a, f, kind)
					unsure = unsure || !checked
					unchanged = unchanged || same
				}
			}
			changedData := wpChanged
			if f.ComponentType == TypeComposer {
				changedData = packagesChanged
			} else if f.ReportedByComposer() {
				changedData = wpChanged || packagesChanged
			}
			switch {
			case unsure:
				d.Unconfirmed = append(d.Unconfirmed, complete(f))
			case !there && (d.SameCollection || changedData && unchanged):
				d.NoLongerInData = append(d.NoLongerInData, complete(f))
			case !there:
				d.Resolved = append(d.Resolved, complete(f))
			}
		}
		for _, l := range []*[]model.Finding{&d.Resolved, &d.NoLongerInData, &d.Unconfirmed, &d.New, &d.Exploited, &d.Suspended, &d.Accepted, &d.Expired, &d.Withdrawn} {
			*l = report.SortFindings(*l)
		}
		switch n := len(d.Unconfirmed); {
		case n == 1:
			d.Notes = append(d.Notes, "1 finding of the \"before\" scan is gone, but the \"after\" scan could not check the component. That is no proof that it is resolved.")
		case n > 1:
			d.Notes = append(d.Notes, report.FormatInt(n)+" findings of the \"before\" scan are gone, but the \"after\" scan could not check the components. That is no proof that they are resolved.")
		}
		if len(d.Withdrawn) > 0 && !a.AcceptedFile {
			d.Notes = append(d.Notes, "The \"after\" scan ran without --accepted, so findings that were accepted before count again.")
		}
		if text := oldProgramText(b, a, d.New, d.Resolved, d.NoLongerInData); text != "" {
			d.Notes = append(d.Notes, "The \"before\" scan is from "+text)
		}
		switch {
		case b.KnownExploited == nil && a.KnownExploited != nil:
			d.Notes = append(d.Notes, "The \"before\" scan ran without --exploited, so findings shown as now known to be exploited may have been exploited before.")
		case b.KnownExploited != nil && a.KnownExploited == nil:
			d.Notes = append(d.Notes, "The \"after\" scan ran without --exploited, so it does not say which findings are known to be exploited.")
		}
		if wpChanged || packagesChanged {
			d.Notes = append(d.Notes, "The two scans used different advisory data, so some changes in findings may come from the data rather than from the site.")
		}
		switch {
		case !wp:
			d.Notes = append(d.Notes, "Only findings about Composer packages were compared: at least one scan ran without an advisory dataset for core, plugins and themes.")
		case !packages && (b.ComposerAdvisories != nil || a.ComposerAdvisories != nil):
			d.Notes = append(d.Notes, "Findings about Composer packages were not compared: only one of the scans checked them.")
		}
	} else {
		d.Notes = append(d.Notes, "Findings were not compared: at least one scan ran without an advisory dataset.")
	}
	if deref(before.Inv.Label) != deref(after.Inv.Label) {
		w := "The two inventories have different labels; check that they are scans of the same site."
		d.Notes = append(d.Notes, w)
		d.Warnings = append(d.Warnings, w)
	}
	if b.Status == model.StatusPartial || a.Status == model.StatusPartial {
		d.Notes = append(d.Notes, "At least one scan is partial, so changes may be missing here.")
	}
	if hasMissing(a) {
		d.Notes = append(d.Notes, "In the \"after\" scan, "+textMissing+" ("+missingCause(a, missingNames(a))+").")
	}
	if !composer {
		d.Notes = append(d.Notes, "Composer packages were not compared: only one of the scans includes them.")
	}
	if bt, ok1 := report.ParseTime(b.CollectedAt); ok1 {
		if at, ok2 := report.ParseTime(a.CollectedAt); ok2 && bt.After(at) {
			w := "The \"before\" inventory is newer than the \"after\" inventory; check the order of the arguments."
			d.Notes = append(d.Notes, w)
			d.Warnings = append(d.Warnings, w)
		}
	}
	for _, c := range findingChanges(d) {
		d.Attribution = addTexts(d.Attribution, d.attributions(c))
	}
	return d
}

// attributions returns the texts that cover a row of the diff.
func (d DiffResult) attributions(c findingChange) []string {
	if c.before {
		return attributions(d.before, c.f)
	}
	return attributions(d.after, c.f)
}

func changeRank(t string) int {
	switch t {
	case model.ComponentPlugin:
		return 0
	case model.ComponentTheme:
		return 1
	}
	return 2
}
