package brief

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/fleet"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report"
	"github.com/fleetrune/fleetrune/internal/report/textfmt"
)

// Input is what a brief is made from.
type Input struct {
	Sites []fleet.Site
	// NotRead is how many of the files and folders that were given could not be
	// used, EarlierOnly how many sites have only a NAME.json.old: scan-all
	// leaves that when it could not scan the site again.
	NotRead, EarlierOnly int
	// MinSeverity is a value of fleet.ParseSeverity.
	MinSeverity string
	Now         time.Time
	Program     string // version of FleetRune
}

// Names has the real name of every site by its ID. It never becomes part of a
// brief.
type Names map[string]string

// Warning IDs.
const (
	WarnNotRead         = "inventories_not_read"
	WarnEarlierOnly     = "sites_not_scanned_again"
	WarnNotChecked      = "not_checked"
	WarnOnlyComposer    = "only_composer_checked"
	WarnComposerListed  = "composer_listed_not_checked"
	WarnCoreFailed      = "core_check_failed"
	WarnPluginsFailed   = "plugins_check_failed"
	WarnThemesFailed    = "themes_check_failed"
	WarnComposerFailed  = "composer_check_failed"
	WarnPartly          = "partial_scan"
	WarnCoreMissing     = "core_findings_missing"
	WarnNotCompared     = "versions_not_compared"
	WarnNotFound        = "software_not_found"
	WarnStale           = "old_data"
	WarnOldScan         = "old_scan"
	WarnComposerSkipped = "composer_not_looked_at"
	WarnNoExploited     = "exploited_not_checked"
	WarnOldExploited    = "old_exploited_list"
	WarnSameName        = "same_name_twice"
	WarnEndsSoon        = "acceptance_ends_soon"
	WarnFuture          = "scan_in_future"
	WarnLeftOut         = "findings_left_out"
)

// warnings are the kinds of gaps, in the order of the brief.
var warnings = []struct{ id, text string }{
	{WarnNotRead, "Inventory files or folders that could not be read. Their sites are not in this brief at all."},
	{WarnEarlierOnly, "Sites whose last scan failed, so that only an older inventory exists. They are not in this brief at all."},
	{WarnNotChecked, "Not checked for vulnerabilities at all. No finding there means nothing."},
	{WarnOnlyComposer, "Only Composer packages were checked, not WordPress core, plugins and themes."},
	{WarnComposerListed, "Composer packages are installed but were not checked for vulnerabilities."},
	{WarnCoreFailed, "The version of WordPress could not be found at all, so WordPress itself was not checked."},
	{WarnPluginsFailed, "The plugins could not be listed at all, so none of them was checked."},
	{WarnThemesFailed, "The themes could not be listed at all, so none of them was checked."},
	{WarnComposerFailed, "The Composer packages could not be listed at all, so none of them was checked."},
	{WarnPartly, "The scan could not finish a check, so components or findings may be missing there."},
	// Without a version in the text: an answer may not repeat one that is not in the brief.
	{WarnCoreMissing, "Scanned with an old FleetRune, or one that does not say its version, which can miss vulnerabilities of WordPress itself on these sites. Scan them again with the current one."},
	{WarnNotCompared, "Components with known vulnerabilities have a version that could not be compared, so they may be affected."},
	{WarnNotFound, "composer.lock names plugins or themes that the scan did not find, so they were not checked."},
	{WarnStale, "The vulnerability data was old when the site was scanned, so newer vulnerabilities are missing."},
	{WarnOldScan, fmt.Sprintf("Scanned more than %d days before this brief was made. Updates and vulnerabilities since then are missing.", oldScanDays)},
	{WarnFuture, "The scan has a date later than this brief, so a clock was wrong and nothing tells how old the scan and its data are."},
	{WarnComposerSkipped, "The scan did not look for Composer packages, so nothing is known about them."},
	{WarnNoExploited, "Not compared with a list of known exploited vulnerabilities, so it is not known which findings attackers use."},
	{WarnOldExploited, "The list of known exploited vulnerabilities was old when the site was scanned."},
	{WarnSameName, "Several inventories have the same site name. Probably they are scans of one site, whose findings then count more than once."},
	{WarnEndsSoon, fmt.Sprintf("An acceptance ends within %d days (accepted_until). The finding is open again after that.", policy.ExpiresSoonDays)},
	{WarnLeftOut, "Open findings below min_severity are left out of this brief."},
}

// failedChecks has the warning for each check that failed as a whole. When the
// vulnerability check did, nothing was checked: WarnNotChecked.
var failedChecks = map[string]string{
	model.CheckCore: WarnCoreFailed, model.CheckPlugins: WarnPluginsFailed, model.CheckThemes: WarnThemesFailed, model.CheckComposer: WarnComposerFailed,
}

const oldScanDays = int(policy.DefaultMaxAdvisoryAge / (24 * time.Hour))

// Build makes the brief and the names that belong to its sites. The same
// inventories give the same brief all day, whatever the order of in.Sites.
func Build(in Input) (*Brief, Names) {
	today := in.Now.UTC().Truncate(24 * time.Hour)
	sites := shuffled(named(fleet.AsOf(in.Sites, today)))
	minSeverity := cmp.Or(in.MinSeverity, model.SeverityUnknown)
	b := &Brief{
		Format: Format, Version: Version,
		MadeOn: today.Format(time.DateOnly), MadeBy: safeProgram(in.Program), About: about, MinSeverity: minSeverity,
		Findings: []Finding{}, Sites: make([]Site, len(sites)), Data: []Data{}, Attribution: []string{},
		Coverage: Coverage{Warnings: []Warning{}, IncompleteChecks: []IncompleteCheck{}},
	}
	names := Names{}
	for i, s := range sites {
		id := siteID(i, len(sites))
		names[id] = s.Name
		b.Sites[i] = siteRow(id, s.Inv)
	}
	gaps := siteGaps(b, sites, today)
	leftOut := b.addFindings(sites, minSeverity)
	if len(leftOut) > 0 {
		gaps[WarnLeftOut] = leftOut
	}
	gaps[WarnEndsSoon] = b.endingSoon(today)
	for _, w := range warnings {
		n := len(gaps[w.id])
		switch w.id {
		case WarnNotRead:
			n = in.NotRead
		case WarnEarlierOnly:
			n = in.EarlierOnly
		}
		if n > 0 {
			b.Coverage.Warnings = append(b.Coverage.Warnings, Warning{w.id, n, w.text, append([]string{}, gaps[w.id]...)})
		}
	}
	b.Coverage.IncompleteChecks = incompleteChecks(b, sites)
	for _, a := range fleet.Findings(sites, minSeverity).Attribution {
		b.Attribution = append(b.Attribution, strings.TrimSpace(textfmt.Sanitize(a)))
	}
	left := b.Totals.LeftOut
	b.Totals = b.count()
	b.Totals.LeftOut = left
	b.ID = b.makeID()
	return b, names
}

// givenName is the name of a site without a number for the second one: its label,
// else the name of its file, as in the other fleet commands.
func givenName(s fleet.Site) string {
	if s.Inv.Label != nil {
		return fleet.SafeName(*s.Inv.Label)
	}
	base := filepath.Base(s.Path)
	if short := strings.TrimSuffix(base, filepath.Ext(base)); short != "" {
		base = short
	}
	return fleet.SafeName(base)
}

// named gives every site a name that no other has. Sites of the same name are
// told apart by their files, then by their paths, and at last by a number: the
// label of one can be what another gets with its file. The numbers of fleet.Load
// depend on the order in which the files were given.
func named(sites []fleet.Site) []fleet.Site {
	out := slices.Clone(sites)
	level := make([]int, len(sites))
	for i, s := range sites {
		out[i].Name = givenName(s)
	}
	for again := true; again; {
		again = false
		count := map[string]int{}
		for _, s := range out {
			count[s.Name]++
		}
		for i, s := range sites {
			if count[out[i].Name] == 1 || level[i] == 2 {
				continue
			}
			again = true
			level[i]++
			path := s.Path
			if level[i] == 1 {
				path = filepath.Base(path)
			}
			out[i].Name = givenName(s) + " (" + textfmt.Sanitize(path) + ")"
		}
	}
	used, first := map[string]bool{}, map[string]bool{}
	for _, s := range out {
		used[s.Name] = true
	}
	for _, i := range inOrder(out) {
		name := out[i].Name
		for n := 2; first[out[i].Name] || n > 2 && used[out[i].Name]; n++ {
			out[i].Name = fmt.Sprintf("%s [%d]", name, n)
		}
		first[out[i].Name], used[out[i].Name] = true, true
	}
	return out
}

// endingSoon lists the sites with an acceptance that counts today and ends
// within policy.ExpiresSoonDays.
func (b *Brief) endingSoon(today time.Time) []string {
	limit := today.AddDate(0, 0, policy.ExpiresSoonDays).Format(time.DateOnly)
	var out []string
	for _, f := range b.Findings {
		for _, in := range f.Installed {
			if in.AcceptedUntil != "" && in.AcceptedUntil <= limit {
				out = append(out, in.Sites...)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// shuffled puts the sites into an order that has nothing to do with their names:
// the list of an agency's clients is often public, and in alphabetical order the
// numbers would say which is which.
func shuffled(sites []fleet.Site) []fleet.Site {
	out := make([]fleet.Site, 0, len(sites))
	for _, i := range inOrder(sites) {
		out = append(out, sites[i])
	}
	return out
}

// inOrder sorts the sites by what was found in them, in an order without a meaning.
func inOrder(sites []fleet.Site) []int {
	sums, order := make([]string, len(sites)), make([]int, len(sites))
	for i, s := range sites {
		data, _ := json.Marshal(s.Inv)
		sum := sha256.Sum256(data)
		sums[i], order[i] = string(sum[:]), i
	}
	slices.SortStableFunc(order, func(a, b int) int {
		return cmp.Or(strings.Compare(sums[a], sums[b]), strings.Compare(sites[a].Name, sites[b].Name))
	})
	return order
}

// siteID is site-01 for the first of up to 99 sites, site-001 for more.
func siteID(i, n int) string {
	return fmt.Sprintf("site-%0*d", max(2, len(fmt.Sprint(n))), i+1)
}

func siteRow(id string, inv *model.Inventory) Site {
	s := Site{ID: id, Scanned: safeDate(inv.CollectedAt), WordPress: safeVersionPtr(inv.WordPress.Version), Checked: CheckedYes,
		MissingSoftware: fleet.NotFoundSoftware(inv)}
	number := func(there bool, n int) *int {
		if !there {
			return nil
		}
		return &n
	}
	s.Plugins, s.Themes, s.Packages = number(inv.Plugins != nil, len(inv.Plugins)), number(inv.Themes != nil, len(inv.Themes)), number(inv.Composer != nil, len(inv.Composer))
	for _, d := range report.Datasets(inv) {
		s.NotCompared += len(d.Undetermined)
	}
	if fleet.Checked(inv) {
		s.Compared = comparedKinds(inv)
	}
	switch {
	case !fleet.Checked(inv):
		s.Checked = CheckedNo
	case inv.Status != model.StatusComplete || report.IsStale(inv) || inv.Advisories == nil || fleet.ComposerUnchecked(inv) || s.NotCompared > 0 || s.MissingSoftware > 0 ||
		report.MissedCore(inv) != "":
		s.Checked = CheckedPartly
	}
	return s
}

// comparedKinds returns the kinds of software of which at least one had a
// usable version that the matcher did not list as undetermined: the same
// source as NotCompared, so that the two cannot disagree.
func comparedKinds(inv *model.Inventory) []string {
	var out []string
	unsure := func(r model.ComponentRef) bool {
		for u := range report.Undetermined(inv) {
			same := func(a, b *string) bool { return a == nil || b == nil || *a == *b }
			if u.ComponentType == r.ComponentType && u.Slug == r.Slug && same(u.EntryID, r.EntryID) && same(u.InstalledVersion, r.InstalledVersion) {
				return true
			}
		}
		return false
	}
	usable := func(v *string) bool { return v != nil && advisory.ValidVersion(*v) }
	if d := inv.Advisories; d != nil {
		if usable(inv.WordPress.Version) && !unsure(model.ComponentRef{ComponentType: model.ComponentCore, Slug: "wordpress"}) {
			out = append(out, KindWordPress)
		}
		if slices.ContainsFunc(inv.Plugins, func(p model.Plugin) bool {
			return usable(p.Version) && !unsure(model.ComponentRef{ComponentType: model.ComponentPlugin, Slug: p.Slug, EntryID: &p.EntryID})
		}) {
			out = append(out, KindPlugins)
		}
		if slices.ContainsFunc(inv.Themes, func(t model.Theme) bool {
			return usable(t.Version) && !unsure(model.ComponentRef{ComponentType: model.ComponentTheme, Slug: t.Slug})
		}) {
			out = append(out, KindThemes)
		}
	}
	if d := inv.ComposerAdvisories; d != nil && !fleet.ComposerUnchecked(inv) && slices.ContainsFunc(inv.Composer, func(c model.ComposerPackage) bool {
		return advisory.ComposerComparable(c.Version) &&
			!unsure(model.ComponentRef{ComponentType: model.ComponentComposer, Slug: c.Name, InstalledVersion: &c.Version})
	}) {
		out = append(out, KindComposer)
	}
	return out
}

// siteGaps lists the sites of each warning.
func siteGaps(b *Brief, sites []fleet.Site, today time.Time) map[string][]string {
	gaps := map[string][]string{}
	given := map[string]int{}
	for _, s := range sites {
		given[givenName(s)]++
	}
	for i, s := range sites {
		inv, row := s.Inv, b.Sites[i]
		add := func(id string, is bool) {
			if is {
				gaps[id] = append(gaps[id], row.ID)
			}
		}
		checked := row.Checked != CheckedNo
		add(WarnNotChecked, !checked)
		add(WarnOnlyComposer, checked && inv.Advisories == nil)
		add(WarnComposerListed, fleet.ComposerUnchecked(inv))
		for _, c := range report.IncompleteChecks(inv) {
			if id := failedChecks[c.ID]; id != "" {
				add(id, c.Status == model.CheckFailed)
			}
		}
		add(WarnPartly, inv.Status != model.StatusComplete)
		add(WarnCoreMissing, report.MissedCore(inv) != "")
		add(WarnNotCompared, row.NotCompared > 0)
		add(WarnNotFound, row.MissingSoftware > 0)
		add(WarnStale, report.IsStale(inv))
		if at, ok := report.ParseTime(inv.CollectedAt); ok {
			day := at.UTC().Truncate(24 * time.Hour)
			add(WarnOldScan, today.Sub(day) > policy.DefaultMaxAdvisoryAge)
			add(WarnFuture, day.After(today))
		}
		add(WarnComposerSkipped, inv.Composer == nil && slices.ContainsFunc(inv.Checks, func(c model.Check) bool {
			return c.ID == model.CheckComposer && c.Status == model.CheckSkipped && !c.NoLockfile()
		}))
		add(WarnNoExploited, checked && inv.KnownExploited == nil)
		add(WarnOldExploited, inv.KnownExploited != nil && inv.KnownExploited.Stale)
		add(WarnSameName, given[givenName(s)] > 1)
	}
	return gaps
}

func incompleteChecks(b *Brief, sites []fleet.Site) []IncompleteCheck {
	out := []IncompleteCheck{}
	index := map[string]int{}
	for i, s := range sites {
		for _, c := range report.IncompleteChecks(s.Inv) {
			x := IncompleteCheck{Check: oneOf(c.ID, checkIDs), Status: oneOf(c.Status, checkStatuses), Reasons: []string{}}
			add := func(code string) {
				if code = oneOf(code, reasonCodes); !slices.Contains(x.Reasons, code) {
					x.Reasons = append(x.Reasons, code)
				}
			}
			if c.Reason != nil {
				add(*c.Reason)
			}
			for _, k := range c.Skipped {
				add(k.Reason)
			}
			key := x.Check + " " + x.Status + " " + strings.Join(x.Reasons, " ")
			at, ok := index[key]
			if !ok {
				at = len(out)
				index[key] = at
				out = append(out, x)
			}
			out[at].Sites = append(out[at].Sites, b.Sites[i].ID)
		}
	}
	slices.SortStableFunc(out, func(a, b IncompleteCheck) int {
		return cmp.Or(cmp.Compare(slices.Index(checkIDs, a.Check), slices.Index(checkIDs, b.Check)), cmp.Compare(len(b.Sites), len(a.Sites)),
			strings.Compare(a.Status, b.Status), slices.Compare(a.Reasons, b.Reasons))
	})
	return out
}

// group collects one finding over all sites.
type group struct {
	Finding
	rows      map[installedKey]int
	key       string
	reference string // the link as a template, "" when it has none
	covers    string
	source    string
	allListed bool // every site was compared with the list of exploited ones
}

// addFindings fills Findings and Data. It returns the sites with an open
// finding that minSeverity leaves out.
func (b *Brief) addFindings(sites []fleet.Site, minSeverity string) []string {
	var groups []*group
	// A brief row has only one severity and exploitation mark. Do not
	// apply one site's mark to every other site with the advisory.
	type variant struct {
		key, severity string
		exploited     bool
	}
	index := map[variant]*group{}
	variants := map[string]int{}
	for i, s := range sites {
		listed := s.Inv.KnownExploited != nil
		for _, entries := range report.NamesOf(s.Inv.Plugins).Groups(s.Inv.Findings) {
			f := entries.Counted(s.Inv.Findings)
			typ := oneOf(f.ComponentType, componentTypes)
			slug := safeSlug(typ, f.Slug)
			key := typ + "\x00" + slug + "\x00" + f.AdvisoryID
			if kind := entries.PluginKind(); kind != "" {
				key += "\x00" + kind
			}
			v := variant{key, oneOf(f.Severity, severities), f.KnownExploited != nil}
			g := index[v]
			if g == nil {
				variants[key]++
				g = &group{key: key, allListed: true, covers: coversOf(typ), source: oneOf(f.Source, sources), reference: linkTemplate(f.Reference, f.AdvisoryID)}
				g.ComponentType, g.Slug, g.AdvisoryID, g.Severity = typ, slug, safeAdvisoryID(f.AdvisoryID), model.SeverityUnknown
				index[v] = g
				groups = append(groups, g)
			}
			for _, j := range entries.Entries {
				g.add(s.Inv.Findings[j], b.Sites[i].ID, listed)
			}
		}
	}
	for v, g := range index {
		if variants[v.key] > 1 {
			g.key += fmt.Sprintf("\x00%s/%t", v.severity, v.exploited)
		}
	}
	setIDs(groups)

	var leftOut []string
	var shown []*group
	for _, g := range groups {
		switch {
		case g.Exploited == ExploitedYes:
		case g.allListed && g.CVE != nil:
			g.Exploited = ExploitedNotListed
		default:
			g.Exploited = ExploitedUnknown
		}
		if g.Exploited == ExploitedYes || minSeverity != fleet.MinExploited && model.SeverityRank(g.Severity) >= model.SeverityRank(minSeverity) {
			shown = append(shown, g)
			continue
		}
		if g.Severity == model.SeverityUnknown {
			continue
		}
		for _, id := range g.openSites() {
			b.Totals.LeftOut++
			if !slices.Contains(leftOut, id) {
				leftOut = append(leftOut, id)
			}
		}
	}
	slices.Sort(leftOut)
	slices.SortFunc(shown, compareGroups)
	b.Data = dataOf(sites, shown)
	for _, g := range shown {
		for i := range g.Installed {
			in := &g.Installed[i]
			if len(in.Spellings) > 0 {
				b.Version = Version11
				in.chooseSpelling(g.ComponentType)
			}
		}
		g.sortInstalled()
		b.Findings = append(b.Findings, g.Finding)
	}
	open, accepted := map[string]int{}, map[string]int{}
	for i := range b.Findings {
		f := &b.Findings[i]
		if f.Severity == model.SeverityUnknown {
			b.Version = Version11
			continue
		}
		for _, id := range f.allSites() {
			accepted[id]++
		}
		for _, id := range f.openSites() {
			accepted[id]--
			open[id]++
		}
	}
	for i := range b.Sites {
		if row := &b.Sites[i]; row.Checked != CheckedNo || len(sites[i].Inv.Findings) > 0 {
			n, m := open[row.ID], accepted[row.ID]
			row.Open, row.Accepted = &n, &m
		}
	}
	return leftOut
}

func coversOf(typ string) string {
	if typ == model.ComponentComposer {
		return model.CoversComposer
	}
	return model.CoversWordPress
}

func (g *group) add(f model.Finding, site string, listed bool) {
	if severity := oneOf(f.Severity, severities); model.SeverityRank(severity) > model.SeverityRank(g.Severity) {
		g.Severity, g.CVSS = severity, f.CVSS
	} else if g.CVSS == nil && severity == g.Severity {
		g.CVSS = f.CVSS
	}
	if f.CVE != nil {
		if cve, ok := safeCVE(*f.CVE); ok && g.CVE == nil {
			g.CVE = &cve
		}
	}
	for _, c := range f.OtherCVEs {
		if cve, ok := safeCVE(c); ok && !slices.Contains(g.OtherCVEs, cve) {
			g.OtherCVEs = append(g.OtherCVEs, cve)
		}
	}
	g.Malicious = g.Malicious || f.Malicious
	g.allListed = g.allListed && listed
	if e := f.KnownExploited; e != nil {
		g.Exploited = ExploitedYes
		if since := safeDay(e.DateAdded); g.ListedSince == "" || since != "" && since < g.ListedSince {
			g.ListedSince = since
		}
		g.Ransomware = g.Ransomware || e.Ransomware
	}

	in := Installed{Version: safeVersion(f.InstalledVersion), FixedVersion: safeVersionPtr(f.FixedVersion),
		BranchFix: f.FixedVersionBranchDependent, LowConfidence: f.Confidence == model.ConfidenceLow, Composer: f.ReportedByComposer(),
		Development: report.IsDevelopment(f), AcceptanceSuspended: f.SuspendedAcceptance != nil}
	if f.UpdateTo != nil {
		in.UpdateTo = safeVersion(*f.UpdateTo)
	}
	// Any text in place of a date still has to say that there is an acceptance.
	if f.Accepted != nil {
		in.AcceptedUntil = cmp.Or(safeDay(f.Accepted.Expires), "unknown")
	}
	if f.ExpiredAcceptance != nil {
		in.AcceptanceExpired = cmp.Or(safeDay(f.ExpiredAcceptance.Expires), "unknown")
	}
	if g.rows == nil {
		g.rows = map[installedKey]int{}
	}
	k := installedKey{in.spelling().key(g.ComponentType), in.BranchFix, in.LowConfidence, in.Composer,
		in.Development, in.AcceptanceSuspended, in.AcceptedUntil, in.AcceptanceExpired}
	if i, ok := g.rows[k]; ok {
		x := &g.Installed[i]
		x.addSpelling(in.spelling(), site)
		// All findings of a site arrive together, including duplicates.
		if x.Sites[len(x.Sites)-1] != site {
			x.Sites = append(x.Sites, site)
		}
		return
	}
	g.rows[k] = len(g.Installed)
	in.Sites = []string{site}
	g.Installed = append(g.Installed, in)
}

func (in Installed) spelling() Spelling {
	s := Spelling{Version: in.Version, UpdateTo: in.UpdateTo}
	if in.FixedVersion != nil {
		s.FixedVersion = *in.FixedVersion
	}
	return s
}

func (s Spelling) same(t Spelling) bool {
	return s.Version == t.Version && s.FixedVersion == t.FixedVersion && s.UpdateTo == t.UpdateTo
}

// addSpelling starts the list only on seeing a second spelling.
func (in *Installed) addSpelling(s Spelling, site string) {
	if len(in.Spellings) == 0 {
		first := in.spelling()
		if first.same(s) {
			return
		}
		first.Sites = slices.Clone(in.Sites)
		in.Spellings = []Spelling{first}
	}
	for i := range in.Spellings {
		p := &in.Spellings[i]
		if p.same(s) {
			if p.Sites[len(p.Sites)-1] != site {
				p.Sites = append(p.Sites, site)
			}
			return
		}
	}
	s.Sites = []string{site}
	in.Spellings = append(in.Spellings, s)
}

// chooseSpelling keeps the installed version, fix and update together
// as one site wrote them. The reader checks the first entry against the row.
func (in *Installed) chooseSpelling(typ string) {
	versions := fleet.Spellings{}
	for _, p := range in.Spellings {
		versions[p.Version] = append(versions[p.Version], p.Sites...)
	}
	main := versions.Main(typ)
	slices.SortFunc(in.Spellings, func(a, b Spelling) int {
		if a.Version != b.Version {
			if a.Version == main {
				return -1
			}
			if b.Version == main {
				return 1
			}
			return strings.Compare(a.Version, b.Version)
		}
		return cmp.Or(cmp.Compare(len(b.Sites), len(a.Sites)),
			fleet.SpellingOrder(typ, a.FixedVersion, b.FixedVersion),
			fleet.SpellingOrder(typ, a.UpdateTo, b.UpdateTo))
	})
	p := in.Spellings[0]
	in.Version, in.UpdateTo = p.Version, p.UpdateTo
	if in.FixedVersion != nil {
		in.FixedVersion = &p.FixedVersion
	}
}

// A row can share spellings only when its advice and status also agree.
type installedKey struct {
	versions                                      [3]advisory.VersionKey
	branch, low, composer, development, suspended bool
	accepted, expired                             string
}

func (s Spelling) key(typ string) [3]advisory.VersionKey {
	return [3]advisory.VersionKey{advisory.Key(typ, s.Version), advisory.Key(typ, s.FixedVersion), advisory.Key(typ, s.UpdateTo)}
}

// sortInstalled puts what is open first, then the version on most sites.
func (g *group) sortInstalled() {
	slices.SortStableFunc(g.Installed, func(a, b Installed) int {
		rank := func(x Installed) int {
			if x.AcceptedUntil != "" {
				return 1
			}
			return 0
		}
		if d := cmp.Or(cmp.Compare(rank(a), rank(b)), cmp.Compare(len(b.Sites), len(a.Sites))); d != 0 {
			return d
		}
		return fleet.VersionOrder(g.ComponentType, a.Version, b.Version)
	})
}

// openSites lists the sites where f is open, in order. A site with two versions
// of a component has it open when one of them is not accepted.
func (f *Finding) openSites() []string {
	var out []string
	for _, in := range f.Installed {
		if in.AcceptedUntil != "" {
			continue
		}
		out = append(out, in.Sites...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// allSites lists the sites that have f, accepted or not.
func (f *Finding) allSites() []string {
	var out []string
	for _, in := range f.Installed {
		out = append(out, in.Sites...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// compareGroups: open before accepted, what attackers use first, then the worst,
// then what is on most sites.
func compareGroups(a, b *group) int {
	first := func(is func(*group) bool) int {
		switch x, y := is(a), is(b); {
		case x == y:
			return 0
		case x:
			return -1
		}
		return 1
	}
	score := func(g *group) float64 {
		if g.CVSS == nil {
			return -1
		}
		return *g.CVSS
	}
	return cmp.Or(
		first(func(g *group) bool { return len(g.openSites()) > 0 }),
		first(func(g *group) bool { return g.Exploited == ExploitedYes || g.Malicious }),
		cmp.Compare(model.SeverityRank(b.Severity), model.SeverityRank(a.Severity)),
		cmp.Compare(score(b), score(a)),
		cmp.Compare(len(b.openSites()), len(a.openSites())),
		strings.Compare(a.key, b.key),
	)
}

// setIDs derives the IDs from the component and the advisory, so that a finding
// keeps its ID from brief to brief. They get longer where two would be the same.
func setIDs(groups []*group) {
	const short = 8
	sums, n := make([]string, len(groups)), map[string]int{}
	for i, g := range groups {
		sum := sha256.Sum256([]byte(g.key))
		sums[i] = hex.EncodeToString(sum[:])
		n[sums[i][:short]]++
	}
	for i, g := range groups {
		digits := short
		if n[sums[i][:short]] > 1 {
			digits = 2 * short
		}
		g.ID = "f-" + sums[i][:digits]
	}
}

// dataOf lists the vulnerability data behind the scans. One link template serves
// all findings of a kind: the one that most of them have.
func dataOf(sites []fleet.Site, groups []*group) []Data {
	out := []Data{}
	var seen map[int]bool
	add := func(covers, source, fetched string) {
		source, day := oneOf(source, sources), safeDate(fetched)
		i := slices.IndexFunc(out, func(d Data) bool { return d.Covers == covers && d.Source == source })
		if i < 0 {
			i = len(out)
			out = append(out, Data{Covers: covers, Source: source, Oldest: day, Newest: day})
		}
		if !seen[i] {
			out[i].Sites++
			seen[i] = true
		}
		out[i].Oldest, out[i].Newest = min(out[i].Oldest, day), max(out[i].Newest, day)
	}
	for _, s := range sites {
		seen = map[int]bool{}
		for _, d := range report.Datasets(s.Inv) {
			if !d.Composer {
				add(model.CoversWordPress, d.Source, d.FetchedAt)
			}
		}
		if m := s.Inv.ComposerAdvisories; m != nil && s.Inv.Composer != nil {
			add(model.CoversComposer, m.Source, m.FetchedAt)
		}
		if m := s.Inv.KnownExploited; m != nil {
			add(coversExploited, m.Source, m.FetchedAt)
		}
	}
	order := []string{model.CoversWordPress, model.CoversComposer, coversExploited}
	slices.SortFunc(out, func(a, b Data) int {
		return cmp.Or(cmp.Compare(slices.Index(order, a.Covers), slices.Index(order, b.Covers)), strings.Compare(a.Source, b.Source))
	})
	for _, covers := range order[:2] {
		type from struct{ template, source string }
		n, best := map[from]int{}, from{}
		for _, g := range groups {
			if k := (from{g.reference, g.source}); g.covers == covers && g.reference != "" {
				if n[k]++; n[k] > n[best] || n[k] == n[best] && k.template < best.template {
					best = k
				}
			}
		}
		for _, g := range groups {
			if g.covers == covers {
				g.LinkLeftOut = g.reference == "" || g.reference != best.template
			}
		}
		for i := range out {
			if best.template != "" && out[i].Covers == covers && out[i].Source == best.source {
				out[i].LinkTemplate = &best.template
			}
		}
	}
	return out
}

const coversExploited = "exploited"

// count adds up the totals from the lists.
func (b *Brief) count() Totals {
	t := Totals{Sites: len(b.Sites), Findings: len(b.Findings)}
	for _, s := range b.Sites {
		switch s.Checked {
		case CheckedYes:
			t.SitesChecked++
		case CheckedPartly:
			t.SitesPartlyChecked++
		default:
			t.SitesNotChecked++
		}
		if s.Open != nil && *s.Open > 0 {
			t.SitesWithOpen++
		}
	}
	for i := range b.Findings {
		f := &b.Findings[i]
		open := len(f.openSites())
		// Released 1.0 briefs included notices in the open counts.
		if b.Version != Version && f.Severity == model.SeverityUnknown {
			t.Findings--
			t.Notices += len(f.allSites())
			t.OpenBySeverity.Unknown += open
			continue
		}
		t.Open += open
		t.Accepted += len(f.allSites()) - open
		if f.Exploited == ExploitedYes {
			t.KnownExploited += open
		}
		switch f.Severity {
		case model.SeverityCritical:
			t.OpenBySeverity.Critical += open
		case model.SeverityHigh:
			t.OpenBySeverity.High += open
		case model.SeverityMedium:
			t.OpenBySeverity.Medium += open
		case model.SeverityLow:
			t.OpenBySeverity.Low += open
		default:
			t.OpenBySeverity.Unknown += open
		}
	}
	return t
}
