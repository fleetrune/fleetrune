package fleet

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
	tf "github.com/fleetrune/fleetrune/internal/report/textfmt"
)

// ClientHeader supplies display text only. It never selects sites.
type ClientHeader struct {
	Client, Agency string
	NotScanned     []string
}

type clientReport struct {
	strings.Builder
	credits []string
	links   []string
	linkIDs map[string]int
}

func (h ClientHeader) start(title string) *clientReport {
	r := new(clientReport)
	r.WriteString("# " + title)
	if h.Client != "" {
		r.WriteString(" for " + md(h.Client))
	}
	r.WriteString("\n")
	if h.Agency != "" {
		r.WriteString("\nPrepared by " + md(h.Agency) + "\n")
	}
	return r
}

func (r *clientReport) finish() []byte {
	if len(r.credits) > 0 || len(r.links) > 0 {
		r.WriteString("\n## Sources and licences\n")
		for _, credit := range r.credits {
			r.WriteString("\n_" + md(credit) + "_\n")
		}
	}
	if len(r.links) > 0 {
		r.WriteString("\n")
		for i, url := range r.links {
			fmt.Fprintf(r, "[notice-%d]: <%s>\n", i+1, url)
		}
	}
	return []byte(r.String())
}

// Report describes a single saved site with acceptances as of the caller's day.
func (h ClientHeader) Report(s Site) []byte {
	return h.Reports([]Site{s})
}

func repositoriesOnly(sites []Site) bool {
	return len(sites) > 0 && !slices.ContainsFunc(sites, func(s Site) bool { return s.Inv == nil || !s.Inv.WordPress.Component })
}

// Reports shares one heading and one set of credits across the client's sites.
func (h ClientHeader) Reports(sites []Site) []byte {
	title := "Website maintenance report"
	if repositoriesOnly(sites) {
		title = "Component repository report"
	}
	r := h.start(title)
	h.summary(r, sites, nil)
	for _, s := range clientSites(sites) {
		r.site(SiteDiff{Site: s.Name, after: s.Inv})
	}
	return r.finish()
}

// Monthly uses the same evidence for fixes as fleet diff. The two scans
// keep the decisions in effect on their respective dates.
func (h ClientHeader) Monthly(d FleetDiff) ([]byte, error) {
	r := h.start("Monthly maintenance report")
	h.summary(r, nil, d.Sites)
	for _, s := range displayOrder(d).(FleetDiff).Sites {
		switch {
		case slices.Contains(s.Problems, ProblemDuplicateLabel):
			return nil, errors.New("the client report needs a unique label for each site")
		case slices.Contains(s.Problems, ProblemOldScanNewer):
			return nil, errors.New("the client report needs the earlier scan first")
		case s.before != nil && s.after != nil && deref(s.before.Label) != deref(s.after.Label):
			return nil, errors.New("the client report needs matching site labels")
		}
		r.site(s)
	}
	return r.finish(), nil
}

// summary counts only confirmed changes. A single scan, or a comparison
// of one collection against two datasets, says nothing about work done.
func (h ClientHeader) summary(r *clientReport, sites []Site, changes []SiteDiff) {
	var open, fixed, made int
	var findings, releases, compared, comparedFixes, partial, stale bool
	var coverage report.ReleaseCoverage
	var date string
	oldest := func(stamp string) {
		if stamp != "" {
			day := report.FormatDate(stamp)
			if date == "" || day < date {
				date = day
			}
		}
	}
	add := func(inv *model.Inventory) {
		if inv == nil {
			partial = true
			return
		}
		partial = partial || inv.Status == model.StatusPartial || !checked(inv) || hasMissing(inv) || len(report.CoverageGaps(inv)) > 0
		stale = stale || report.IsStale(inv)
		if x := inv.KnownExploited; x != nil {
			oldest(x.ReleasedAt)
			oldest(x.FetchedAt)
			stale = stale || x.Stale
		}
		if checked(inv) {
			findings = true
			fs, _ := report.CountedFindings(inv)
			rated, _ := report.SplitInformational(fs)
			open += len(rated)
		}
		for _, a := range report.Datasets(inv) {
			if a.Attribution != "" {
				r.credits = addTexts(r.credits, []string{a.Attribution})
			}
			oldest(a.FetchedAt)
			if a.FeedUpdatedAt != nil {
				oldest(*a.FeedUpdatedAt)
			}
		}
		if m := inv.ReleaseData; m != nil {
			releases = true
			coverage.Add(inv)
			oldest(m.GeneratedAt)
			stale = stale || m.Stale
		}
	}
	for _, s := range sites {
		add(s.Inv)
	}
	earlier := map[string]bool{}
	for _, s := range changes {
		add(s.after)
		if s.after == nil {
			earlier[s.Site] = true
		}
		if s.before == nil || s.after == nil || s.SameCollection {
			continue
		}
		compared = true
		if s.State == StateCompared {
			comparedFixes = true
			fs, _ := report.SplitInformational(report.NamesIn(s.before).Distinct(s.Resolved))
			fixed += len(fs)
		}
		if s.Core != nil && s.Core.Direction == "upgrade" {
			made++
		}
		plugins := map[report.ComponentKey]bool{}
		for _, c := range s.Updated {
			if c.Direction == "upgrade" {
				if c.plugin != nil {
					plugins[report.PluginKey(c.plugin)] = true
				} else {
					made++
				}
			}
		}
		made += len(plugins)
	}
	available, _ := coverage.UpdateCounts()
	status := "No open findings or updates were found in the checks made."
	switch {
	case len(h.NotScanned) > 0:
		status = "Some sites were not scanned."
	case stale:
		status = "Some of the data may be out of date."
	case partial:
		status = "The scan could not finish every check."
	case open > 0:
		status = "Open findings need attention."
	case available > 0:
		status = "Software updates are available."
	case !releases:
		status = "No open findings were found in the software checked."
	}
	repositories := repositoriesOnly(sites)
	var counts []string
	if comparedFixes {
		counts = append(counts, report.FormatInt(fixed)+" fixed")
	}
	if findings {
		counts = append(counts, report.FormatInt(open)+" open")
	} else {
		counts = append(counts, "Open findings are unknown")
	}
	if compared {
		counts = append(counts, plural(made, "update made", "updates made"))
	} else if !repositories {
		counts = append(counts, "Fixes and updates made need two scans to compare")
	}
	if releases {
		counts = append(counts, plural(available, "update available", "updates available"))
	} else if !repositories {
		counts = append(counts, "Updates available are unknown")
	}
	fmt.Fprintf(r, "\n%s\n\n%s. Data date (oldest): %s.\n", status, strings.Join(counts, ". "), cmp.Or(date, "unknown"))
	for _, label := range h.NotScanned {
		if !earlier[label] {
			fmt.Fprintf(r, "\n- %s: not scanned.\n", md(label))
		}
	}
}

func (r *clientReport) site(s SiteDiff) {
	r.WriteString("\n## " + md(s.Site) + "\n\n")
	inv := s.after
	if inv == nil {
		if s.BeforeAt != nil {
			fmt.Fprintf(r, "Earlier scan on %s.\n\n", report.FormatTime(*s.BeforeAt))
		}
		r.WriteString("This site was not scanned. There is no later scan for this site. Its current findings and updates are unknown.\n")
		return
	}
	if s.before != nil {
		r.dates("Earlier", s.before)
	} else if s.State == StateNewSite {
		r.WriteString("There is no earlier scan to compare.\n\n")
	}
	r.dates("Latest", inv)
	if s.before != nil {
		r.changes(s)
	}
	r.WriteString("### What was checked\n\n" + clientCoverage(inv) + "\n")
	if inv.WordPress.Component {
		kind := report.Subject(inv)
		fmt.Fprintf(r, "\nThe scan covered one %s repository. This is not proof the %s is secure.\n", kind, kind)
		if inv.WordPress.SlugSource == model.SlugFolder {
			r.WriteString("\nThe name used to match vulnerabilities is a guess from the folder name. Check it by hand.\n")
		}
	}
	if c := inv.PluginCoverage; c != nil && len(c.Plugins)+len(c.Themes) > 0 {
		var missing []string
		if n := len(c.Plugins); n > 0 {
			missing = append(missing, plural(n, "plugin", "plugins"))
		}
		if n := len(c.Themes); n > 0 {
			missing = append(missing, plural(n, "theme", "themes"))
		}
		fmt.Fprintf(r, "\nThe vulnerability list had no records for %s. They may still have vulnerabilities.\n", strings.Join(missing, " and "))
	}
	if c := inv.CoreChecksums; c != nil {
		fmt.Fprintf(r, "\nOf %d WordPress files, %d were compared, %d differed and %d were missing.\n", c.Files, c.Compared, c.Different, c.Missing)
	}
	if checked(inv) {
		r.manualChecks(inv)
		open, accepted := report.SplitAccepted(inv.Findings)
		r.findings("Open findings", inv, open, "No open findings in the software checked.")
		r.findings("Accepted findings", inv, accepted, "No accepted findings were recorded in this scan.")
	} else {
		r.WriteString("\nThe scan could not establish which vulnerabilities are open or accepted.\n")
	}
	if !inv.WordPress.Component {
		r.updates(inv, false)
	}
}

func (r *clientReport) manualChecks(inv *model.Inventory) {
	names := report.NamesIn(inv)
	count := 0
	reviewed := map[string]int{}
	for _, d := range report.Datasets(inv) {
		for _, c := range names.ManualChecks(d.Undetermined, "", "") {
			if c.CheckedByHand {
				reviewed[c.Until]++
			} else {
				count++
			}
		}
	}
	for _, until := range slices.Sorted(maps.Keys(reviewed)) {
		fmt.Fprintf(r, "\n%s %s.\n", plural(reviewed[until], "item", "items"), report.ReviewText(until))
	}
	if count > 0 {
		fmt.Fprintf(r, "\n%s to check by hand.\n", plural(count, "item", "items"))
	}
}

func clientCoverage(inv *model.Inventory) string {
	if !checked(inv) {
		return "This scan has no results for known vulnerabilities."
	}
	var areas, gaps []string
	if inv.Advisories != nil {
		for _, part := range []struct {
			name      string
			available bool
		}{{"WordPress", inv.WordPress.Version != nil}, {"plugins", inv.Plugins != nil}, {"themes", inv.Themes != nil}} {
			if inv.WordPress.Component && !part.available {
				continue
			}
			if part.available {
				areas = append(areas, part.name)
			} else {
				gaps = append(gaps, part.name+" could not be checked")
			}
		}
	} else if inv.WordPress.Component {
		gaps = append(gaps, "the "+report.Subject(inv)+" was outside the check")
	} else {
		gaps = append(gaps, "WordPress, plugins and themes were outside the check")
	}
	if inv.ComposerAdvisories != nil && inv.Composer != nil {
		areas = append(areas, "additional software packages")
	}
	if len(areas) == 0 {
		return "The scan could not check any software for known vulnerabilities."
	}
	what := areas[0]
	if n := len(areas) - 1; n > 0 {
		what = strings.Join(areas[:n], ", ") + " and " + areas[n]
	}
	s := "The scan compared versions of " + what + " with lists of known vulnerabilities"
	unknown := 0
	for x := range inv.Installations() {
		if x.Version == nil {
			unknown++
		}
	}
	if unknown > 0 {
		gaps = append(gaps, plural(unknown, "version was unknown", "versions were unknown"))
	}
	if ComposerUnchecked(inv) {
		gaps = append(gaps, "Additional software packages were outside the check")
	}
	if inv.Status == model.StatusPartial || hasMissing(inv) || report.MissedCore(inv) != "" || len(report.CoverageGaps(inv)) > 0 {
		gaps = append(gaps, "some findings may be missing")
	}
	if len(gaps) > 0 {
		s += ", but " + strings.Join(gaps, " and ")
	}
	return s + "."
}

func (r *clientReport) dates(when string, inv *model.Inventory) {
	fmt.Fprintf(r, "%s scan on %s.\n\n", when, report.FormatTime(inv.CollectedAt))
	if inv.Rematched {
		fmt.Fprintf(r, "The same list of software was checked again on %s.\n\n", report.FormatTime(inv.MatchedAt))
	}
	data := report.Datasets(inv)
	for _, a := range data {
		name := "WordPress"
		if a.Composer {
			name = "Additional software"
		}
		fmt.Fprintf(r, "- %s vulnerability data from %s", name, report.FormatTime(a.FetchedAt))
		if a.FeedUpdatedAt != nil {
			r.WriteString(", updated " + report.FormatTime(*a.FeedUpdatedAt))
		}
		if a.Stale || len(data) == 1 && report.IsStale(inv) {
			r.WriteString(". This list may be out of date")
		}
		r.WriteString(".\n")
		if a.Attribution != "" {
			r.credits = addTexts(r.credits, []string{a.Attribution})
		}
	}
	if x := inv.KnownExploited; x != nil {
		r.WriteString("- List of vulnerabilities used in attacks, published " + report.FormatTime(x.ReleasedAt))
		if x.Stale {
			r.WriteString(" (may be out of date)")
		}
		r.WriteString(".\n")
	}
	if len(data) > 0 || inv.KnownExploited != nil {
		r.WriteString("\n")
	}
}

// A client sees the component, without its entry paths. Keep different
// version pairs together on the same row, in the order they were seen.
type clientTable struct {
	headers []string
	rows    []clientRow
	plugins map[report.ComponentKey]int
}

type clientRow struct {
	label   string
	seen    map[string]bool
	columns [][]string
}

// Only component labels use these descriptions. Leave titles, reasons
// and the required attribution as supplied.
var clientKinds = strings.NewReplacer(
	"(must-use plugin", "(always-on plugin",
	"(composer, development)", "(development package)",
	"(composer)", "(software package)",
	"WordPress core", "WordPress",
)

func (t *clientTable) add(p *model.Plugin, label string, cells ...string) {
	i := len(t.rows)
	if p != nil {
		if t.plugins == nil {
			t.plugins = map[report.ComponentKey]int{}
		}
		k := report.PluginKey(p)
		if j, ok := t.plugins[k]; ok {
			i = j
		} else {
			t.plugins[k] = i
			label = report.PluginLabel(*p)
		}
	}
	if i == len(t.rows) {
		t.rows = append(t.rows, clientRow{label: md(clientKinds.Replace(label))})
	}
	t.rows[i].add(cells...)
}

func (row *clientRow) add(cells ...string) {
	if row.seen == nil {
		row.seen = map[string]bool{}
		row.columns = make([][]string, len(cells))
	}
	key := strings.Join(cells, "\x00")
	if row.seen[key] {
		return
	}
	row.seen[key] = true
	for j, v := range cells {
		row.columns[j] = append(row.columns[j], v)
	}
}

func (row *clientRow) cells() []string {
	cells := []string{row.label}
	for _, column := range row.columns {
		// Keep differing values aligned. A common value needs no repetition.
		if !slices.ContainsFunc(column, func(s string) bool { return s != column[0] }) {
			column = column[:1]
		}
		cells = append(cells, strings.Join(column, "<br>"))
	}
	return cells
}

func (t *clientTable) render(b *strings.Builder) {
	table := tf.MarkdownTable{Headers: t.headers}
	for _, row := range t.rows {
		table.Add(row.cells()...)
	}
	table.Render(b)
}

func (r *clientReport) changes(s SiteDiff) {
	r.WriteString("### Updates made\n\n")
	if s.SameCollection {
		r.WriteString("Both checks used the same list of installed software. They cannot show updates or fixes on the site.\n\n")
	} else {
		rows := clientTable{headers: []string{"Software", "From", "To", "Change"}}
		changes := slices.Clone(s.Updated)
		sortChanges(changes, tf.NaturalCompare)
		if s.Core != nil {
			changes = append([]Change{*s.Core}, changes...)
		}
		for _, c := range changes {
			kind := cmp.Or(c.Direction, "could not compare versions")
			rows.add(c.plugin, mdChangeLabel(c), md(cmp.Or(deref(c.Old), "unknown")), md(cmp.Or(deref(c.New), "unknown")), kind)
		}
		for _, c := range s.Added {
			rows.add(c.plugin, mdChangeLabel(c), "", md(cmp.Or(deref(c.New), "unknown")), "added")
		}
		for _, c := range s.Removed {
			rows.add(c.plugin, mdChangeLabel(c), md(cmp.Or(deref(c.Old), "unknown")), "", "removed")
		}
		if len(changes)+len(s.Added)+len(s.Removed) == 0 {
			r.WriteString("No changes were confirmed in the software compared.\n")
		} else {
			rows.render(&r.Builder)
		}
		r.WriteString("\n")
	}
	if s.before.Status == model.StatusPartial || s.after.Status == model.StatusPartial || len(s.NotSeen)+len(s.NotKnown) > 0 {
		r.WriteString("At least one scan could not finish every check. Some changes may be missing.\n\n")
	}
	if s.DifferentData {
		r.WriteString("The lists of known vulnerabilities changed between checks. This can change the findings even when the software stays the same.\n\n")
	}
	if s.State != StateCompared {
		r.WriteString("The two scans could not be compared for fixes.\n\n")
		return
	}
	if s.before.Advisories == nil || s.after.Advisories == nil {
		r.WriteString("Only additional software packages could be compared for fixes.\n")
	} else if (s.before.ComposerAdvisories == nil) != (s.after.ComposerAdvisories == nil) {
		r.WriteString("The scans could not confirm fixes for additional software packages.\n")
	}
	r.findings("Fixed findings", s.before, s.Resolved, "No fixes were confirmed.")
	if len(s.NoLongerInData) > 0 {
		r.findings("Missing from the later list of vulnerabilities, with no confirmed fix", s.before, s.NoLongerInData, "")
	}
	if len(s.Unconfirmed) > 0 {
		r.findings("Earlier findings that could not be checked again", s.before, s.Unconfirmed, "")
	}
	r.WriteString("\n")
}

func (r *clientReport) findings(title string, inv *model.Inventory, fs []model.Finding, empty string) {
	if !strings.HasSuffix(r.String(), "\n\n") {
		r.WriteString("\n")
	}
	r.WriteString("### " + title + "\n\n")
	if len(fs) == 0 {
		r.WriteString(empty + "\n")
		return
	}
	t := tf.MarkdownTable{
		Headers:   []string{"Software", "Version", "Severity", "Finding", "Accepted through (UTC)", "Reason"},
		OmitEmpty: []bool{false, false, false, false, true, true},
	}
	names := report.NamesIn(inv)
	data := report.Datasets(inv)
	fs = report.SortFindingsDisplay(fs)
	for _, g := range names.Groups(fs) {
		row := clientRow{label: md(clientKinds.Replace(names.GroupLabel(g, fs[g.Entries[0]])))}
		for _, i := range g.Entries {
			row.add(r.clientFinding(fs[i], data)...)
		}
		t.Add(row.cells()...)
	}
	t.Render(&r.Builder)
}

// Keep addresses that name a source with the credits. A reference link
// keeps the title clickable without putting the source in the table.
func (r *clientReport) notice(label, url string, data []report.Dataset) string {
	if !tf.ValidMarkdownURL(url) {
		return md(label)
	}
	lower := strings.ToLower(url)
	for _, d := range data {
		if d.Source == "" || !strings.Contains(lower, strings.ToLower(d.Source)) {
			continue
		}
		if r.linkIDs == nil {
			r.linkIDs = map[string]int{}
		}
		if r.linkIDs[url] == 0 {
			r.links = append(r.links, url)
			r.linkIDs[url] = len(r.links)
		}
		return fmt.Sprintf("[%s][notice-%d]", md(label), r.linkIDs[url])
	}
	return tf.MarkdownLink(label, url)
}

func (r *clientReport) clientFinding(f model.Finding, data []report.Dataset) []string {
	label := strings.TrimSpace(f.Title)
	if label == "" || label == f.AdvisoryID || label == deref(f.CVE) {
		label = "advisory"
	}
	title := r.notice(label, f.Reference, data)
	if f.KnownExploited != nil {
		title += " (known to be used in attacks)"
	}
	if f.Confidence == model.ConfidenceLow {
		title += " (The match is uncertain. Your agency will check whether it applies.)"
	}
	if f.Malicious {
		title += " (malicious package)"
	}
	if f.ExpiredAcceptance != nil {
		title += " (acceptance expired " + md(f.ExpiredAcceptance.Expires) + ")"
	}
	if f.SuspendedAcceptance != nil {
		title += " (acceptance suspended because of known attacks)"
	}
	until, reason := "", ""
	if f.Accepted != nil {
		until, reason = md(f.Accepted.Expires), md(report.ReasonOf(f.Accepted))
	}
	return []string{md(f.InstalledVersion), md(report.SeverityLabel(f.Severity)), title, until, reason}
}

// Updates lists releases site by site so a private copy and a public
// plugin with the same name never share a version.
func (h ClientHeader) Updates(sites []Site, all bool) []byte {
	title := "Website updates"
	if repositoriesOnly(sites) {
		title = "Component repositories"
	}
	r := h.start(title)
	h.summary(r, sites, nil)
	for _, s := range clientSites(sites) {
		r.WriteString("\n## " + md(s.Name) + "\n\nScanned on " + report.FormatTime(s.Inv.CollectedAt) + ".\n")
		if s.Inv.WordPress.Component {
			r.WriteString("\nRepository scans do not compare public releases.\n")
		} else {
			r.updates(s.Inv, all)
		}
	}
	return r.finish()
}

func clientSites(sites []Site) []Site {
	sites = slices.Clone(sites)
	slices.SortStableFunc(sites, func(a, b Site) int { return tf.NaturalCompare(a.Name, b.Name) })
	return sites
}

func (r *clientReport) updates(inv *model.Inventory, all bool) {
	r.WriteString("\n### Updates available\n\n")
	m := inv.ReleaseData
	if m == nil {
		r.WriteString("This scan did not compare installed versions with public releases.\n")
		return
	}
	fmt.Fprintf(r, "Public releases as of %s.\n\n", report.FormatTime(m.GeneratedAt))
	if m.Stale {
		r.WriteString("The release list was out of date at the time of the scan. Newer versions may be missing.\n\n")
	}
	if inv.Status == model.StatusPartial {
		r.WriteString("The scan was incomplete. Some software may be missing.\n\n")
	}
	unknown := map[report.ComponentKey]bool{}
	other, updates := 0, 0
	for x := range inv.Installations() {
		switch x.Release.State {
		case model.ReleaseAvailable:
			updates++
		case model.ReleaseNotListed, model.ReleaseOwnSource, model.ReleaseUnknown, model.ReleaseNotComparable:
			if x.Plugin != nil {
				unknown[report.PluginKey(x.Plugin)] = true
			} else {
				other++
			}
		}
	}
	if n := len(unknown) + other; n > 0 {
		fmt.Fprintf(r, "The scan could not tell whether %s needed an update.\n\n", plural(n, "item", "items"))
	}
	if updates == 0 {
		r.WriteString("No newer releases were found among the versions compared.\n")
	}
	if updates == 0 && !all {
		return
	}
	t := clientTable{headers: []string{"Software", "Installed", "Public release"}}
	names := report.NamesIn(inv)
	for x := range inv.Installations() {
		v := x.Release
		if !all && v.State != model.ReleaseAvailable {
			continue
		}
		var label string
		if x.Plugin == nil {
			label = names.Finding(model.Finding{ComponentType: x.Type, Slug: x.Slug, InstalledVersion: deref(x.Version)})
		}
		latest := deref(v.Latest)
		switch v.State {
		case model.ReleaseNotListed:
			latest = "Missing from the public directory"
		case model.ReleaseOwnSource:
			latest = "Public release unknown"
		case model.ReleaseNotComparable:
			latest += " (versions could not be compared)"
		case model.ReleaseAvailable:
			if v.RequiresWP != nil {
				latest += ", needs WordPress " + *v.RequiresWP
			}
			if v.RequiresPHP != nil {
				latest += ", needs PHP " + *v.RequiresPHP
			}
		}
		if v.Note != nil {
			latest += " (several files may describe the same plugin)"
		}
		if x.Type == model.ComponentCore && inv.WordPress.Release.BranchLatest != nil {
			latest += " (latest in the installed series is " + *inv.WordPress.Release.BranchLatest + ")"
		}
		t.add(x.Plugin, label, md(cmp.Or(deref(x.Version), "unknown")), md(latest))
	}
	t.render(&r.Builder)
}
