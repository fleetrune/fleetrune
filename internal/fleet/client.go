package fleet

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
	tf "github.com/fleetrune/fleetrune/internal/report/textfmt"
)

// ClientHeader supplies display text only. It never selects sites.
type ClientHeader struct {
	Client, Agency string
}

type clientReport struct {
	strings.Builder
	credits []string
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
	if len(r.credits) > 0 {
		r.WriteString("\n## Sources and licences\n")
		for _, credit := range r.credits {
			r.WriteString("\n_" + md(credit) + "_\n")
		}
	}
	return []byte(r.String())
}

// Report describes a single saved site with acceptances as of the caller's day.
func (h ClientHeader) Report(s Site) []byte {
	return h.Reports([]Site{s})
}

// Reports shares one heading and one set of credits across the client's sites.
func (h ClientHeader) Reports(sites []Site) []byte {
	r := h.start("Website maintenance report")
	for _, s := range clientSites(sites) {
		r.site(SiteDiff{Site: s.Name, after: s.Inv})
	}
	return r.finish()
}

// Monthly uses the same evidence for fixes as fleet diff. The two scans
// keep the decisions in effect on their respective dates.
func (h ClientHeader) Monthly(d FleetDiff) ([]byte, error) {
	r := h.start("Monthly maintenance report")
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

func (r *clientReport) site(s SiteDiff) {
	r.WriteString("\n## " + md(s.Site) + "\n\n")
	inv := s.after
	if inv == nil {
		if s.BeforeAt != nil {
			fmt.Fprintf(r, "Earlier scan on %s.\n\n", report.FormatTime(*s.BeforeAt))
		}
		r.WriteString("There is no later scan for this site. Its current findings and updates are unknown.\n")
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
	r.updates(inv, false)
}

func (r *clientReport) manualChecks(inv *model.Inventory) {
	names := report.NamesIn(inv)
	t := tf.MarkdownTable{
		Headers:   []string{"Software", "Advisory", "Severity"},
		OmitEmpty: []bool{false, true, true},
	}
	hasChecks := false
	for _, d := range report.Datasets(inv) {
		for _, c := range names.ManualChecks(d.Undetermined, "", "") {
			hasChecks = true
			t.Add(md(c.Name), md(c.ID), md(c.Severity))
		}
	}
	if hasChecks {
		r.WriteString("\n### Check by hand\n\nThe scan could not confirm whether these vulnerabilities affect the installed software.\n\n")
		t.Render(&r.Builder)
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
			if part.available {
				areas = append(areas, part.name)
			} else {
				gaps = append(gaps, part.name+" could not be checked")
			}
		}
	} else {
		gaps = append(gaps, "WordPress, plugins and themes were outside the check")
	}
	if inv.ComposerAdvisories != nil && inv.Composer != nil {
		areas = append(areas, "software packages managed by Composer")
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
		gaps = append(gaps, "Composer packages were outside the check")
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
	if note := report.ActivationList(inv); note != "" {
		fmt.Fprintf(r, "%s\n\n", md(note))
	}
	if inv.Rematched {
		fmt.Fprintf(r, "The same list of software was checked again on %s.\n\n", report.FormatTime(inv.MatchedAt))
	}
	data := report.Datasets(inv)
	for _, a := range data {
		name := "WordPress"
		if a.Composer {
			name = "Composer"
		}
		fmt.Fprintf(r, "- %s vulnerabilities from %s (%s records), downloaded %s", name, md(a.Source), report.FormatInt(a.Records), report.FormatTime(a.FetchedAt))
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
		t.rows = append(t.rows, clientRow{label: md(label)})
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
		r.WriteString("Only software packages managed by Composer could be compared for fixes.\n")
	} else if (s.before.ComposerAdvisories == nil) != (s.after.ComposerAdvisories == nil) {
		r.WriteString("The scans could not confirm fixes for software packages managed by Composer.\n")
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
		Headers:   []string{"Software", "Version", "Severity", "Finding", "Reference", "Accepted through (UTC)", "Reason"},
		OmitEmpty: []bool{false, false, false, false, false, true, true},
	}
	names := report.NamesIn(inv)
	fs = report.SortFindingsDisplay(fs)
	for _, g := range names.Groups(fs) {
		row := clientRow{label: md(names.GroupLabel(g, fs[g.Entries[0]]))}
		for _, i := range g.Entries {
			row.add(clientFinding(fs[i])...)
		}
		t.Add(row.cells()...)
	}
	t.Render(&r.Builder)
}

func clientFinding(f model.Finding) []string {
	ref := tf.MarkdownLink(report.AdvisoryLabel(f), f.Reference)
	if id := report.AdvisoryIDNote(f); id != "" {
		ref += " (" + md(id) + ")"
	}
	title := md(f.Title)
	if f.KnownExploited != nil {
		title += " (known to be used in attacks)"
	}
	if f.Confidence == model.ConfidenceLow {
		title += " (the software may only share a name)"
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
	return []string{md(f.InstalledVersion), md(report.SeverityLabel(f.Severity)), title, ref, until, reason}
}

// Updates lists releases site by site so a private copy and a public
// plugin with the same name never share a version.
func (h ClientHeader) Updates(sites []Site, all bool) []byte {
	r := h.start("Website updates")
	for _, s := range clientSites(sites) {
		r.WriteString("\n## " + md(s.Name) + "\n\nScanned on " + report.FormatTime(s.Inv.CollectedAt) + ".\n")
		if note := report.ActivationList(s.Inv); note != "" {
			fmt.Fprintf(r, "\n%s\n", md(note))
		}
		r.updates(s.Inv, all)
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
		fmt.Fprintf(r, "The scan could not tell whether %s needed an update. Check with the publisher.\n\n", plural(n, "item", "items"))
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
			latest = "Check with the publisher"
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
