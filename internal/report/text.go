package report

import (
	"fmt"
	"strings"
	"time"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/model"
	tf "github.com/fleetrune/fleetrune/internal/report/textfmt"
)

// maxListedUndetermined caps the "could not be checked" list in prose.
const maxListedUndetermined = 20

// maxListedComposer is the largest Composer list shown in human formats.
const maxListedComposer = 30

type textReport struct {
	inv   *model.Inventory
	width int
	color bool
	b     strings.Builder

	allFindings bool
	updates     []advisory.UpdateTarget
}

func renderText(inv *model.Inventory, opts Options) string {
	r := &textReport{inv: inv, width: opts.EffectiveWidth(), color: opts.Color, allFindings: opts.AllFindings, updates: opts.Updates}
	r.header()
	r.vulnerabilities()
	r.accepted()
	r.plugins()
	r.themes()
	r.composer()
	r.footer()
	return r.b.String()
}

func (r *textReport) paint(s string, st tf.Style) string { return tf.Paint(s, st, r.color) }

// para writes wrapped prose. Text is sanitized by Wrap.
func (r *textReport) para(text, first, rest string, st tf.Style) {
	for _, l := range tf.Wrap(text, r.width, first, rest) {
		ind := l[:len(l)-len(strings.TrimLeft(l, " "))]
		r.b.WriteString(ind + r.paint(strings.TrimLeft(l, " "), st) + "\n")
	}
}

func (r *textReport) heading(s string) {
	r.b.WriteString("\n" + r.paint(s, tf.Bold) + "\n")
}

func (r *textReport) header() {
	inv := r.inv
	title := "FleetRune report"
	if inv.Label != nil {
		title += ": " + tf.Sanitize(*inv.Label)
	}
	r.b.WriteString(r.paint(tf.Truncate(title, r.width), tf.Bold) + "\n")

	wp := "WordPress version unknown"
	if inv.WordPress.Version != nil {
		wp = "WordPress " + *inv.WordPress.Version
	}
	r.para(wp+" · "+inv.WordPress.Layout+" layout · scanned "+FormatTime(inv.CollectedAt)+" · FleetRune "+inv.ScannerVersion, "", "", tf.Plain)

	incomplete := IncompleteChecks(inv)
	if len(incomplete) == 0 {
		r.b.WriteString("Status: complete\n")
	} else {
		r.b.WriteString("\n")
		msg := fmt.Sprintf("PARTIAL SCAN: %s incomplete. Results below may be missing items; do not treat them as complete.",
			plural(len(incomplete), "check is", "checks are"))
		r.para(msg, "! ", "  ", tf.BoldYellow)
		for _, c := range incomplete {
			r.para(fmt.Sprintf("%s (%s): %s", CheckName(c.ID), c.Status, ReasonText(deref(c.Reason))), "  - ", "    ", tf.Plain)
			if sk := SkippedText(c); sk != "" {
				r.para(sk, "    ", "    ", tf.Yellow)
			}
		}
	}
	// Skipped optional checks, except the advisory check, which the
	// vulnerability section explains.
	for _, c := range inv.Checks {
		if c.Status == model.CheckSkipped && c.ID != model.CheckAdvisories && c.ID != model.CheckComposer {
			r.para(fmt.Sprintf("%s skipped: %s", CheckName(c.ID), checkHint(c)), "  ", "  ", tf.Dim)
		}
	}
}

func (r *textReport) vulnerabilities() {
	inv := r.inv
	r.heading("VULNERABILITIES")
	if inv.Advisories == nil {
		msg := textNoDataset
		if c := findCheck(inv, model.CheckAdvisories); c != nil && c.Reason != nil && *c.Reason != model.ReasonNoDataset {
			msg = "Vulnerability check not run. " + ReasonText(*c.Reason)
		}
		r.para(msg, "  ", "  ", tf.Plain)
		return
	}
	all := SortFindingsDisplay(inv.Findings)
	fs, accepted := SplitAccepted(all)
	if len(all) == 0 {
		r.para(textNoFindings, "  ", "  ", tf.Plain)
	} else {
		rated, info := SplitInformational(fs)
		style := SeverityStyle(CountFindings(rated).Worst())
		if len(rated) == 0 {
			style = tf.Plain
		}
		r.para(Headline(all)+".", "  ", "  ", style)
		if len(rated) == 0 {
			r.para(noneOpenText(accepted), "  ", "  ", tf.Plain)
		}
		dups := duplicateSlugs(inv.Plugins)
		r.expired(WithExpired(fs), dups)
		if len(rated) > 0 {
			r.updateTable(componentUpdates(fs, r.updates), dups)
		}
		r.findings(fs, dups)
		if hasLowConfidence(fs) || len(info) > 0 {
			r.b.WriteString("\n")
		}
		if hasLowConfidence(fs) {
			r.para("* "+textLowConfidence, "  ", "    ", tf.Plain)
		}
		if len(info) > 0 {
			r.para(textInformational, "  ", "  ", tf.Plain)
		}
	}

	a := inv.Advisories
	if n := len(a.Undetermined); n > 0 {
		names := make([]string, 0, min(n, maxListedUndetermined))
		for i, u := range displayUndetermined(a.Undetermined) {
			if i == maxListedUndetermined {
				break
			}
			names = append(names, ComponentLabel(u.ComponentType, u.Slug))
		}
		list := strings.Join(names, ", ")
		if n > maxListedUndetermined {
			list += " and " + FormatInt(n-maxListedUndetermined) + " more (see --format=json)"
		}
		r.b.WriteString("\n")
		msg := fmt.Sprintf("Could not be checked (%s): %s. Their installed versions are unknown or could not be compared, so they were not found safe; check them by hand.", FormatInt(n), list)
		if n == 1 {
			msg = fmt.Sprintf("Could not be checked: %s. Its installed version is unknown or could not be compared, so it was not found safe; check it by hand.", list)
		}
		r.para(msg, "  ", "  ", tf.Plain)
	}
	r.b.WriteString("\n")
	r.para(datasetLine(inv), "  ", "  ", tf.Dim)
	if IsStale(inv) {
		r.para(StaleText(inv), "  ! ", "    ", tf.Yellow)
	}
}

// expired lists every acceptance that ran out, also those of findings the
// details below leave out.
func (r *textReport) expired(fs []model.Finding, dups map[string]bool) {
	if len(fs) == 0 {
		return
	}
	r.b.WriteString("\n")
	r.para(expiredText(len(fs))+":", "  ! ", "    ", tf.Yellow)
	for _, f := range fs {
		r.para(fmt.Sprintf("%s, advisory %s: expired on %s", componentName(f.ComponentType, f.Slug, f.EntryID, dups), f.AdvisoryID, f.ExpiredAcceptance.Expires),
			"    - ", "      ", tf.Plain)
	}
}

// accepted lists the accepted findings, worst first and never shortened.
func (r *textReport) accepted() {
	_, fs := SplitAccepted(SortFindingsDisplay(r.inv.Findings))
	if len(fs) == 0 {
		return
	}
	r.heading(fmt.Sprintf("ACCEPTED VULNERABILITIES (%s)", FormatInt(len(fs))))
	r.para(textAccepted, "  ", "  ", tf.Plain)
	dups := duplicateSlugs(r.inv.Plugins)
	for _, f := range fs {
		r.b.WriteString("\n")
		r.finding(f, dups)
	}
	if hasLowConfidence(fs) {
		r.b.WriteString("\n")
		r.para("* "+textLowConfidence, "  ", "    ", tf.Plain)
	}
}

// updateTable writes the action table: what to update, to which version.
func (r *textReport) updateTable(us []componentUpdate, dups map[string]bool) {
	r.b.WriteString("\n")
	t := tf.Table{Indent: 2, Columns: []tf.Column{
		{Header: "COMPONENT", Max: 60, Min: 14, Keep: true},
		{Header: "INSTALLED", Max: 20, Keep: true},
		{Header: "CRIT", Align: tf.Right},
		{Header: "HIGH", Align: tf.Right},
		{Header: "MED", Align: tf.Right},
		{Header: "LOW", Align: tf.Right},
		{Header: "NO FIX", Align: tf.Right},
		{Header: "UPDATE TO", Max: 30, Min: 9, Keep: true},
	}}
	count := func(n int, s tf.Style) tf.Cell {
		if n == 0 {
			s = tf.Dim
		}
		return tf.S(FormatInt(n), s)
	}
	for _, u := range us {
		to := tf.C(u.to())
		if u.target == "" {
			to.Style = tf.Dim
		}
		t.Add(tf.C(componentName(u.typ, u.slug, u.entry, dups)), tf.C(u.installed),
			count(u.counts.Critical, SeverityStyle(model.SeverityCritical)), count(u.counts.High, SeverityStyle(model.SeverityHigh)),
			count(u.counts.Medium, SeverityStyle(model.SeverityMedium)), count(u.counts.Low, SeverityStyle(model.SeverityLow)),
			count(u.unfixed, tf.Plain), to)
	}
	t.Render(&r.b, r.width, r.color)
	r.b.WriteString("\n")
	r.para(updateNote(us), "  ", "  ", tf.Plain)
}

// findings writes the details, worst first. Without AllFindings each
// component gets its worst few, then a line counting what is left out.
func (r *textReport) findings(fs []model.Finding, dups map[string]bool) {
	hidden := map[string]*SeverityCounts{}
	shown := map[string]int{}
	if !r.allFindings {
		for _, f := range fs {
			k := componentKey(f.ComponentType, f.Slug, f.EntryID)
			if shown[k]++; shown[k] > maxShownPerComponent {
				if hidden[k] == nil {
					hidden[k] = &SeverityCounts{}
				}
				hidden[k].Add(f.Severity)
			}
		}
		clear(shown)
	}
	for _, f := range fs {
		k := componentKey(f.ComponentType, f.Slug, f.EntryID)
		shown[k]++
		if hidden[k] != nil && shown[k] > maxShownPerComponent {
			continue
		}
		r.b.WriteString("\n")
		r.finding(f, dups)
		if hidden[k] != nil && shown[k] == maxShownPerComponent {
			r.b.WriteString("\n")
			r.para(hiddenText(componentName(f.ComponentType, f.Slug, f.EntryID, dups), *hidden[k]), findingIndent, findingIndent, tf.Plain)
		}
	}
}

// componentName is how the vulnerability section names a component: the
// entry file is added where one folder holds several plugins.
func componentName(typ, slug string, entry *string, dups map[string]bool) string {
	switch {
	case typ == model.ComponentCore:
		return "WordPress core"
	case entry != nil && dups[slug]:
		return slug + " (" + typ + ", " + *entry + ")"
	}
	return slug + " (" + typ + ")"
}

// findingIndent lines up the continuation lines of a finding block.
const findingIndent = "                " // 2 + the widest label ("informational") + 1

// finding writes one finding as a block: severity, component, installed and
// fixed version on the first line, then the title (wrapped, never cut) and
// the advisory reference (never wrapped, so it can be copied). A table cut
// titles and URLs to nothing useful at common terminal widths.
func (r *textReport) finding(f model.Finding, dups map[string]bool) {
	sev := severityLabel(f.Severity)
	if f.Confidence == model.ConfidenceLow {
		sev += "*"
	}
	comp := componentName(f.ComponentType, f.Slug, f.EntryID, dups)
	fix := r.paint("no fix listed", tf.Dim)
	if f.FixedVersion != nil {
		fix = "fixed in " + tf.Sanitize(*f.FixedVersion)
	}
	head := strings.Repeat(" ", max(1, len(findingIndent)-2-len(sev))) + tf.Sanitize(comp) + " " + tf.Sanitize(f.InstalledVersion) + " · "
	note := ""
	if f.FixedVersion != nil && f.FixedVersionBranchDependent {
		note = BranchFixNote
		if tf.Width("  "+sev+head+"fixed in "+*f.FixedVersion+" "+note) <= r.width {
			fix, note = fix+" "+note, ""
		}
	}
	r.b.WriteString("  " + r.paint(sev, SeverityStyle(f.Severity)) + head + fix + "\n")
	if note != "" {
		r.para(note, findingIndent, findingIndent, tf.Plain)
	}
	if title := ShortTitle(tf.Sanitize(f.Title)); title != "" {
		r.para(title, findingIndent, findingIndent, tf.Plain)
	}
	ref := tf.Sanitize(f.Reference)
	label := tf.Sanitize(AdvisoryLabel(f))
	switch {
	case ref == "":
		r.b.WriteString(findingIndent + label + "\n")
	case f.CVE == nil && strings.Contains(ref, f.AdvisoryID):
		r.b.WriteString(findingIndent + ref + "\n")
	case tf.Width(findingIndent+label+"  "+ref) <= r.width:
		r.b.WriteString(findingIndent + label + "  " + ref + "\n")
	default:
		// A URL is never wrapped or cut, so it stays usable when copied; only
		// a URL alone on its line may run past the width.
		r.b.WriteString(findingIndent + label + "\n" + findingIndent + ref + "\n")
	}
	if id := AdvisoryIDNote(f); id != "" {
		r.para("advisory ID: "+id, findingIndent, findingIndent, tf.Plain)
	}
	if a := f.Accepted; a != nil {
		r.para("accepted until "+a.Expires+": "+a.Reason, findingIndent, findingIndent, tf.Plain)
	}
	if a := f.ExpiredAcceptance; a != nil {
		r.para("acceptance expired on "+a.Expires+"; its reason was: "+a.Reason, findingIndent, findingIndent, tf.Yellow)
	}
}

// datasetLine describes the advisory dataset: source, records, fetch time and
// its age at scan time (not at render time, so reports are reproducible).
func datasetLine(inv *model.Inventory) string {
	a := inv.Advisories
	s := fmt.Sprintf("Advisory data: %s, %s, fetched %s", a.Source, plural(a.Records, "record", "records"), FormatTime(a.FetchedAt))
	if ft, ok := ParseTime(a.FetchedAt); ok {
		if st, ok := ParseTime(inv.CollectedAt); ok {
			switch {
			case DatasetAhead(inv):
				s += " (more than 24 hours after this scan's time)"
			case ft.After(st.Add(time.Minute)):
				// A clock behind the fetcher's; say so rather than print
				// a meaningless age.
				s += " (after this scan's time: check the clocks)"
			default:
				s += " (" + Age(ft, st) + " before this scan)"
			}
		}
	}
	if a.FeedUpdatedAt != nil {
		s += ", feed updated " + FormatTime(*a.FeedUpdatedAt)
	}
	return s + "."
}

// skipped writes a section's note about refused entries, if any.
func (r *textReport) skipped(check string) {
	if c := findCheck(r.inv, check); c != nil {
		if sk := SkippedText(*c); sk != "" {
			r.para(sk, "  ! ", "    ", tf.Yellow)
		}
	}
}

func (r *textReport) sectionTitle(name string, n int, check string) string {
	s := fmt.Sprintf("%s (%s)", name, FormatInt(n))
	if c := findCheck(r.inv, check); c != nil && (c.Status == model.CheckPartial || c.Status == model.CheckFailed) {
		s += " " + r.paint("may be incomplete", tf.Yellow)
	}
	return s
}

// unavailable explains a nil component list.
func (r *textReport) unavailable(check string) {
	msg := "Not available."
	if c := findCheck(r.inv, check); c != nil && c.Reason != nil {
		msg = "Not available. " + checkHint(*c)
	}
	r.para(msg, "  ", "  ", tf.Yellow)
}

func (r *textReport) plugins() {
	inv := r.inv
	if inv.Plugins == nil {
		r.heading("PLUGINS")
		r.unavailable(model.CheckPlugins)
		return
	}
	r.heading(r.sectionTitle("PLUGINS", len(inv.Plugins), model.CheckPlugins))
	r.skipped(model.CheckPlugins)
	if len(inv.Plugins) == 0 {
		r.para("No plugins found.", "  ", "  ", tf.Plain)
		return
	}
	// One column names the plugin: the slug, or the entry file where a
	// directory holds several plugins. A separate entry column left too
	// little room for the notes at common widths.
	dups := duplicateSlugs(inv.Plugins)
	t := tf.Table{Indent: 2, Columns: []tf.Column{
		{Header: "PLUGIN", Max: 60, Min: 16, Keep: true},
		{Header: "VERSION", Max: 20, Keep: true},
		{Header: "REQUIRES", OmitEmpty: true, Max: 24},
		{Header: "NOTES", OmitEmpty: true, Flex: true, Min: 16},
	}}
	for _, p := range displayPlugins(inv.Plugins) {
		name := p.Slug
		if dups[p.Slug] {
			name = p.EntryID
		}
		var notes []string
		if p.Kind == model.PluginMustUse {
			notes = append(notes, "must-use")
		}
		if p.OriginHint == model.OriginCustomUpdateSource {
			notes = append(notes, "custom update source")
		}
		fs := pluginFindings(inv.Findings, p)
		noteStyle := tf.Plain
		if v := vulnNote(fs); v != "" {
			notes = append([]string{v}, notes...)
			noteStyle = SeverityStyle(CountFindings(fs).Worst())
		}
		t.Add(tf.C(name), r.versionCell(p.Version), tf.C(requiresText(p.RequiresPHP, p.RequiresWordPress)),
			tf.S(strings.Join(notes, "; "), noteStyle))
	}
	t.Render(&r.b, r.width, r.color)
}

func (r *textReport) versionCell(v *string) tf.Cell {
	if v == nil {
		return tf.S("unknown", tf.Dim)
	}
	return tf.C(*v)
}

func (r *textReport) themes() {
	inv := r.inv
	if inv.Themes == nil {
		r.heading("THEMES")
		r.unavailable(model.CheckThemes)
		return
	}
	r.heading(r.sectionTitle("THEMES", len(inv.Themes), model.CheckThemes))
	r.skipped(model.CheckThemes)
	if len(inv.Themes) == 0 {
		r.para("No themes found.", "  ", "  ", tf.Plain)
		return
	}
	t := tf.Table{Indent: 2, Columns: []tf.Column{
		{Header: "THEME", Max: 50, Min: 16, Keep: true},
		{Header: "VERSION", Max: 20, Keep: true},
		{Header: "PARENT", OmitEmpty: true, Max: 40, Keep: true},
		{Header: "REQUIRES", OmitEmpty: true, Max: 24},
		{Header: "NOTES", OmitEmpty: true, Flex: true, Min: 16},
	}}
	for _, th := range displayThemes(inv.Themes) {
		fs := themeFindings(inv.Findings, th.Slug)
		t.Add(tf.C(th.Slug), r.versionCell(th.Version), tf.C(deref(th.Parent)),
			tf.C(requiresText(th.RequiresPHP, th.RequiresWordPress)),
			tf.S(vulnNote(fs), SeverityStyle(CountFindings(fs).Worst())))
	}
	t.Render(&r.b, r.width, r.color)
}

func composerCounts(ps []model.ComposerPackage) (runtime, dev int) {
	for _, p := range ps {
		if p.Group == model.ComposerDevelopment {
			dev++
		} else {
			runtime++
		}
	}
	return runtime, dev
}

func (r *textReport) composer() {
	inv := r.inv
	if inv.Composer == nil {
		r.heading("COMPOSER")
		c := findCheck(inv, model.CheckComposer)
		switch {
		case c != nil && c.Status == model.CheckSkipped:
			r.para(checkHint(*c), "  ", "  ", tf.Dim)
		default:
			r.unavailable(model.CheckComposer)
			r.skipped(model.CheckComposer)
		}
		return
	}
	rt, dev := composerCounts(inv.Composer)
	r.heading(r.sectionTitle("COMPOSER", len(inv.Composer), model.CheckComposer))
	if len(inv.Composer) == 0 {
		r.para("No Composer packages found.", "  ", "  ", tf.Plain)
		return
	}
	r.para(fmt.Sprintf("%s runtime, %s development. Composer packages are listed but not checked for vulnerabilities in this version.", FormatInt(rt), FormatInt(dev)), "  ", "  ", tf.Dim)
	if len(inv.Composer) > maxListedComposer {
		r.para(fmt.Sprintf("%s packages; use --format=json for the full list.", FormatInt(len(inv.Composer))), "  ", "  ", tf.Plain)
		return
	}
	t := tf.Table{Indent: 2, Columns: []tf.Column{
		{Header: "PACKAGE", Max: 60, Min: 16, Keep: true},
		{Header: "VERSION", Max: 30, Keep: true},
		{Header: "GROUP"},
	}}
	for _, p := range displayComposer(inv.Composer) {
		t.Add(tf.C(p.Name), tf.C(p.Version), tf.C(p.Group))
	}
	t.Render(&r.b, r.width, r.color)
}

func (r *textReport) footer() {
	r.heading("NOT COVERED BY THIS REPORT")
	for _, l := range textLimits {
		r.para(l, "  - ", "    ", tf.Plain)
	}
	if a := r.inv.Advisories; a != nil && a.Attribution != "" {
		r.b.WriteString("\n")
		r.para("Attribution required by the advisory data source: "+a.Attribution, "", "  ", tf.Dim)
	}
}
