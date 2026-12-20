package report

import (
	"fmt"
	"slices"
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
	dirs        RefreshDirs
}

func renderText(inv *model.Inventory, opts Options) string {
	r := &textReport{inv: inv, width: opts.EffectiveWidth(), color: opts.Color, allFindings: opts.AllFindings, updates: opts.updates(inv), dirs: opts.RefreshDirs}
	r.header(opts.AsOf)
	if lines := opts.coverageLines(inv); len(lines) > 0 {
		r.heading("COVERAGE")
		for _, line := range lines {
			r.para(line, "  ", "    ", tf.Plain)
		}
	}
	if showChecksums(inv) {
		r.heading("CORE FILES")
		for _, line := range checksumLines(inv) {
			r.para(line, "  ", "    ", tf.Plain)
		}
	}
	r.vulnerabilities()
	r.accepted()
	if inv.ReleaseData != nil {
		r.heading("UPDATES")
		if inv.ReleaseData.Stale {
			r.para(textReleaseStale+r.dirs.Fetch("releases"), "  ! ", "    ", tf.Yellow)
		}
		for _, line := range releaseLines(inv) {
			r.para(line, "  ", "    ", tf.Plain)
		}
	}
	r.plugins()
	r.themes()
	r.composer()
	r.footer(opts.Credits(inv))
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

func (r *textReport) header(asOf time.Time) {
	inv := r.inv
	title := "FleetRune report"
	if inv.Label != nil {
		title += ": " + tf.Sanitize(*inv.Label)
	}
	r.b.WriteString(r.paint(tf.Truncate(title, r.width), tf.Bold) + "\n")
	if inv.Client != "" {
		r.para("Client ID: "+inv.Client, "", "", tf.Plain)
	}

	wp := "WordPress version unknown"
	if inv.WordPress.Version != nil {
		wp = "WordPress " + *inv.WordPress.Version
	}
	when := "scanned " + FormatTime(inv.CollectedAt)
	build := "FleetRune " + inv.ScannerVersion
	if inv.Rematched {
		for _, line := range comparisonLines(inv, asOf) {
			r.para(line, "", "", tf.Plain)
		}
		if inv.CollectionStale {
			r.para(CollectionWarning(inv), "! ", "  ", tf.BoldYellow)
		}
		when = "rematched " + FormatTime(inv.MatchedAt)
		build = comparisonBuilds(inv)
	}
	if inv.WordPress.Component {
		wp = "Component repository"
	} else {
		wp += " · " + inv.WordPress.Layout + " layout"
	}
	r.para(wp+" · "+when+" · "+build, "", "", tf.Plain)

	incomplete := IncompleteChecks(inv)
	if len(incomplete) == 0 {
		r.para("Status: complete"+StaleStatus(inv), "", "  ", tf.Plain)
	} else {
		r.b.WriteString("\n")
		what := "SCAN"
		if inv.Rematched {
			what = "COMPARISON"
		}
		msg := fmt.Sprintf("PARTIAL %s: %s. Results below may be missing items; do not treat them as complete.", what+StaleStatus(inv),
			incompleteText(incomplete))
		r.para(msg, "! ", "  ", tf.BoldYellow)
		for _, c := range incomplete {
			r.para(fmt.Sprintf("%s (%s): %s", CheckName(c.ID), c.Status, CheckExplanation(inv, c)), "  - ", "    ", tf.Plain)
			if sk := SkippedText(c); sk != "" {
				r.para(sk, "    ", "    ", tf.Yellow)
			}
		}
	}
	if inv.WordPress.Component {
		return // core and the other type do not apply
	}
	// Skipped optional checks, except the advisory check, which the
	// vulnerability section explains.
	for _, c := range inv.Checks {
		if c.Status == model.CheckSkipped && c.ID != model.CheckAdvisories && c.ID != model.CheckComposer && c.ID != model.CheckCoreChecksums {
			r.para(fmt.Sprintf("%s skipped: %s", CheckName(c.ID), checkHint(c)), "  ", "  ", tf.Dim)
		}
	}
}

func (r *textReport) vulnerabilities() {
	inv := r.inv
	r.heading("VULNERABILITIES")
	if inv.Findings == nil {
		r.para(noFindingsReason(inv), "  ", "  ", tf.Plain)
		return
	}
	if inv.Advisories == nil {
		r.para(composerOnlyText(inv)+" See: fleetrune help advisories", "  ! ", "    ", tf.Yellow)
		r.b.WriteString("\n")
	}
	if s := missedCoreText(inv); s != "" {
		r.para(s, "  ! ", "    ", tf.Yellow)
		r.b.WriteString("\n")
	}
	names := NamesIn(inv)
	all := SortFindingsDisplay(inv.Findings)
	fs, accepted := SplitAccepted(all)
	rated, info := SplitInformational(fs)
	work, manual := siteWork(inv, names, fs, r.updates)
	if len(all) == 0 {
		r.para(noneOpenText(inv, nil), "  ", "  ", tf.Plain)
	} else {
		style := SeverityStyle(CountFindings(rated).Worst())
		if len(rated) == 0 {
			style = tf.Plain
		}
		r.para(names.Headline(all)+".", "  ", "  ", style)
		if len(rated) == 0 {
			r.para(noneOpenText(inv, accepted), "  ", "  ", tf.Plain)
		}
		if inv.KnownExploited != nil {
			r.b.WriteString("\n")
			if s, attention := exploitedText(names.Distinct(fs), names.Distinct(accepted)); attention {
				r.para(s, "  ! ", "    ", tf.BoldRed)
			} else {
				r.para(s, "  ", "  ", tf.Plain)
			}
		}
		r.counted(WithSuspended(fs), names, suspendedText, "accepted until ", func(f model.Finding) *model.Acceptance { return f.SuspendedAcceptance })
		r.counted(WithExpired(fs), names, expiredText, "expired on ", func(f model.Finding) *model.Acceptance { return f.ExpiredAcceptance })
	}
	if s := manual.Text(); s != "" {
		r.para(s, "  ", "  ", tf.Yellow)
	}
	if lines := work.Lines(); len(lines) > 0 {
		r.b.WriteString("\n  Work list\n")
		for _, line := range lines {
			r.para(line, "  - ", "    ", tf.Plain)
		}
	}
	if len(rated) > 0 {
		fs = names.rows(fs)
		r.updateTable(componentUpdates(fs, inv.Extended(), r.updates), names)
	}
	if len(all) > 0 {
		r.findings(fs, names)
		note := lowConfidenceNote(fs)
		if note != "" || len(info) > 0 {
			r.b.WriteString("\n")
		}
		if note != "" {
			r.para("* "+note, "  ", "    ", tf.Plain)
		}
		if len(info) > 0 {
			r.para(informationalText(inv), "  ", "  ", tf.Plain)
		}
		if slices.ContainsFunc(fs, IsDevelopment) {
			r.b.WriteString("\n")
			r.para(textDevelopment, "  ", "  ", tf.Plain)
		}
	}

	for _, a := range Datasets(inv) {
		pending := pendingChecks(a.Undetermined)
		n := len(pending)
		if n == 0 {
			continue
		}
		labels := make([]string, 0, min(n, maxListedUndetermined))
		for i, u := range displayUndetermined(pending) {
			if i == maxListedUndetermined {
				break
			}
			labels = append(labels, names.undeterminedLabel(u))
		}
		list := strings.Join(labels, ", ")
		if n > maxListedUndetermined {
			list += " and " + FormatInt(n-maxListedUndetermined) + " more (see --format=json)"
		}
		r.b.WriteString("\n")
		head := "Could not be checked"
		if len(inv.AdditionalAdvisories) > 0 {
			head += " against " + a.Source
		}
		if n > 1 {
			head += " (" + FormatInt(n) + ")"
		}
		r.para(head+": "+list+". "+undeterminedText(inv, a.Composer, n), "  ", "  ", tf.Plain)
		for _, line := range uncheckedLines(names, pending) {
			r.para(line, "  - ", "    ", tf.Plain)
		}
	}
	r.b.WriteString("\n")
	for _, d := range Datasets(inv) {
		r.para(datasetLine(inv, d), "  ", "  ", tf.Dim)
	}
	if inv.KnownExploited != nil {
		r.para(exploitedLine(inv), "  ", "  ", tf.Dim)
	}
	r.para(fileDateNote, "  ", "  ", tf.Dim)
	for _, d := range StaleDatasets(inv) {
		r.para(r.dirs.StaleText(inv, d), "  ! ", "    ", tf.Yellow)
	}
	if s := r.dirs.ExploitedStaleText(inv); s != "" {
		r.para(s, "  ! ", "    ", tf.Yellow)
	}
}

// undeterminedText says why n components could not be compared, and what that
// means.
func undeterminedText(inv *model.Inventory, composer bool, n int) string {
	if inv.WordPress.Component && !composer {
		return "The version is unknown or could not be compared. Check it by hand."
	}
	why := pick(n == 1, "Its installed version is unknown or could not be compared, so it was not found safe", "Their installed versions are unknown or could not be compared, so they were not found safe")
	if composer {
		why = pick(n == 1, "It is locked to a branch such as dev-main, or its advisory", "They are locked to a branch such as dev-main, or their advisories") +
			" could not be read completely, so " + pick(n == 1, "it was", "they were") + " not found safe"
	}
	return why + "; check " + pick(n == 1, "it", "them") + " by hand."
}

// counted lists every finding that counts although the accepted file has an
// entry for it, also those the details below leave out.
func (r *textReport) counted(fs []model.Finding, names ComponentNames, head func(int) string, when string, acc func(model.Finding) *model.Acceptance) {
	if len(fs) == 0 {
		return
	}
	r.b.WriteString("\n")
	fs = names.rows(fs)
	r.para(head(len(names.Distinct(fs)))+":", "  ! ", "    ", tf.Yellow)
	for _, f := range fs {
		r.para(fmt.Sprintf("%s, advisory %s: %s", names.Finding(f), f.AdvisoryID, when+acc(f).Expires),
			"    - ", "      ", tf.Plain)
	}
}

// accepted lists the accepted findings, worst first and never shortened.
func (r *textReport) accepted() {
	_, fs := SplitAccepted(SortFindingsDisplay(r.inv.Findings))
	if len(fs) == 0 {
		return
	}
	names := NamesIn(r.inv)
	fs = names.rows(fs)
	r.heading(fmt.Sprintf("ACCEPTED FINDINGS (%s)", FormatInt(len(names.Distinct(fs)))))
	r.para(pick(r.inv.WordPress.Component, "These findings were reviewed and accepted. They do not trigger --fail-on.", textAccepted), "  ", "  ", tf.Plain)
	for _, f := range fs {
		r.b.WriteString("\n")
		r.finding(f, names)
	}
	if note := lowConfidenceNote(fs); note != "" {
		r.b.WriteString("\n")
		r.para("* "+note, "  ", "    ", tf.Plain)
	}
}

// updateTable writes the action table: what to update, to which version.
func (r *textReport) updateTable(us []componentUpdate, names ComponentNames) {
	r.b.WriteString("\n")
	t := tf.Table{Indent: 2, Columns: []tf.Column{
		{Header: "COMPONENT", Max: 60, Min: 14, Keep: true},
		{Header: pick(r.inv.WordPress.Component, "VERSION", "INSTALLED"), Max: 20, Keep: true},
		{Header: "EXPLOITED", Align: tf.Right, OmitEmpty: true, Min: 9},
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
		if u.malicious {
			to.Style = tf.BoldRed
		} else if u.target == "" {
			to.Style = tf.Dim
		}
		name := names.update(u)
		exploited := tf.C("")
		if u.exploited > 0 {
			exploited = tf.S(FormatInt(u.exploited), tf.BoldRed)
		}
		t.Add(tf.C(name), tf.C(u.installed), exploited,
			count(u.counts.Critical, SeverityStyle(model.SeverityCritical)), count(u.counts.High, SeverityStyle(model.SeverityHigh)),
			count(u.counts.Medium, SeverityStyle(model.SeverityMedium)), count(u.counts.Low, SeverityStyle(model.SeverityLow)),
			count(u.unfixed, tf.Plain), to)
	}
	t.Render(&r.b, r.width, r.color)
	r.b.WriteString("\n")
	r.para(updateNote(us), "  ", "  ", tf.Plain)
}

// findings writes the details, worst first. Without AllFindings each
// component gets its worst few and every one known to be exploited, then a
// line counting what is left out.
func (r *textReport) findings(fs []model.Finding, names ComponentNames) {
	hidden := map[string]*SeverityCounts{}
	shown := map[string]int{}
	last := map[string]int{}
	hide := make([]bool, len(fs))
	for i, f := range fs {
		k := componentKey(f.ComponentType, f.Slug, f.EntryID, f.InstalledVersion)
		if shown[k]++; r.allFindings || shown[k] <= maxShownPerComponent || f.KnownExploited != nil {
			last[k] = i
			continue
		}
		hide[i] = true
		if hidden[k] == nil {
			hidden[k] = &SeverityCounts{}
		}
		hidden[k].Add(f.Severity)
	}
	for i, f := range fs {
		if hide[i] {
			continue
		}
		r.b.WriteString("\n")
		r.finding(f, names)
		if k := componentKey(f.ComponentType, f.Slug, f.EntryID, f.InstalledVersion); hidden[k] != nil && last[k] == i {
			r.b.WriteString("\n")
			r.para(hiddenText(names.Finding(f), *hidden[k]), findingIndent, findingIndent, tf.Plain)
		}
	}
}

func developmentName(slug string) string { return slug + " (composer, development)" }

// findingIndent lines up the continuation lines of a finding block.
const findingIndent = "                " // 2 + the widest label ("informational") + 1

// finding writes one finding as a block: severity, component, installed and
// fixed version on the first line, then the title (wrapped, never cut) and
// the advisory reference (never wrapped, so it can be copied). A table cut
// titles and URLs to nothing useful at common terminal widths.
func (r *textReport) finding(f model.Finding, names ComponentNames) {
	sev := severityLabel(f.Severity)
	if f.Confidence == model.ConfidenceLow {
		sev += "*"
	}
	comp := names.Finding(f)
	fix := r.paint("no fix listed", tf.Dim)
	if f.Malicious {
		fix = r.paint(MaliciousAdvice, tf.BoldRed)
	} else if f.FixedVersion != nil {
		fix = "fixed in " + tf.Sanitize(*f.FixedVersion)
	}
	head := strings.Repeat(" ", max(1, len(findingIndent)-2-len(sev))) + tf.Sanitize(comp) + " " + tf.Sanitize(f.InstalledVersion) + " · "
	note := ""
	if f.FixedVersion != nil && f.FixedVersionBranchDependent && !f.Malicious {
		note = BranchFixNote
		if tf.Width("  "+sev+head+"fixed in "+*f.FixedVersion+" "+note) <= r.width {
			fix, note = fix+" "+note, ""
		}
	}
	r.b.WriteString("  " + r.paint(sev, SeverityStyle(f.Severity)) + head + fix + "\n")
	if note != "" {
		r.para(note, findingIndent, findingIndent, tf.Plain)
	}
	if s := ExploitedText(f); s != "" {
		r.para(strings.ToUpper(s[:1])+s[1:], findingIndent, findingIndent, tf.BoldRed)
	}
	if title := ShortTitle(tf.Sanitize(f.Title)); title != "" {
		r.para(title, findingIndent, findingIndent, tf.Plain)
	}
	if len(r.inv.AdditionalAdvisories) > 0 {
		r.para("Source: "+f.Source, findingIndent, findingIndent, tf.Plain)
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
	for _, s := range RelatedText(f) {
		r.para(s, findingIndent, findingIndent, tf.Plain)
	}
	if a := f.Accepted; a != nil {
		r.para("accepted until "+a.Expires+": "+ReasonOf(a), findingIndent, findingIndent, tf.Plain)
	}
	if a := f.SuspendedAcceptance; a != nil {
		r.para("accepted until "+a.Expires+", but that does not cover a known exploited vulnerability; its reason was: "+ReasonOf(a), findingIndent, findingIndent, tf.Yellow)
	}
	if a := f.ExpiredAcceptance; a != nil {
		r.para("acceptance expired on "+a.Expires+"; its reason was: "+ReasonOf(a), findingIndent, findingIndent, tf.Yellow)
	}
}

const fileDateNote = "For data converted without --fetched-at, the fetch time is the modification time (file date)."

// datasetLine describes an advisory dataset: source, records, fetch time and
// its age at scan time (not at render time, so reports are reproducible).
func datasetLine(inv *model.Inventory, a Dataset) string {
	s := fmt.Sprintf("%s: %s, %s, fetched %s", tf.Capitalize(a.Name()), a.Source, plural(a.Records, "record", "records"), FormatTime(a.FetchedAt))
	if ft, ok := ParseTime(a.FetchedAt); ok {
		if st, ok := ParseTime(inv.ComparisonTime()); ok {
			switch {
			case DatasetAhead(inv, a):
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
	return comparisonWording(inv, s) + "."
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
// MovedContentHint says where to look when a standard layout has neither
// plugins nor themes where WordPress keeps them by default: wp-config.php can
// move wp-content. FleetRune never reads wp-config.php, so it cannot know.
// "" when that is not the case.
func MovedContentHint(inv *model.Inventory) string {
	notFound := func(id string) bool {
		c := findCheck(inv, id)
		return c != nil && c.Status == model.CheckFailed && c.Reason != nil && *c.Reason == model.ReasonNotFound
	}
	if inv.WordPress.Layout != model.LayoutStandard || !notFound(model.CheckPlugins) || !notFound(model.CheckThemes) {
		return ""
	}
	return "wp-content was not found next to wp-includes. If wp-config.php moves it (WP_CONTENT_DIR), scan again with --content-dir=PATH, the directory that holds plugins/ and themes/, relative to the scan directory. FleetRune does not read wp-config.php."
}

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
		if inv.WordPress.Component {
			return
		}
		r.heading("PLUGINS")
		r.unavailable(model.CheckPlugins)
		if s := MovedContentHint(inv); s != "" {
			r.para(s, "  ", "  ", tf.Plain)
		}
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
		if p.Active != nil {
			notes = append(notes, activation(p.Active))
		}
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
		if inv.WordPress.Component {
			return
		}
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
		t.Add(tf.C(withActivation(th.Slug, th.Active)), r.versionCell(th.Version), tf.C(deref(th.Parent)),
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

// groupsText counts the Composer packages by group, or says that the
// development packages were left out.
func groupsText(inv *model.Inventory) string {
	rt, dev := composerCounts(inv.Composer)
	if inv.ComposerDevelopmentLeftOut {
		return FormatInt(rt) + " runtime; " + leftOutText(inv)
	}
	return fmt.Sprintf("%s runtime, %s development.", FormatInt(rt), FormatInt(dev))
}

// leftOutText says that the development packages were left out, if they were.
func leftOutText(inv *model.Inventory) string {
	if inv.ComposerDevelopmentLeftOut {
		return "development packages left out (--no-composer-dev)."
	}
	return ""
}

func (r *textReport) composer() {
	inv := r.inv
	if inv.Composer == nil {
		r.heading("COMPOSER")
		c := findCheck(inv, model.CheckComposer)
		switch {
		case c != nil && c.Status == model.CheckSkipped:
			r.para(pick(inv.WordPress.Component, "The repository has no composer.lock. The Composer check was optional.", checkHint(*c)), "  ", "  ", tf.Dim)
		default:
			r.unavailable(model.CheckComposer)
			r.skipped(model.CheckComposer)
		}
		if s := missingSoftware(inv); s != "" {
			r.para(s, "  ", "  ", tf.Plain)
		}
		return
	}
	r.heading(r.sectionTitle("COMPOSER", len(inv.Composer), model.CheckComposer))
	if len(inv.Composer) == 0 {
		text := "No Composer packages found."
		if inv.ComposerDevelopmentLeftOut {
			text = "No runtime Composer packages found; " + leftOutText(inv)
		}
		r.para(text, "  ", "  ", tf.Plain)
		return
	}
	checked := "Composer packages are listed but not checked for vulnerabilities."
	if inv.ComposerAdvisories != nil {
		checked = "Checked by name and locked version."
	}
	r.para(groupsText(inv)+" "+checked, "  ", "  ", tf.Dim)
	if s := missingSoftware(inv); s != "" {
		r.para(s, "  ", "  ", tf.Plain)
	}
	if len(inv.Composer) > maxListedComposer {
		r.para(fmt.Sprintf("%s packages; use --format=json for the full list.", FormatInt(len(inv.Composer))), "  ", "  ", tf.Plain)
		return
	}
	t := tf.Table{Indent: 2, Columns: []tf.Column{
		{Header: "PACKAGE", Max: 60, Min: 16, Keep: true},
		{Header: "VERSION", Max: 30, Keep: true},
		{Header: "GROUP"},
		{Header: "NOTES", OmitEmpty: true, Flex: true, Min: 16},
	}}
	for _, p := range displayComposer(inv.Composer) {
		fs := PackageFindings(inv.Findings, p)
		t.Add(tf.C(p.Name), tf.C(p.Version), tf.C(p.Group), tf.S(packageNote(inv, p, fs), SeverityStyle(CountFindings(fs).Worst())))
	}
	t.Render(&r.b, r.width, r.color)
}

func (r *textReport) footer(credits []Dataset) {
	r.heading("NOT COVERED BY THIS REPORT")
	for _, l := range limitsText(r.inv) {
		r.para(l, "  - ", "    ", tf.Plain)
	}
	for _, a := range credits {
		r.b.WriteString("\n")
		r.para("Attribution required by the "+a.SourceName(r.inv)+" source: "+a.Attribution, "", "  ", tf.Dim)
	}
}

// limitsText lists what the report does not cover.
func limitsText(inv *model.Inventory) []string {
	out := slices.Clone(textLimits)
	composer := textComposerCoverage
	if inv.WordPress.Component {
		out = []string{
			"The version comes from the " + Subject(inv) + " header and is not verified.",
			"Check that the slug matches the installed folder name. A different slug can hide a match.",
			textLimits[len(textLimits)-1],
		}
		composer = "Only packages in composer.lock are checked, at the locked version. Other bundled code is outside the check."
	}
	for item := range inv.Installations() {
		if item.Active != nil {
			out[0] = "Activation comes from a saved WP-CLI list. Unmarked entries are unknown. Check before deleting anything. Inactive code can still be reachable."
			break
		}
	}
	if inv.ComposerAdvisories != nil {
		out = slices.Insert(out, len(out)-1, composer)
	}
	if inv.KnownExploited != nil {
		out = slices.Insert(out, len(out)-1, textExploitedLimit)
	}
	return out
}
