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

// md escapes text for markdown.
func md(s string) string { return tf.EscapeMarkdown(s) }

type mdReport struct {
	inv     *model.Inventory
	updates []advisory.UpdateTarget
	dirs    RefreshDirs
	b       strings.Builder
}

func renderMarkdown(inv *model.Inventory, opts Options) string {
	r := &mdReport{inv: inv, updates: opts.updates(inv), dirs: opts.RefreshDirs}
	r.header(opts.AsOf)
	if lines := opts.coverageLines(inv); len(lines) > 0 {
		r.p("### Coverage\n\n")
		for _, line := range lines {
			r.p("- %s\n", md(line))
		}
		r.p("\n")
	}
	if showChecksums(inv) {
		r.p("### Core files\n\n")
		for _, line := range checksumLines(inv) {
			r.p("- %s\n", md(line))
		}
		r.p("\n")
	}
	r.vulnerabilities()
	r.accepted()
	if inv.ReleaseData != nil {
		r.p("### Updates\n\n")
		if inv.ReleaseData.Stale {
			r.p("> **Warning:** %s\n\n", md(textReleaseStale+r.dirs.Fetch("releases")))
		}
		for _, line := range releaseLines(inv) {
			r.p("- %s\n", md(line))
		}
		r.p("\n")
	}
	r.plugins()
	r.themes()
	r.composer()
	r.footer(opts.Credits(inv))
	return strings.TrimRight(r.b.String(), "\n") + "\n"
}

func (r *mdReport) p(format string, args ...any) { fmt.Fprintf(&r.b, format, args...) }

func (r *mdReport) header(asOf time.Time) {
	inv := r.inv
	title := "WordPress maintenance report"
	if inv.WordPress.Component {
		title = tf.Capitalize(Subject(inv)) + " repository report"
	}
	if inv.Label != nil {
		title += ": " + md(*inv.Label)
	}
	r.p("## %s (%s)\n\n", title, FormatDate(inv.CollectedAt))
	if inv.Client != "" {
		r.p("Client ID: %s\n\n", md(inv.Client))
	}
	if inv.Rematched {
		for _, line := range comparisonLines(inv, asOf) {
			r.p("%s\n\n", md(line))
		}
		if inv.CollectionStale {
			r.p("> **Warning:** %s\n\n", md(CollectionWarning(inv)))
		}
		r.p("Rematched %s · %s.\n\n", FormatTime(inv.MatchedAt), md(comparisonBuilds(inv)))
	} else if inv.WordPress.Component {
		r.p("Scanned %s with FleetRune %s. The scan reads files only and runs no code from the repository.\n\n",
			FormatTime(inv.CollectedAt), md(inv.ScannerVersion))
	} else {
		r.p("Scanned %s with FleetRune %s. The scan reads files only; it does not log in to the site or run its code.\n\n",
			FormatTime(inv.CollectedAt), md(inv.ScannerVersion))
	}

	r.p("**Summary**\n\n")
	wp := "unknown version"
	if inv.WordPress.Version != nil {
		wp = md(*inv.WordPress.Version)
	}
	if inv.WordPress.Component {
		r.p("- **Component repository**\n")
	} else {
		r.p("- **WordPress:** %s (%s layout)\n", wp, inv.WordPress.Layout)
	}
	if inv.Plugins != nil || !inv.WordPress.Component {
		r.p("- **Plugins:** %s\n", r.countText(len(inv.Plugins), inv.Plugins == nil, model.CheckPlugins, mustUseNote(inv.Plugins)))
	}
	if inv.Themes != nil || !inv.WordPress.Component {
		r.p("- **Themes:** %s\n", r.countText(len(inv.Themes), inv.Themes == nil, model.CheckThemes, ""))
	}
	if inv.Composer != nil {
		r.p("- **Composer packages:** %s\n", r.countText(len(inv.Composer), false, model.CheckComposer, ""))
	}
	switch {
	case inv.Findings == nil:
		why := "not checked (no advisory dataset)"
		if c := findCheck(inv, model.CheckAdvisories); c != nil && c.Status == model.CheckFailed {
			why = "check failed"
		}
		r.p("- **Possible known vulnerabilities:** %s\n", why)
	case len(inv.Findings) == 0:
		r.p("- **Possible known vulnerabilities:** none matched\n")
	default:
		names := NamesIn(inv)
		open, accepted := SplitAccepted(names.Distinct(SortFindingsDisplay(inv.Findings)))
		rated, info := SplitInformational(open)
		s := "none matched"
		if acceptedRated, _ := SplitInformational(accepted); len(acceptedRated) > 0 {
			s = "none open"
		}
		if len(rated) > 0 {
			s = fmt.Sprintf("%s in %s (%s)", FormatInt(len(rated)), plural(names.distinctComponents(rated), "component", "components"), CountFindings(rated).Breakdown())
		}
		if len(info) > 0 {
			s += ", plus " + plural(len(info), "informational notice", "informational notices")
		}
		r.p("- **Possible known vulnerabilities:** %s\n", s)
		if inv.KnownExploited != nil {
			n := len(WithExploited(open))
			r.p("- **Known to be exploited:** %s\n", pick(n > 0, FormatInt(n)+" of them; deal with "+pick(n == 1, "it", "them")+" first", "none of them is on the list that was used"))
		}
		if len(accepted) > 0 {
			r.p("- **Accepted findings:** %s (%s)\n", FormatInt(len(accepted)), CountFindings(accepted).FullBreakdown())
		}
	}
	inc := IncompleteChecks(inv)
	what := pick(inv.Rematched, "comparison", "scan")
	r.p("- **%s status:** %s\n\n", tf.Capitalize(what), pick(len(inc) == 0, "complete", "partial")+md(StaleStatus(inv)))
	if len(inc) == 0 {
		return
	}
	r.p("> **Partial %s.** %s, so the results below may be missing items.\n>\n", what, tf.Capitalize(incompleteText(inc)))
	for _, c := range inc {
		r.p("> - %s (%s): %s\n", CheckName(c.ID), c.Status, md(CheckExplanation(inv, c)))
		if sk := SkippedText(c); sk != "" {
			r.p(">   %s\n", md(sk))
		}
	}
	r.p("\n")
}

func mustUseNote(ps []model.Plugin) string {
	n := 0
	for _, p := range ps {
		if p.Kind == model.PluginMustUse {
			n++
		}
	}
	if n == 0 {
		return ""
	}
	return FormatInt(n) + " must-use"
}

func (r *mdReport) countText(n int, missing bool, check, extra string) string {
	if missing {
		return "not available"
	}
	s := FormatInt(n)
	if extra != "" {
		s += " (" + extra + ")"
	}
	if c := findCheck(r.inv, check); c != nil && (c.Status == model.CheckPartial || c.Status == model.CheckFailed) {
		s += ", list may be incomplete"
	}
	return s
}

func (r *mdReport) vulnerabilities() {
	inv := r.inv
	r.p("### Possible known vulnerabilities\n\n")
	if inv.Findings == nil {
		r.p("%s\n\n", md(noFindingsReason(inv)))
		return
	}
	if inv.Advisories == nil {
		r.p("> **Not checked:** %s\n\n", md(composerOnlyText(inv)))
	}
	if s := missedCoreText(inv); s != "" {
		r.p("> **Warning:** %s\n\n", md(s))
	}
	names := NamesIn(inv)
	all := SortFindingsDisplay(inv.Findings)
	fs, accepted := SplitAccepted(all)
	rated, info := SplitInformational(fs)
	if len(rated) == 0 {
		r.p("%s\n\n", md(noneOpenText(inv, accepted)))
	}
	if len(all) > 0 {
		r.p("%s.\n\n", md(names.Headline(all)))
	}
	if inv.KnownExploited != nil && len(all) > 0 {
		s, attention := exploitedText(names.Distinct(fs), names.Distinct(accepted))
		r.p("%s\n\n", pick(attention, "> **Known to be exploited:** "+md(s), md(s)))
	}
	if n := len(names.Distinct(WithSuspended(fs))); n > 0 {
		r.p("%s.\n\n", md(suspendedText(n)))
	}
	if n := len(names.Distinct(WithExpired(fs))); n > 0 {
		r.p("%s.\n\n", md(expiredText(n)))
	}
	work, manual := siteWork(inv, names, fs, r.updates)
	if s := manual.Text(); s != "" {
		r.p("%s\n\n", md(s))
	}
	if lines := work.Lines(); len(lines) > 0 {
		r.p("**Work list**\n\n")
		for _, line := range lines {
			r.p("- %s\n", md(line))
		}
		r.p("\n")
	}
	if len(rated) > 0 {
		fs = names.rows(fs)
		r.updateTable(componentUpdates(fs, inv.Extended(), r.updates), names)
	}
	if len(fs) > 0 {
		t := tf.MarkdownTable{
			Headers:   []string{"Severity", "Known to be exploited", "Component", pick(r.inv.WordPress.Component, "Version", "Installed"), "Fixed in", "Advisory", "Confidence", "Acceptance", "Related", "Title"},
			OmitEmpty: []bool{false, true, false, false, false, false, true, true, true, false},
		}
		for _, f := range fs {
			expired := ""
			if a := f.ExpiredAcceptance; a != nil {
				expired = "expired " + md(a.Expires)
			} else if f.SuspendedAcceptance != nil {
				expired = "does not cover it"
			}
			t.Add(tf.Capitalize(severityLabel(f.Severity)), mdExploited(f), md(names.Finding(f)), md(f.InstalledVersion),
				mdFixed(f), mdAdvisory(r.inv, f), mdConfidence(f), expired, md(strings.Join(RelatedText(f), " ")), md(f.Title))
		}
		t.Render(&r.b)
		r.p("\n")
		if note := lowConfidenceNote(fs); note != "" {
			r.p("%s\n\n", md(note))
		}
		if len(info) > 0 {
			r.p("%s\n\n", md(informationalText(inv)))
		}
		if slices.ContainsFunc(fs, IsDevelopment) {
			r.p("%s\n\n", md(strings.Replace(textDevelopment, "(composer, development)", `marked "development"`, 1)))
		}
	}
	for _, a := range Datasets(inv) {
		pending := pendingChecks(a.Undetermined)
		if len(pending) == 0 {
			continue
		}
		labels := make([]string, len(pending))
		for i, u := range displayUndetermined(pending) {
			labels[i] = md(names.undeterminedLabel(u))
		}
		head := "Could not be checked"
		if len(inv.AdditionalAdvisories) > 0 {
			head += " against " + md(a.Source)
		}
		if len(labels) > 1 {
			head += " (" + FormatInt(len(labels)) + ")"
		}
		r.p("**%s:** %s. %s\n\n", head, strings.Join(labels, ", "), undeterminedText(inv, a.Composer, len(labels)))
		if lines := uncheckedLines(names, pending); len(lines) > 0 {
			for _, line := range lines {
				r.p("- %s\n", md(line))
			}
			r.p("\n")
		}
	}
	for _, d := range Datasets(inv) {
		r.p("%s\n\n", md(datasetLine(inv, d)))
	}
	if inv.KnownExploited != nil {
		r.p("%s\n\n", md(exploitedLine(inv)))
	}
	r.p("%s\n\n", md(fileDateNote))
	for _, d := range StaleDatasets(inv) {
		r.p("> **Warning:** %s\n\n", md(r.dirs.StaleText(inv, d)))
	}
	if s := r.dirs.ExploitedStaleText(inv); s != "" {
		r.p("> **Warning:** %s\n\n", md(s))
	}
}

// mdExploited is the cell of a finding on the list of known exploited
// vulnerabilities.
func mdExploited(f model.Finding) string {
	if f.KnownExploited == nil {
		return ""
	}
	return "**yes**, " + md(exploitedSince(f))
}

func mdFixed(f model.Finding) string {
	if f.Malicious {
		return MaliciousAdvice
	}
	if s := FixedVersionText(f); s != "" {
		return md(s)
	}
	return "no fix listed"
}

func mdAdvisory(inv *model.Inventory, f model.Finding) string {
	s := tf.MarkdownLink(AdvisoryLabel(f), f.Reference)
	if len(inv.AdditionalAdvisories) > 0 {
		s += " (" + md(f.Source) + ")"
	}
	if id := AdvisoryIDNote(f); id != "" {
		s += " (ID " + md(id) + ")"
	}
	return s
}

func mdConfidence(f model.Finding) string {
	if f.Confidence == model.ConfidenceLow {
		return "low"
	}
	return ""
}

// accepted lists the accepted findings, worst first. Clients may read the
// reasons here; the guide says so.
func (r *mdReport) accepted() {
	names := NamesIn(r.inv)
	_, fs := SplitAccepted(SortFindingsDisplay(r.inv.Findings))
	fs = names.rows(fs)
	if len(fs) == 0 {
		return
	}
	r.p("### Accepted findings\n\n%s\n\n", md(pick(r.inv.WordPress.Component, "These findings were reviewed and accepted for the reasons given. They are not counted above.", mdAccepted)))
	t := tf.MarkdownTable{
		Headers:   []string{"Severity", "Known to be exploited", "Component", pick(r.inv.WordPress.Component, "Version", "Installed"), "Fixed in", "Advisory", "Confidence", "Accepted until", "Reason", "Related", "Title"},
		OmitEmpty: []bool{false, true, false, false, false, false, true, false, false, true, false},
	}
	for _, f := range fs {
		t.Add(tf.Capitalize(severityLabel(f.Severity)), mdExploited(f), md(names.Finding(f)), md(f.InstalledVersion),
			mdFixed(f), mdAdvisory(r.inv, f), mdConfidence(f), md(f.Accepted.Expires), md(ReasonOf(f.Accepted)), md(strings.Join(RelatedText(f), " ")), md(f.Title))
	}
	t.Render(&r.b)
	r.p("\n")
	if note := lowConfidenceNote(fs); note != "" {
		r.p("%s\n\n", md(note))
	}
}

// updateTable writes the action table: what to update, to which version.
func (r *mdReport) updateTable(us []componentUpdate, names ComponentNames) {
	t := tf.MarkdownTable{
		Headers:   []string{"Component", pick(r.inv.WordPress.Component, "Version", "Installed"), "Known to be exploited", "Critical", "High", "Medium", "Low", "No fix", "Update to"},
		OmitEmpty: []bool{false, false, true, false, false, false, false, false, false},
	}
	for _, u := range us {
		name := names.update(u)
		t.Add(md(name), md(u.installed), pick(u.exploited > 0, FormatInt(u.exploited), ""), FormatInt(u.counts.Critical), FormatInt(u.counts.High),
			FormatInt(u.counts.Medium), FormatInt(u.counts.Low), FormatInt(u.unfixed), md(u.to()))
	}
	t.Render(&r.b)
	r.p("\n%s\n\n", md(updateNote(us)))
}

// skipped writes a section's note about refused entries, if any.
func (r *mdReport) skipped(check string) {
	if c := findCheck(r.inv, check); c != nil {
		if sk := SkippedText(*c); sk != "" {
			r.p("> **Not inspected:** %s\n\n", md(sk))
		}
	}
}

func (r *mdReport) unavailable(check string) {
	msg := "Not available."
	if c := findCheck(r.inv, check); c != nil && c.Reason != nil {
		msg += " " + checkHint(*c)
	}
	r.p("%s\n\n", md(msg))
}

func mdVersion(v *string) string {
	if v == nil {
		return "unknown"
	}
	return md(*v)
}

func (r *mdReport) plugins() {
	inv := r.inv
	if inv.Plugins == nil && inv.WordPress.Component {
		return
	}
	r.p("### Plugins\n\n")
	r.skipped(model.CheckPlugins)
	if inv.Plugins == nil {
		r.unavailable(model.CheckPlugins)
		if s := MovedContentHint(inv); s != "" {
			r.p("%s\n\n", md(s))
		}
		return
	}
	if len(inv.Plugins) == 0 {
		r.p("No plugins found.\n\n")
		return
	}
	dups := duplicateSlugs(inv.Plugins)
	t := tf.MarkdownTable{
		Headers:   []string{"Plugin", "Entry", "Version", "Requires", "Notes"},
		OmitEmpty: []bool{false, true, false, true, true},
	}
	for _, p := range displayPlugins(inv.Plugins) {
		entry := ""
		if dups[p.Slug] {
			entry = md(p.EntryID)
		}
		var notes []string
		if v := vulnNote(pluginFindings(inv.Findings, p)); v != "" {
			notes = append(notes, v)
		}
		if p.Active != nil {
			notes = append(notes, activation(p.Active))
		}
		if p.Kind == model.PluginMustUse {
			notes = append(notes, "must-use")
		}
		if p.OriginHint == model.OriginCustomUpdateSource {
			notes = append(notes, "custom update source")
		}
		t.Add(md(p.Slug), entry, mdVersion(p.Version), md(requiresText(p.RequiresPHP, p.RequiresWordPress)), md(strings.Join(notes, "; ")))
	}
	t.Render(&r.b)
	r.p("\n")
}

func (r *mdReport) themes() {
	inv := r.inv
	if inv.Themes == nil && inv.WordPress.Component {
		return
	}
	r.p("### Themes\n\n")
	r.skipped(model.CheckThemes)
	if inv.Themes == nil {
		r.unavailable(model.CheckThemes)
		return
	}
	if len(inv.Themes) == 0 {
		r.p("No themes found.\n\n")
		return
	}
	t := tf.MarkdownTable{
		Headers:   []string{"Theme", "Version", "Parent", "Requires", "Notes"},
		OmitEmpty: []bool{false, false, true, true, true},
	}
	for _, th := range displayThemes(inv.Themes) {
		t.Add(md(withActivation(th.Slug, th.Active)), mdVersion(th.Version), md(deref(th.Parent)), md(requiresText(th.RequiresPHP, th.RequiresWordPress)),
			md(vulnNote(themeFindings(inv.Findings, th.Slug))))
	}
	t.Render(&r.b)
	r.p("\n")
}

func (r *mdReport) composer() {
	inv := r.inv
	if inv.Composer == nil {
		// A skipped optional check is not worth a section in a client report.
		missing := missingSoftware(inv)
		if c := findCheck(inv, model.CheckComposer); c != nil && c.Status == model.CheckSkipped {
			if missing != "" {
				r.p("### Composer packages\n\n%s\n\n", md(missing))
			}
			return
		}
		r.p("### Composer packages\n\n")
		r.skipped(model.CheckComposer)
		r.unavailable(model.CheckComposer)
		return
	}
	r.p("### Composer packages\n\n")
	checked := "Composer packages are listed but not checked for vulnerabilities."
	if inv.ComposerAdvisories != nil {
		checked = "Checked by name and locked version."
	}
	r.p("%s %s\n\n", md(groupsText(inv)), checked)
	if s := missingSoftware(inv); s != "" {
		r.p("%s\n\n", md(s))
	}
	if len(inv.Composer) == 0 || len(inv.Composer) > maxListedComposer {
		return
	}
	t := tf.MarkdownTable{Headers: []string{"Package", "Version", "Group", "Notes"}, OmitEmpty: []bool{false, false, false, true}}
	for _, p := range displayComposer(inv.Composer) {
		t.Add(md(p.Name), md(p.Version), p.Group, md(packageNote(inv, p, PackageFindings(inv.Findings, p))))
	}
	t.Render(&r.b)
	r.p("\n")
}

func (r *mdReport) footer(credits []Dataset) {
	r.p("### About this report\n\n")
	for _, l := range limitsText(r.inv) {
		r.p("- %s\n", md(l))
	}
	r.p("\n")
	for i, a := range credits {
		r.p("%sAttribution required by the %s source: %s\n", pick(i > 0, "\n", ""), md(a.SourceName(r.inv)), md(a.Attribution))
	}
}
