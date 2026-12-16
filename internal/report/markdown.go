package report

import (
	"fmt"
	"strings"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/model"
	tf "github.com/fleetrune/fleetrune/internal/report/textfmt"
)

// md escapes text for markdown.
func md(s string) string { return tf.EscapeMarkdown(s) }

type mdReport struct {
	inv     *model.Inventory
	updates []advisory.UpdateTarget
	b       strings.Builder
}

func renderMarkdown(inv *model.Inventory, opts Options) string {
	r := &mdReport{inv: inv, updates: opts.Updates}
	r.header()
	r.vulnerabilities()
	r.plugins()
	r.themes()
	r.composer()
	r.footer()
	return strings.TrimRight(r.b.String(), "\n") + "\n"
}

func (r *mdReport) p(format string, args ...any) { fmt.Fprintf(&r.b, format, args...) }

func (r *mdReport) header() {
	inv := r.inv
	title := "WordPress maintenance report"
	if inv.Label != nil {
		title += ": " + md(*inv.Label)
	}
	r.p("## %s (%s)\n\n", title, FormatDate(inv.CollectedAt))
	r.p("Scanned %s with FleetRune %s. The scan reads files only; it does not log in to the site or run its code.\n\n",
		FormatTime(inv.CollectedAt), md(inv.ScannerVersion))

	r.p("**Summary**\n\n")
	wp := "unknown version"
	if inv.WordPress.Version != nil {
		wp = md(*inv.WordPress.Version)
	}
	r.p("- **WordPress:** %s (%s layout)\n", wp, inv.WordPress.Layout)
	r.p("- **Plugins:** %s\n", r.countText(len(inv.Plugins), inv.Plugins == nil, model.CheckPlugins, mustUseNote(inv.Plugins)))
	r.p("- **Themes:** %s\n", r.countText(len(inv.Themes), inv.Themes == nil, model.CheckThemes, ""))
	if inv.Composer != nil {
		r.p("- **Composer packages:** %s\n", r.countText(len(inv.Composer), false, model.CheckComposer, ""))
	}
	switch {
	case inv.Advisories == nil:
		r.p("- **Possible known vulnerabilities:** not checked (no advisory dataset)\n")
	case len(inv.Findings) == 0:
		r.p("- **Possible known vulnerabilities:** none matched\n")
	default:
		rated, info := SplitInformational(inv.Findings)
		s := "none matched"
		if len(rated) > 0 {
			s = fmt.Sprintf("%s in %s (%s)", FormatInt(len(rated)), plural(distinctComponents(rated), "component", "components"), CountFindings(rated).Breakdown())
		}
		if len(info) > 0 {
			s += ", plus " + plural(len(info), "informational notice", "informational notices")
		}
		r.p("- **Possible known vulnerabilities:** %s\n", s)
	}
	inc := IncompleteChecks(inv)
	if len(inc) == 0 {
		r.p("- **Scan status:** complete\n\n")
		return
	}
	r.p("- **Scan status:** partial\n\n")
	r.p("> **Partial scan.** %s incomplete, so the results below may be missing items.\n>\n", tf.Capitalize(plural(len(inc), "check is", "checks are")))
	for _, c := range inc {
		r.p("> - %s (%s): %s\n", CheckName(c.ID), c.Status, md(ReasonText(deref(c.Reason))))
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
	if inv.Advisories == nil {
		r.p("%s\n\n", md(textNoDataset))
		return
	}
	fs := SortFindingsDisplay(inv.Findings)
	rated, info := SplitInformational(fs)
	if len(rated) == 0 {
		r.p("%s\n\n", md(textNoFindings))
	}
	if len(fs) > 0 {
		r.p("%s.\n\n", md(Headline(fs)))
		if len(rated) > 0 {
			r.updateTable(componentUpdates(fs, r.updates))
		}
		t := tf.MarkdownTable{
			Headers:   []string{"Severity", "Component", "Installed", "Fixed in", "Advisory", "Confidence", "Title"},
			OmitEmpty: []bool{false, false, false, false, false, true, false},
		}
		for _, f := range fs {
			fixed := "no fix listed"
			if s := FixedVersionText(f); s != "" {
				fixed = md(s)
			}
			conf := ""
			if f.Confidence == model.ConfidenceLow {
				conf = "low"
			}
			t.Add(tf.Capitalize(severityLabel(f.Severity)), md(ComponentLabel(f.ComponentType, f.Slug)), md(f.InstalledVersion),
				fixed, tf.MarkdownLink(AdvisoryLabel(f), f.Reference), conf, md(f.Title))
		}
		t.Render(&r.b)
		r.p("\n")
		if hasLowConfidence(fs) {
			r.p("%s\n\n", md(textLowConfidence))
		}
		if len(info) > 0 {
			r.p("%s\n\n", md(textInformational))
		}
	}
	a := inv.Advisories
	if len(a.Undetermined) > 0 {
		names := make([]string, len(a.Undetermined))
		for i, u := range displayUndetermined(a.Undetermined) {
			names[i] = md(ComponentLabel(u.ComponentType, u.Slug))
		}
		if len(names) == 1 {
			r.p("**Could not be checked:** %s. Its installed version is unknown or could not be compared, so it was not found safe; check it by hand.\n\n", names[0])
		} else {
			r.p("**Could not be checked (%s):** %s. Their installed versions are unknown or could not be compared, so they were not found safe; check them by hand.\n\n",
				FormatInt(len(names)), strings.Join(names, ", "))
		}
	}
	r.p("%s\n\n", md(datasetLine(inv)))
	if IsStale(inv) {
		r.p("> **Warning:** %s\n\n", md(StaleText(inv)))
	}
}

// updateTable writes the action table: what to update, to which version.
func (r *mdReport) updateTable(us []componentUpdate) {
	dups := duplicateSlugs(r.inv.Plugins)
	t := tf.MarkdownTable{Headers: []string{"Component", "Installed", "Critical", "High", "Medium", "Low", "No fix", "Update to"}}
	for _, u := range us {
		name := ComponentLabel(u.typ, u.slug)
		if u.entry != nil && dups[u.slug] {
			name += " (" + *u.entry + ")"
		}
		t.Add(md(name), md(u.installed), FormatInt(u.counts.Critical), FormatInt(u.counts.High),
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
	r.p("### Plugins\n\n")
	r.skipped(model.CheckPlugins)
	if inv.Plugins == nil {
		r.unavailable(model.CheckPlugins)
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
		t.Add(md(th.Slug), mdVersion(th.Version), md(deref(th.Parent)), md(requiresText(th.RequiresPHP, th.RequiresWordPress)),
			md(vulnNote(themeFindings(inv.Findings, th.Slug))))
	}
	t.Render(&r.b)
	r.p("\n")
}

func (r *mdReport) composer() {
	inv := r.inv
	if inv.Composer == nil {
		// A skipped optional check is not worth a section in a client report.
		if c := findCheck(inv, model.CheckComposer); c != nil && c.Status == model.CheckSkipped {
			return
		}
		r.p("### Composer packages\n\n")
		r.skipped(model.CheckComposer)
		r.unavailable(model.CheckComposer)
		return
	}
	r.p("### Composer packages\n\n")
	rt, dev := composerCounts(inv.Composer)
	r.p("%s runtime, %s development. Composer packages are listed but not checked for vulnerabilities.\n\n", FormatInt(rt), FormatInt(dev))
	if len(inv.Composer) == 0 || len(inv.Composer) > maxListedComposer {
		return
	}
	t := tf.MarkdownTable{Headers: []string{"Package", "Version", "Group"}}
	for _, p := range displayComposer(inv.Composer) {
		t.Add(md(p.Name), md(p.Version), p.Group)
	}
	t.Render(&r.b)
	r.p("\n")
}

func (r *mdReport) footer() {
	r.p("### About this report\n\n")
	for _, l := range textLimits {
		r.p("- %s\n", md(l))
	}
	r.p("\n")
	if a := r.inv.Advisories; a != nil && a.Attribution != "" {
		r.p("Attribution required by the advisory data source: %s\n", md(a.Attribution))
	}
}
