package brief

import (
	"fmt"
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
	tf "github.com/fleetrune/fleetrune/internal/report/textfmt"
)

var md = tf.EscapeMarkdown

// label is "contact-form-7 (plugin)" or "WordPress core".
func (f *Finding) label() string {
	if f.ComponentType == model.ComponentCore {
		return "WordPress core"
	}
	typ := f.ComponentType
	if typ == model.ComponentComposer {
		typ = "Composer package"
	}
	return f.Slug + " (" + typ + ")"
}

// advisoryName is the CVE number, else the ID of the advisory.
func (f *Finding) advisoryName() string {
	switch {
	case f.CVE != nil:
		return *f.CVE
	case f.AdvisoryID != nil:
		return *f.AdvisoryID
	}
	return f.ID
}

// link returns the address of a finding's advisory, "" when the brief has none.
func (b *Brief) link(f *Finding) string {
	if f.LinkLeftOut || f.AdvisoryID == nil {
		return ""
	}
	for _, d := range b.Data {
		if d.Covers == coversOf(f.ComponentType) && d.LinkTemplate != nil {
			return strings.Replace(*d.LinkTemplate, linkID, *f.AdvisoryID, 1)
		}
	}
	return ""
}

func number(n *int) string {
	if n == nil {
		return "not known"
	}
	return report.FormatInt(*n)
}

func exploitedText(f *Finding) string {
	switch f.Exploited {
	case ExploitedYes:
		s := "yes"
		if f.ExploitedSince != "" {
			s += ", since " + f.ExploitedSince
		}
		if f.Ransomware {
			s += ", ransomware"
		}
		return s
	case ExploitedNotListed:
		return "not on the list"
	}
	return "unknown"
}

// notes are the remarks to a version, withUpdate including what to do about it.
func (in Installed) notes(f *Finding, withUpdate bool) []string {
	var out []string
	add := func(is bool, s string) {
		if is {
			out = append(out, s)
		}
	}
	add(withUpdate && f.Malicious, report.MaliciousAdvice)
	add(withUpdate && in.UpdateTo != "" && !f.Malicious, "update to "+in.UpdateTo)
	add(in.BranchFix, "fix for this branch only")
	add(in.LowConfidence, "maybe another product with this name")
	add(in.Composer, "update with Composer")
	add(in.Development, "development package")
	add(in.AcceptedUntil != "", "accepted until "+in.AcceptedUntil)
	add(in.AcceptanceExpired != "", "acceptance expired "+in.AcceptanceExpired)
	add(in.AcceptanceSuspended, "acceptance suspended: known to be exploited")
	return out
}

// Markdown shows the same content as JSON for people, and for tools that take
// text.
func (b *Brief) Markdown() []byte {
	var o strings.Builder
	t := b.Totals
	fmt.Fprintf(&o, "# FleetRune brief %s\n\nMade on %s by FleetRune %s. %s\n\n", md(b.ID), md(b.MadeOn), md(b.MadeBy), md(b.About))
	s := t.OpenBySeverity
	fmt.Fprintf(&o, "- %s: %s checked, %s partly checked, %s not checked\n", plural(t.Sites, "site", "sites"),
		report.FormatInt(t.SitesChecked), report.FormatInt(t.SitesPartlyChecked), report.FormatInt(t.SitesNotChecked))
	fmt.Fprintf(&o, "- %s, open %s (once for every site: %s critical, %s high, %s medium, %s low, %s informational) on %s\n",
		plural(t.Findings, "finding", "findings"), times(t.Open), report.FormatInt(s.Critical), report.FormatInt(s.High), report.FormatInt(s.Medium), report.FormatInt(s.Low),
		report.FormatInt(s.Unknown), plural(t.SitesWithOpen, "site", "sites"))
	fmt.Fprintf(&o, "- known to be exploited: open %s\n- accepted: %s\n", times(t.KnownExploited), times(t.Accepted))
	if t.LeftOut > 0 {
		fmt.Fprintf(&o, "- below %s and left out: open %s\n", md(b.MinSeverity), times(t.LeftOut))
	}

	o.WriteString("\n## Coverage: what this brief cannot answer\n\n")
	if len(b.Coverage.Warnings) == 0 {
		o.WriteString("No warnings: every site was checked with current data.\n")
	} else {
		w := tf.MarkdownTable{Headers: []string{"Warning", "Count", "What it means", "Sites"}, Right: []bool{false, true}}
		for _, x := range b.Coverage.Warnings {
			w.Add(md(x.ID), report.FormatInt(x.Count), md(x.Text), md(strings.Join(x.Sites, ", ")))
		}
		w.Render(&o)
	}
	if len(b.Coverage.IncompleteChecks) > 0 {
		o.WriteString("\nChecks that could not finish:\n\n")
		w := tf.MarkdownTable{Headers: []string{"Check", "Status", "Reasons", "Sites"}}
		for _, x := range b.Coverage.IncompleteChecks {
			w.Add(md(x.Check), md(x.Status), md(strings.Join(x.Reasons, ", ")), md(strings.Join(x.Sites, ", ")))
		}
		w.Render(&o)
	}

	o.WriteString("\n## Findings\n\n")
	if len(b.Findings) == 0 {
		o.WriteString("None in the sites that were checked.\n")
	} else {
		w := tf.MarkdownTable{Headers: []string{"ID", "Severity", "Exploited", "Component", "Advisory", "Installed", "Fixed in", "Notes", "Sites"}}
		for i := range b.Findings {
			f := &b.Findings[i]
			severity := report.SeverityLabel(f.Severity)
			if f.CVSS != nil {
				severity += fmt.Sprintf(" %.1f", *f.CVSS)
			}
			advisory := f.advisoryName()
			for _, c := range f.OtherCVEs {
				advisory += ", " + c
			}
			for j, in := range f.Installed {
				cells := []string{md(f.ID), md(severity), md(exploitedText(f)), md(f.label()), tf.MarkdownLink(advisory, b.link(f))}
				if j > 0 {
					cells = []string{md(f.ID), "", "", "", ""}
				}
				fixed := "none listed"
				if in.FixedVersion != nil {
					fixed = *in.FixedVersion
				}
				w.Add(append(cells, md(in.Version), md(fixed), md(strings.Join(in.notes(f, true), "; ")), md(strings.Join(in.Sites, ", ")))...)
			}
		}
		w.Render(&o)
	}

	o.WriteString("\n## Sites\n\n")
	w := tf.MarkdownTable{Headers: []string{"Site", "Scanned", "Checked", "WordPress", "Plugins", "Themes", "Composer packages", "Open", "Accepted"}}
	for _, x := range b.Sites {
		wp := "not known"
		if x.WordPress != nil {
			wp = *x.WordPress
		}
		w.Add(md(x.ID), md(x.Scanned), md(x.Checked), md(wp), number(x.Plugins), number(x.Themes), number(x.Packages), number(x.Open), number(x.Accepted))
	}
	w.Render(&o)

	if len(b.Data) > 0 {
		o.WriteString("\n## Vulnerability data\n\n")
		w := tf.MarkdownTable{Headers: []string{"Source", "Covers", "Downloaded", "Sites"}}
		for _, d := range b.Data {
			w.Add(md(d.Source), md(d.Covers), md(days(d.Oldest, d.Newest)), report.FormatInt(d.Sites))
		}
		w.Render(&o)
	}
	for _, a := range b.Attribution {
		o.WriteString("\n_Attribution required by the advisory data source: " + md(a) + "_\n")
	}
	return []byte(o.String())
}

func days(from, to string) string {
	if from == to {
		return from
	}
	return from + " to " + to
}

func times(n int) string { return plural(n, "time", "times") }

// NameList is the list of site IDs with their real names, for the developer.
func (b *Brief) NameList(names Names) []byte {
	var o strings.Builder
	fmt.Fprintf(&o, "LOCAL ONLY: the real site names behind brief %s. Do not give this list to an AI service.\n\n", b.ID)
	for _, s := range b.Sites {
		o.WriteString("  " + s.ID + "  " + tf.Sanitize(names[s.ID]) + "\n")
	}
	return []byte(o.String())
}

// ---------------------------------------------------------------- work list

// work is one component in one version within a batch.
type work struct {
	label, version, update string
	findings               []*Finding
	sites                  []string
	notes                  []string

	typ     string
	highest string // of the fixed versions, when no finding says UpdateTo
	noFix   bool
}

// WorkList shows a checked answer with what the brief says about its findings.
// names replaces the site IDs; nil leaves them. All text of the answer is
// untrusted and cleaned here.
func WorkList(b *Brief, a *Answer, names Names, markdown bool, opts report.Options) []byte {
	l := lister{b: b, a: a, names: names}
	if markdown {
		return l.markdown()
	}
	return l.text(opts)
}

type lister struct {
	b     *Brief
	a     *Answer
	names Names
}

const workNote = "The order and the texts were written by an AI assistant. FleetRune took versions, severities and sites from the brief and " +
	"checked that nothing is left out. It did not check whether the advice is good."

func (l lister) siteNames(ids []string) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id
		if name, ok := l.names[id]; ok {
			out[i] = name
		}
	}
	if l.names != nil {
		slices.SortFunc(out, tf.NaturalCompare)
	}
	return out
}

// said is a text of the answer, with real names for the site IDs in it when
// there are any.
func (l lister) said(s string) string {
	s = strings.TrimSpace(tf.Sanitize(s))
	if l.names == nil {
		return s
	}
	return reTextID.ReplaceAllStringFunc(s, func(id string) string {
		if name, ok := l.names[strings.ToLower(id)]; ok {
			return name
		}
		return id
	})
}

// work lists the components of a batch in the order of its findings.
func (l lister) work(batch Batch) []*work {
	var out []*work
	index := map[string]*work{}
	for _, id := range batch.Findings {
		i := slices.IndexFunc(l.b.Findings, func(f Finding) bool { return f.ID == id })
		f := &l.b.Findings[i]
		for _, in := range f.Installed {
			sites := slices.DeleteFunc(slices.Clone(in.Sites), func(s string) bool { return batch.Sites != nil && !slices.Contains(batch.Sites, s) })
			if in.AcceptedUntil != "" || len(sites) == 0 {
				continue
			}
			key := f.ComponentType + "\x00" + f.Slug + "\x00" + in.Version
			w := index[key]
			if w == nil {
				w = &work{label: f.label(), version: in.Version, typ: f.ComponentType}
				index[key] = w
				out = append(out, w)
			}
			if !slices.Contains(w.findings, f) {
				w.findings = append(w.findings, f)
			}
			for _, s := range sites {
				if !slices.Contains(w.sites, s) {
					w.sites = append(w.sites, s)
				}
			}
			for _, n := range in.notes(f, false) {
				if !slices.Contains(w.notes, n) {
					w.notes = append(w.notes, n)
				}
			}
			switch {
			case f.Malicious:
				w.update = report.MaliciousAdvice
			case in.FixedVersion == nil:
				w.noFix = true
			case in.UpdateTo != "" && w.update == "":
				w.update = in.UpdateTo
			case in.UpdateTo == "" && w.highest == "":
				w.highest = *in.FixedVersion
			case in.UpdateTo == "":
				w.highest = advisory.HigherVersion(w.typ, w.highest, *in.FixedVersion)
			}
		}
	}
	for _, w := range out {
		slices.Sort(w.sites)
		if w.update == "" && w.highest != "" {
			w.update = "at least " + w.highest
		}
		switch {
		case w.update == "":
			w.update = "no fix listed"
		case w.noFix && w.update != report.MaliciousAdvice:
			w.update += " (some findings have no fix)"
		}
	}
	return out
}

func (f *Finding) short(withLink string) string {
	s := report.SeverityLabel(f.Severity) + " " + withLink
	if f.Exploited == ExploitedYes {
		s += ", known to be exploited"
	}
	return s
}

func (l lister) text(opts report.Options) []byte {
	var o strings.Builder
	width := opts.EffectiveWidth()
	para := func(s, first, rest string) {
		// Nothing is cut: a long name of a site goes over several lines.
		for i, line := range tf.WrapWords(tf.Sanitize(s), width-max(len(first), len(rest))) {
			if i == 0 {
				line = first + line
			} else {
				line = rest + line
			}
			o.WriteString(line + "\n")
		}
	}
	heading := func(s string) { o.WriteString("\n" + tf.Paint(tf.Sanitize(s), tf.Bold, opts.Color) + "\n") }

	o.WriteString(tf.Paint("WORK LIST for brief "+l.b.ID+" of "+l.b.MadeOn, tf.Bold, opts.Color) + "\n")
	para(workNote, "  ", "  ")
	o.WriteString("\n")
	para(l.said(l.a.Summary), "  ", "  ")
	for i, batch := range l.a.Batches {
		heading(fmt.Sprintf("%d. %s [%s, %s]", i+1, l.said(batch.Title), batch.Action, plural(batch.SiteCount, "site", "sites")))
		para(l.said(batch.Text), "   ", "   ")
		for _, w := range l.work(batch) {
			o.WriteString("\n")
			para(w.label+" "+w.version+" -> "+w.update, "   ", "     ")
			for _, f := range w.findings {
				para("- "+f.short(f.advisoryName()), "     ", "       ")
				if link := l.b.link(f); link != "" {
					o.WriteString("       " + tf.Sanitize(link) + "\n")
				}
			}
			if len(w.notes) > 0 {
				para("note: "+strings.Join(w.notes, "; "), "     ", "       ")
			}
			para("on: "+strings.Join(l.siteNames(w.sites), ", "), "     ", "         ")
		}
	}
	heading("NOT CHECKED")
	if len(l.b.Coverage.Warnings) == 0 {
		o.WriteString("  No warnings: every site was checked with current data.\n")
	}
	for _, w := range l.b.Coverage.Warnings {
		para(l.warning(w), "  - ", "    ")
	}
	if n := l.b.Totals.Accepted; n > 0 {
		o.WriteString("\n")
		para(l.acceptedText(n), "  ", "  ")
	}
	for _, a := range l.b.Attribution {
		o.WriteString("\n")
		para("Attribution required by the advisory data source: "+a, "", "  ")
	}
	return []byte(o.String())
}

// warning is a gap in words, with its sites.
func (l lister) warning(w Warning) string {
	if len(w.Sites) == 0 {
		return w.Text + " Number: " + report.FormatInt(w.Count) + "."
	}
	return w.Text + " On " + plural(len(w.Sites), "site", "sites") + ": " + strings.Join(l.siteNames(w.Sites), ", ") + "."
}

func (l lister) acceptedText(n int) string {
	return "Not in this list: findings that were accepted, " + times(n) + " (once for every site)."
}

func (l lister) markdown() []byte {
	var o strings.Builder
	fmt.Fprintf(&o, "# Work list for brief %s of %s\n\n_%s_\n\n%s\n", md(l.b.ID), md(l.b.MadeOn), md(workNote), md(l.said(l.a.Summary)))
	for i, batch := range l.a.Batches {
		fmt.Fprintf(&o, "\n## %d. %s\n\n%s, %s. %s\n\n", i+1, md(l.said(batch.Title)), md(tf.Capitalize(batch.Action)), plural(batch.SiteCount, "site", "sites"), md(l.said(batch.Text)))
		t := tf.MarkdownTable{Headers: []string{"Component", "Installed", "Update to", "Findings", "Sites"}}
		for _, w := range l.work(batch) {
			var fs []string
			for _, f := range w.findings {
				fs = append(fs, f.short(tf.MarkdownLink(f.advisoryName(), l.b.link(f))))
			}
			t.Add(md(w.label), md(w.version), md(strings.Join(append([]string{w.update}, w.notes...), "; ")), strings.Join(fs, "; "), md(strings.Join(l.siteNames(w.sites), ", ")))
		}
		t.Render(&o)
	}
	o.WriteString("\n## Not checked\n\n")
	if len(l.b.Coverage.Warnings) == 0 {
		o.WriteString("No warnings: every site was checked with current data.\n")
	}
	for _, w := range l.b.Coverage.Warnings {
		o.WriteString("- " + md(l.warning(w)) + "\n")
	}
	if n := l.b.Totals.Accepted; n > 0 {
		o.WriteString("\n" + md(l.acceptedText(n)) + "\n")
	}
	for _, a := range l.b.Attribution {
		o.WriteString("\n_Attribution required by the advisory data source: " + md(a) + "_\n")
	}
	return []byte(o.String())
}
