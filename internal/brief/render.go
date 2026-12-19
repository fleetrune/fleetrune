package brief

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/fleet"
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

// noWarnings is also true when the scan of a site failed and left no inventory.
const noWarnings = "No warnings: every site in this brief was checked with data that was current then. A site without an inventory is not in it."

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
		if f.ListedSince != "" {
			// Not the first day of the attacks: nobody publishes that.
			s += ", on the list since " + f.ListedSince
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

func (in Installed) written() []Spelling {
	if len(in.Spellings) > 0 {
		return in.Spellings
	}
	s := in.spelling()
	s.Sites = in.Sites
	return []Spelling{s}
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
// text. Only the original inventories have version coverage.
func (b *Brief) Markdown(sites ...fleet.Site) []byte {
	var o strings.Builder
	t := b.Totals
	fmt.Fprintf(&o, "# FleetRune brief %s\n\nMade on %s by FleetRune %s. %s\n\n", md(b.ID), md(b.MadeOn), md(b.MadeBy), md(b.About))
	if line := fleet.CoverageLine(sites); line != "" {
		fmt.Fprintf(&o, "- %s\n", line)
	}
	s := t.OpenBySeverity
	fmt.Fprintf(&o, "- %s: %s checked, %s partly checked, %s not checked\n", plural(t.Sites, "site", "sites"),
		report.FormatInt(t.SitesChecked), report.FormatInt(t.SitesPartlyChecked), report.FormatInt(t.SitesNotChecked))
	fmt.Fprintf(&o, "- %s, open %s (once for every site: %s critical, %s high, %s medium, %s low) on %s\n",
		plural(t.Findings, "finding", "findings"), times(t.Open), report.FormatInt(s.Critical), report.FormatInt(s.High), report.FormatInt(s.Medium), report.FormatInt(s.Low),
		plural(t.SitesWithOpen, "site", "sites"))
	if t.Notices > 0 {
		fmt.Fprintf(&o, "- %s\n", plural(t.Notices, "informational notice", "informational notices"))
	}
	fmt.Fprintf(&o, "- known to be exploited: open %s\n- accepted: %s\n", times(t.KnownExploited), times(t.Accepted))
	if t.LeftOut > 0 {
		fmt.Fprintf(&o, "- below %s and left out: open %s\n", md(b.MinSeverity), times(t.LeftOut))
	}

	o.WriteString("\n## Coverage: what this brief cannot answer\n\n")
	if len(b.Coverage.Warnings) == 0 {
		o.WriteString(noWarnings + "\n")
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
			status := x.Status
			if status == model.CheckFailed {
				status += ": nothing was listed"
			}
			w.Add(md(x.Check), md(status), md(strings.Join(x.Reasons, ", ")), md(strings.Join(x.Sites, ", ")))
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
				var versions, fixes, updates []string
				for _, p := range in.written() {
					versions = append(versions, p.Version)
					fixes = append(fixes, p.FixedVersion)
					updates = append(updates, p.UpdateTo)
				}
				fixed := "none listed"
				if in.FixedVersion != nil {
					fixed = fleet.Written(*in.FixedVersion, fixes)
				}
				in.UpdateTo = fleet.Written(in.UpdateTo, updates)
				w.Add(append(cells, md(fleet.Written(in.Version, versions)), md(fixed), md(strings.Join(in.notes(f, true), "; ")), md(strings.Join(in.Sites, ", ")))...)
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

// work is one component in one version within a batch, with the sites where
// exactly these findings are open and the same is known about them. So everything
// in it holds for each of its findings on each of its sites.
type work struct {
	label, version, update string
	versions, updates      fleet.Spellings
	goal                   goal
	findings               []*Finding
	rows                   [][]*Installed // of each finding, the open ones
	sites                  []string
	notes                  []string // that all findings have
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
	var o strings.Builder
	rest, plain := []rune(s), fold(s)
	end := 0
	for _, at := range idsIn(plain) {
		name, ok := l.names[strings.ToLower(at.id)]
		if !ok {
			continue
		}
		// fold replaces one character by one, so only the bytes differ.
		from := utf8.RuneCountInString(plain[end:at.from])
		to := from + utf8.RuneCountInString(plain[at.from:at.to])
		o.WriteString(string(rest[:from]) + name)
		rest, end = rest[to:], at.to
	}
	o.WriteString(string(rest))
	return o.String()
}

type software struct {
	typ, slug string
	version   advisory.VersionKey
}

func component(f *Finding, version string) software {
	return software{f.ComponentType, f.Slug, advisory.Key(f.ComponentType, version)}
}

// writtenOn visits just the spellings used on one of the row's sites.
func (in Installed) writtenOn(site string, do func(Spelling)) {
	if len(in.Spellings) == 0 {
		do(in.spelling())
		return
	}
	for _, p := range in.Spellings {
		if slices.Contains(p.Sites, site) {
			do(p)
		}
	}
}

// openOn calls do for every row of f that is open on one of the batch's sites.
func openOn(batch Batch, f *Finding, do func(in *Installed, site string)) {
	for i := range f.Installed {
		in := &f.Installed[i]
		if in.AcceptedUntil != "" {
			continue
		}
		for _, s := range in.Sites {
			if batch.Sites == nil || slices.Contains(batch.Sites, s) {
				do(in, s)
			}
		}
	}
}

// work lists the components of a batch in the order of its findings.
func (l lister) work(batch Batch) []*work {
	// First every component on every site for itself.
	type place struct {
		component software
		site      string
	}
	one := map[place]*work{}
	var order []place
	for _, id := range batch.Findings {
		f := &l.b.Findings[slices.IndexFunc(l.b.Findings, func(f Finding) bool { return f.ID == id })]
		openOn(batch, f, func(in *Installed, site string) {
			k := place{component(f, in.Version), site}
			w := one[k]
			if w == nil {
				w = &work{label: f.label(), sites: []string{site}, versions: fleet.Spellings{}, updates: fleet.Spellings{}}
				one[k] = w
				order = append(order, k)
			}
			in.writtenOn(site, func(p Spelling) { w.versions.Add(p.Version, site) })
			if n := len(w.findings); n == 0 || w.findings[n-1] != f {
				w.findings, w.rows = append(w.findings, f), append(w.rows, nil)
			}
			n := len(w.rows) - 1
			w.rows[n] = append(w.rows[n], in)
		})
	}
	// What else is open there decides which version is enough.
	fixes := map[place][]string{}
	for i := range l.b.Findings {
		f := &l.b.Findings[i]
		if f.Severity == model.SeverityUnknown || f.Malicious {
			continue
		}
		openOn(batch, f, func(in *Installed, site string) {
			if k := (place{component(f, in.Version), site}); one[k] != nil && in.FixedVersion != nil {
				in.writtenOn(site, func(p Spelling) {
					fixes[k] = append(fixes[k], p.FixedVersion)
					if p.UpdateTo != "" {
						fixes[k] = append(fixes[k], p.UpdateTo)
					}
				})
			}
		})
	}
	// Then the sites where everything is the same together.
	var out []*work
	type group struct {
		component software
		target    advisory.VersionKey
		flags     goal
		details   string
	}
	same := map[group]*work{}
	for _, k := range order {
		w := one[k]
		w.goal = w.target(fixes[k])
		target := advisory.Key(k.component.typ, w.goal.version)
		for _, v := range fixes[k] {
			if advisory.Key(k.component.typ, v) == target {
				w.updates.Add(v, k.site)
			}
		}
		flags := w.goal
		flags.version = ""
		var key string
		for i, rows := range w.rows {
			key += "\x00" + w.findings[i].ID
			for _, in := range rows {
				key += fmt.Sprintf(" %p", in)
			}
		}
		g := group{k.component, target, flags, key}
		if x := same[g]; x != nil {
			for v := range w.versions {
				x.versions.Add(v, k.site)
			}
			for v := range w.updates {
				x.updates.Add(v, k.site)
			}
			x.sites = append(x.sites, w.sites...)
			continue
		}
		same[g] = w
		out = append(out, w)
	}
	for _, w := range out {
		typ := w.findings[0].ComponentType
		w.version = w.versions.Text(typ)
		if len(w.updates) > 0 {
			w.goal.version = w.updates.Text(typ)
		}
		w.update = w.goal.String()
		slices.Sort(w.sites)
		w.notes = w.remarks(0)
		for i := range w.findings {
			his := w.remarks(i)
			w.notes = slices.DeleteFunc(w.notes, func(n string) bool { return !slices.Contains(his, n) })
		}
	}
	return out
}

// remarks are the notes to the finding with this index.
func (w *work) remarks(i int) []string {
	var out []string
	for _, in := range w.rows[i] {
		for _, n := range in.notes(w.findings[i], false) {
			if !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
	}
	return out
}

// goal is what the data says about an update.
type goal struct {
	malicious bool
	version   string // "" when no fix is listed
	sure      bool   // the inventories say update_to for it, and it is high enough for every finding here
	someNoFix bool   // the advisory of some findings lists no fix
}

func (g goal) String() string {
	s := g.version
	switch {
	case g.malicious:
		return report.MaliciousAdvice
	case s == "":
		return "no fix listed"
	case !g.sure:
		s = "at least " + s
	}
	if g.someNoFix {
		s += " (some findings have no fix)"
	}
	return s
}

// target finds the version to update to. also are the fixes of the component's
// other open findings.
func (w *work) target(also []string) goal {
	typ, to, sure, noFix, highest := w.findings[0].ComponentType, "", true, false, ""
	higher := func(v string) {
		if highest == "" {
			highest = v
		} else {
			highest = advisory.HigherVersion(typ, highest, v)
		}
	}
	each := func(do func(in *Installed)) {
		for _, rows := range w.rows {
			for _, in := range rows {
				do(in)
			}
		}
	}
	for _, f := range w.findings {
		if f.Malicious {
			return goal{malicious: true}
		}
	}
	each(func(in *Installed) {
		if in.UpdateTo != "" {
			sure = sure && (to == "" || advisory.SameRelease(typ, to, in.UpdateTo))
			to = in.UpdateTo
			higher(to)
		}
	})
	each(func(in *Installed) {
		switch {
		case in.FixedVersion == nil:
			noFix = true
			return
		case in.UpdateTo == "":
			// A notice, which update_to does not speak for.
			fixed := *in.FixedVersion
			sure = sure && !in.BranchFix && to != "" && (advisory.SameRelease(typ, fixed, to) || advisory.HigherVersion(typ, fixed, to) == to)
		}
		higher(*in.FixedVersion)
	})
	if highest == "" {
		return goal{}
	}
	if sure = sure && to != ""; !sure {
		for _, v := range also {
			higher(v)
		}
		to = highest
	}
	return goal{version: to, sure: sure, someNoFix: noFix}
}

// line is a finding in the list, with the notes that not all of them have.
func (w *work) line(i int, withLink string) string {
	f := w.findings[i]
	s := report.SeverityLabel(f.Severity) + " " + withLink
	if f.Exploited == ExploitedYes {
		s += ", known to be exploited"
	}
	for _, n := range w.remarks(i) {
		if !slices.Contains(w.notes, n) {
			s += ", " + n
		}
	}
	return s
}

// overview is a batch in one line: what to do, with what, on how many sites.
// Components with a finding that attackers use come first.
func overview(batch Batch, ws []*work) string {
	const most = 3
	// The versions of a component that need the same update stand together.
	type step struct {
		update   string
		versions []string
	}
	var names []string
	steps, exploited := map[string][]step{}, map[string]bool{}
	for _, w := range ws {
		exploited[w.label] = exploited[w.label] || slices.ContainsFunc(w.findings, func(f *Finding) bool { return f.Exploited == ExploitedYes })
		to := steps[w.label]
		if to == nil {
			names = append(names, w.label)
		}
		i := slices.IndexFunc(to, func(s step) bool { return s.update == w.update })
		if i < 0 {
			i, to = len(to), append(to, step{update: w.update})
		}
		if !slices.Contains(to[i].versions, w.version) {
			to[i].versions = append(to[i].versions, w.version)
		}
		steps[w.label] = to
	}
	slices.SortStableFunc(names, func(a, b string) int {
		if exploited[a] == exploited[b] {
			return 0
		} else if exploited[a] {
			return -1
		}
		return 1
	})
	short := func(list []string, sep string) string {
		if more := len(list) - most; more > 0 {
			return strings.Join(list[:most], sep) + " and " + report.FormatInt(more) + " more"
		}
		return strings.Join(list, sep)
	}
	hidden := 0
	for _, n := range names[min(most, len(names)):] {
		if exploited[n] {
			hidden++
		}
	}
	note := ""
	if hidden > 0 {
		note = " (" + report.FormatInt(hidden) + " of them known to be exploited)"
	}
	var parts []string
	for _, n := range names {
		var to []string
		for _, s := range steps[n] {
			to = append(to, short(s.versions, ", ")+" -> "+s.update)
		}
		parts = append(parts, n+" "+short(to, " or "))
	}
	return batch.Action + ": " + short(parts, "; ") + note + ", " + plural(batch.SiteCount, "site", "sites")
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
	for _, d := range Doubts(l.b, l.a) {
		para(d, "  WARNING: ", "  ")
	}
	if len(l.a.Batches) > 0 {
		heading("IN SHORT")
	}
	work := make([][]*work, len(l.a.Batches))
	for i, batch := range l.a.Batches {
		work[i] = l.work(batch)
		para(overview(batch, work[i]), fmt.Sprintf("  %d. ", i+1), "     ")
	}
	for i, batch := range l.a.Batches {
		heading(fmt.Sprintf("%d. %s [%s, %s]", i+1, l.said(batch.Title), batch.Action, plural(batch.SiteCount, "site", "sites")))
		para(l.said(batch.Text), "   ", "   ")
		for _, w := range work[i] {
			o.WriteString("\n")
			para(w.label+" "+w.version+" -> "+w.update, "   ", "     ")
			for i, f := range w.findings {
				para("- "+w.line(i, f.advisoryName()), "     ", "       ")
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
	for _, s := range l.gaps() {
		para(s, "  - ", "    ")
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

// gaps are the warnings in words, with their sites. That some check could not
// finish is told for each check, with the reason.
func (l lister) gaps() []string {
	var out []string
	on := func(text string, sites []string) {
		out = append(out, text+" On "+plural(len(sites), "site", "sites")+": "+strings.Join(l.siteNames(sites), ", ")+".")
	}
	checks := l.b.Coverage.IncompleteChecks
	for _, w := range l.b.Coverage.Warnings {
		switch {
		case len(w.Sites) == 0:
			out = append(out, w.Text+" Number: "+report.FormatInt(w.Count)+".")
			continue
		case w.ID == WarnPartly && len(checks) > 0:
			for _, c := range checks {
				if c.Status != model.CheckFailed {
					on(report.CheckName(c.Check)+": not finished."+reasonsText(c), c.Sites)
				} else if failedChecks[c.Check] == "" {
					on(report.CheckName(c.Check)+": failed as a whole."+reasonsText(c), c.Sites)
				}
			}
			continue
		}
		failed := false
		for _, c := range checks {
			if c.Status == model.CheckFailed && failedChecks[c.Check] == w.ID {
				on(w.Text+reasonsText(c), c.Sites)
				failed = true
			}
		}
		if !failed {
			on(w.Text, w.Sites)
		}
	}
	if len(out) == 0 {
		out = append(out, noWarnings)
	}
	return append(out, "This list knows "+plural(l.b.Totals.Sites, "site", "sites")+". A site whose scan failed can be missing, and nothing here says so: compare the number with your own list, or let fleetrune scan-all --missing do it.")
}

func reasonsText(c IncompleteCheck) string {
	s := ""
	for _, r := range c.Reasons {
		if c.Check == model.CheckAdvisories && r == model.ReasonUndetermined {
			s += " Something could not be compared with the vulnerability data, or was missing in the lists."
			continue
		}
		s += " " + report.ReasonText(r)
	}
	return s
}

func (l lister) acceptedText(n int) string {
	return "Not in this list: findings that were accepted, " + times(n) + " (once for every site)."
}

func (l lister) markdown() []byte {
	var o strings.Builder
	fmt.Fprintf(&o, "# Work list for brief %s of %s\n\n_%s_\n\n%s\n", md(l.b.ID), md(l.b.MadeOn), md(workNote), md(l.said(l.a.Summary)))
	for _, d := range Doubts(l.b, l.a) {
		o.WriteString("\n**Warning:** " + md(d) + "\n")
	}
	if len(l.a.Batches) > 0 {
		o.WriteString("\n## In short\n\n")
	}
	work := make([][]*work, len(l.a.Batches))
	for i, batch := range l.a.Batches {
		work[i] = l.work(batch)
		fmt.Fprintf(&o, "%d. %s\n", i+1, md(tf.Capitalize(overview(batch, work[i]))))
	}
	for i, batch := range l.a.Batches {
		fmt.Fprintf(&o, "\n## %d. %s\n\n%s, %s. %s\n\n", i+1, md(l.said(batch.Title)), md(tf.Capitalize(batch.Action)), plural(batch.SiteCount, "site", "sites"), md(l.said(batch.Text)))
		t := tf.MarkdownTable{Headers: []string{"Component", "Installed", "Update to", "Findings", "Sites"}}
		for _, w := range work[i] {
			var fs []string
			for i, f := range w.findings {
				fs = append(fs, w.line(i, tf.MarkdownLink(f.advisoryName(), l.b.link(f))))
			}
			t.Add(md(w.label), md(w.version), md(strings.Join(append([]string{w.update}, w.notes...), "; ")), strings.Join(fs, "; "), md(strings.Join(l.siteNames(w.sites), ", ")))
		}
		t.Render(&o)
	}
	o.WriteString("\n## Not checked\n\n")
	for _, s := range l.gaps() {
		o.WriteString("- " + md(s) + "\n")
	}
	if n := l.b.Totals.Accepted; n > 0 {
		o.WriteString("\n" + md(l.acceptedText(n)) + "\n")
	}
	for _, a := range l.b.Attribution {
		o.WriteString("\n_Attribution required by the advisory data source: " + md(a) + "_\n")
	}
	return []byte(o.String())
}
