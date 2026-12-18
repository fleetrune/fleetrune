package brief

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
	tf "github.com/fleetrune/fleetrune/internal/report/textfmt"
)

// forClient has the warnings in words for the owner of a website. The empty ones are
// about the developer's own work, who is told instead, or make a report impossible,
// or the sentence needs more of the brief: see gapsForClient.
var forClient = map[string]string{
	WarnNotRead:         "",
	WarnEarlierOnly:     "",
	WarnNotChecked:      "",
	WarnOnlyComposer:    "WordPress itself, the plugins and the themes were not compared with the list of known vulnerabilities.",
	WarnComposerListed:  "The software packages that the website is built with (Composer packages) were not checked.",
	WarnCoreFailed:      "",
	WarnPluginsFailed:   "",
	WarnThemesFailed:    "",
	WarnComposerFailed:  "The list of the software packages that the website is built with (Composer packages) could not be read, so none of them was checked.",
	WarnPartly:          "",
	WarnCoreMissing:     "Vulnerabilities of WordPress itself may be missing in this report.",
	WarnNotCompared:     "Some software has a version that could not be compared. It may have a known vulnerability.",
	WarnNotFound:        "Some plugins or themes that should be there were not found, so they were not checked.",
	WarnStale:           "The list of known vulnerabilities was not up to date, so newer ones are missing.",
	WarnOldScan:         "The check is more than a week old. Updates and vulnerabilities since then are missing.",
	WarnFuture:          "The date of this check is not certain.",
	WarnComposerSkipped: "Software packages that some websites are built with (Composer packages) were not looked at.",
	WarnNoExploited:     "It was not checked which vulnerabilities are known to be used in attacks.",
	WarnOldExploited:    "The list of vulnerabilities that are known to be used in attacks was not up to date.",
	WarnSameName:        "",
	WarnEndsSoon:        "",
	WarnLeftOut:         "",
}

// forDeveloper are the warnings that a draft leaves out.
var forDeveloper = []string{WarnNotRead, WarnEarlierOnly, WarnSameName, WarnEndsSoon}

const (
	composerForClient = "the software packages that the website is built with (Composer packages)"
	clientNote        = "Only versions were compared. This does not tell whether a vulnerability can be used on this website, or whether the website was attacked."
)

// RefusedError says why there is no draft for a client, and what to do.
type RefusedError struct{ Problem, Hint string }

func (e *RefusedError) Error() string { return e.Problem }

// ClientReport prints an answer as a draft for the owner of one website, in
// Markdown. It refuses a brief that holds less than was found, or of a site where
// nothing was compared. internal has the warnings that the draft leaves out.
func ClientReport(b *Brief, a *Answer, names Names) (out []byte, internal []string, err error) {
	if len(b.Sites) != 1 {
		return nil, nil, &RefusedError{fmt.Sprintf("the brief has %s: a report for a client is about one", plural(len(b.Sites), "site", "sites")),
			"Make a brief of this client's inventory file only."}
	}
	if b.MinSeverity != model.SeverityUnknown || b.Totals.LeftOut > 0 {
		return nil, nil, &RefusedError{"the brief was made with --min-severity=" + b.MinSeverity + ", which can leave out findings that the client has to know about",
			"Make it again without --min-severity."}
	}
	areas := compared(b)
	if len(areas) == 0 {
		return nil, nil, &RefusedError{"nothing on this site was compared with a list of known vulnerabilities, so there is nothing to report to a client",
			"See the part coverage of the brief for the cause, and scan again."}
	}
	if bad := notForClient(b, a); len(bad) > 0 {
		return nil, nil, &RefusedError{"the texts are not for a client: " + strings.Join(bad, "; "), "Write them for somebody who does not know the brief and your own notes."}
	}

	var o strings.Builder
	name, site := "your website", b.Sites[0]
	if n := names[site.ID]; n != "" {
		name = n
	}
	fmt.Fprintf(&o, "# Security report for %s\n\nDate of the check: %s\n\n%s\n", md(name), md(site.Scanned), md(strings.TrimSpace(tf.Sanitize(a.Summary))))
	l := lister{b: b, a: a}
	for i, batch := range a.Batches {
		fmt.Fprintf(&o, "\n## %d. %s\n\n%s\n\n", i+1, md(l.said(batch.Title)), md(l.said(batch.Text)))
		t := tf.MarkdownTable{Headers: []string{"Software", "Installed", "Version with a fix", "What was found"}}
		for _, w := range l.work(batch) {
			var found []string
			for i := range w.findings {
				found = append(found, b.foundForClient(w, i))
			}
			t.Add(md(strings.Replace(w.label, "WordPress core", "WordPress", 1)), md(w.version), md(w.goal.forClient()), strings.Join(found, "; "))
		}
		t.Render(&o)
	}

	o.WriteString("\n## What was checked\n\n")
	para := func(s string) { o.WriteString("- " + md(s) + "\n") }
	claim, gaps := "Compared with a public list of known vulnerabilities: "+sentence(areas)+".", gapsForClient(b)
	if len(gaps) > 0 {
		claim += " The exceptions are named below."
	}
	para(claim)
	if b.Totals.Open == 0 && b.Totals.Accepted == 0 {
		para("No known vulnerabilities were found in what was checked.")
	}
	// Accepted findings only by their number: an acceptance that ended or is suspended
	// leaves its finding open, and in the tables.
	if n := b.Totals.Accepted; n > 0 {
		more := ""
		if b.Totals.Open > 0 {
			more = "more "
		}
		verb := "are"
		if n == 1 {
			verb = "is"
		}
		para(plural(n, more+"known vulnerability was", more+"known vulnerabilities were") + " assessed separately and " + verb + " not listed here.")
	}
	if !b.warned(WarnOnlyComposer) {
		for _, x := range []struct {
			n    *int
			name string
		}{{site.Plugins, "plugins"}, {site.Themes, "themes"}} {
			if x.n != nil && *x.n == 0 {
				para("No " + x.name + " were found on the website.")
			}
		}
	}
	para(clientNote)
	if len(gaps) > 0 {
		o.WriteString("\n## What was not checked\n\n")
		for _, s := range gaps {
			para(s)
		}
	}
	for _, s := range b.Attribution {
		o.WriteString("\n_" + md(s) + "_\n")
	}
	for _, w := range b.Coverage.Warnings {
		if slices.Contains(forDeveloper, w.ID) {
			internal = append(internal, w.ID)
		}
	}
	return []byte(o.String()), internal, nil
}

func (b *Brief) warned(id string) bool {
	return slices.ContainsFunc(b.Coverage.Warnings, func(w Warning) bool { return w.ID == id })
}

// compared lists what of the only site was compared with vulnerability data, empty
// when that is nothing. A kind is in it when at least one of it had a version that
// was compared (Site.Compared).
func compared(b *Brief) []string {
	names := map[string]string{KindWordPress: "WordPress itself", KindPlugins: "the plugins", KindThemes: "the themes", KindComposer: composerForClient}
	var out []string
	if b.Sites[0].Checked == CheckedNo {
		return nil
	}
	for _, k := range []string{KindWordPress, KindPlugins, KindThemes, KindComposer} {
		if slices.Contains(b.Sites[0].Compared, k) {
			out = append(out, names[k])
		}
	}
	return out
}

func sentence(names []string) string {
	if n := len(names) - 1; n > 0 {
		return strings.Join(names[:n], ", ") + " and " + names[n]
	}
	return names[0]
}

// gapsForClient says in plain words what was not checked.
func gapsForClient(b *Brief) []string {
	var out []string
	// How a check ended, and whether something was not there instead of unreadable.
	how, missing := map[string]string{}, map[string]bool{}
	for _, c := range b.Coverage.IncompleteChecks {
		how[c.Check], missing[c.Check] = c.Status, slices.Equal(c.Reasons, []string{model.ReasonNotFound})
	}
	site := b.Sites[0]
	if !b.warned(WarnOnlyComposer) || how[model.CheckCore] != "" {
		switch {
		case site.WordPress == nil && missing[model.CheckCore]:
			out = append(out, "The file with the version of WordPress was not found, so WordPress itself was not checked.")
		case site.WordPress == nil:
			out = append(out, "The version of WordPress could not be read, so WordPress itself was not checked.")
		case how[model.CheckCore] != "":
			out = append(out, "The check of WordPress itself could not be finished, so it may not have been checked completely.")
		}
	}
	unread := site.WordPress == nil
	for _, x := range []struct {
		check, name string
		n           *int
	}{{model.CheckPlugins, "plugins", site.Plugins}, {model.CheckThemes, "themes", site.Themes}} {
		switch {
		case x.n == nil && missing[x.check]:
			out = append(out, "The folder with the "+x.name+" was not found, so no "+x.name+" were checked.")
		case x.n == nil:
			out = append(out, "The "+x.name+" of the website could not be read, so none of them was checked.")
		case how[x.check] != "":
			out = append(out, "The check of the "+x.name+" could not be finished, so some of them may not have been checked.")
		}
		unread = unread || x.n == nil || how[x.check] != ""
	}
	if how[model.CheckComposer] == model.CheckPartial {
		out = append(out, "The check of "+composerForClient+" could not be finished, so some of them may not have been checked.")
	}
	unread = unread || how[model.CheckComposer] != ""
	for _, w := range b.Coverage.Warnings {
		if s := forClient[w.ID]; s != "" {
			out = append(out, s)
		}
	}
	// A list that could not be read leaves the vulnerability check unfinished too, and
	// so do versions that cannot be compared: those have a sentence already.
	for _, c := range b.Coverage.IncompleteChecks {
		explained := slices.Equal(c.Reasons, []string{model.ReasonUndetermined}) && (unread || b.warned(WarnNotCompared)) ||
			slices.Equal(c.Reasons, []string{model.ReasonNoDataset}) && b.warned(WarnOnlyComposer)
		if !slices.Contains([]string{model.CheckCore, model.CheckPlugins, model.CheckThemes, model.CheckComposer}, c.Check) && !explained {
			out = append(out, "The comparison with the list of known vulnerabilities could not be finished, so some may be missing in this report.")
			break
		}
	}
	return out
}

func (g goal) forClient() string {
	s := g.version
	switch {
	case g.malicious:
		return "none: it has to be removed"
	case s == "":
		return "none known"
	case !g.sure:
		s += " or newer, still to be confirmed"
	}
	if g.someNoFix {
		s += " (for some no fix is known)"
	}
	return s
}

// foundForClient is one finding in a cell of the table, as Markdown.
func (b *Brief) foundForClient(w *work, i int) string {
	f := w.findings[i]
	what, id := "possible vulnerability", ""
	if f.Malicious {
		what = "harmful software (malware)"
	}
	if f.CVE != nil {
		id = *f.CVE
	} else if b.link(f) != "" {
		id = "details"
	}
	s := what
	if id != "" {
		s += " " + tf.MarkdownLink(id, b.link(f))
	}
	if f.Severity == model.SeverityUnknown {
		s += ", severity not rated"
	} else {
		s += ", severity " + md(f.Severity)
	}
	if f.Exploited == ExploitedYes {
		s += ", known to be used in attacks on other websites"
	}
	if slices.ContainsFunc(w.rows[i], func(in *Installed) bool { return in.LowConfidence }) {
		s += ", perhaps about another product with this name"
	}
	return s
}

// Words about the developer's own work. "Brief" is an ordinary word too, as in "the
// brief outage", so it counts only where it can be nothing else. "Accepted" and
// "acceptance" are ordinary words as well ("card payments are accepted"): they count
// only when the brief has an accepted finding, now or earlier, and a risk, a finding,
// a vulnerability or a CVE number is at most three words away.
var (
	reInternal = regexp.MustCompile(`(?i)\bwork[ -]?lists?\b|\bbrief\.json\b|\baccept(s|ed|ing|ance of)? ((the|this|that|a|these|those) )?(risk|finding|vulnerabilit)[a-z]*|` +
		`\b(the|this|that|our|your) brief(s|'s)?( (says?|has|and|or|lists?|shows?|names?|tells?|is|was|does|knows?|for|from|of|with)\b|[^ 0-9A-Za-z]|$)`)
	reAccept = regexp.MustCompile(`(?i)\b(accepted|acceptances?)\b([^0-9a-z]+[0-9a-z]+){0,3}?[^0-9a-z]+(risks?|findings?|vulnerabilit[a-z]*|cve-[0-9])|` +
		`\b(risks?|findings?|vulnerabilit[a-z]*|cve-[0-9]+-[0-9]+)([^0-9a-z]+[0-9a-z]+){0,3}?[^0-9a-z]+(accepted|acceptances?)\b`)
	// A name that is an ordinary word is one of a component only next to a word like
	// "plugin" or a version.
	kindWords   = `(plug-?ins?|themes?|packages?|extensions?|add[- ]?ons?|modules?)`
	nextVersion = `(v?[0-9]+(\.[0-9]+)+|v[0-9]+)`
	dashes      = strings.NewReplacer(enDash, "-", emDash, "-")
)

// notForClient names what the texts of an answer say that a client cannot know: IDs
// of the brief, what only accepted findings have, and internal words.
func notForClient(b *Brief, a *Answer) []string {
	open, hidden := map[string]bool{}, map[string]bool{} // IDs, in lower case
	slugs := map[string]bool{}                           // whether an open finding has the component
	accepting := false
	for i := range b.Findings {
		f := &b.Findings[i]
		isOpen := len(f.openSites()) > 0
		ids := append([]string{}, f.OtherCVEs...)
		for _, id := range []*string{f.CVE, f.AdvisoryID} {
			if id != nil {
				ids = append(ids, *id)
			}
		}
		for _, id := range ids {
			if isOpen {
				open[strings.ToLower(id)] = true
			} else {
				hidden[strings.ToLower(id)] = true
			}
		}
		if f.ComponentType != model.ComponentCore {
			slugs[f.Slug] = slugs[f.Slug] || isOpen
		}
		for _, in := range f.Installed {
			accepting = accepting || in.AcceptedUntil != "" || in.AcceptanceExpired != "" || in.AcceptanceSuspended
		}
	}
	// The longest first: "forms-pro" is not a mention of "forms". A name of several
	// parts or with a digit is refused anywhere, in any spacing and letter case
	// ("Forms Pro", "FormsPro"; invisible characters are gone already). A name of one
	// word ("menu") only next to a word like "plugin" or a version.
	names := slices.SortedFunc(maps.Keys(slugs), func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(a, b)) })
	patterns, leaks := make([]*regexp.Regexp, len(names)), make([]*regexp.Regexp, len(names))
	for i, n := range names {
		parts := strings.FieldsFunc(n, func(r rune) bool { return strings.ContainsRune("-_ /", r) })
		for j := range parts {
			parts[j] = regexp.QuoteMeta(parts[j])
		}
		words := strings.Join(parts, `[-_ /]*`)
		anywhere := `(^|[^0-9a-z])` + words + `([^0-9a-z]|$)`
		patterns[i] = regexp.MustCompile(`(?i)` + anywhere)
		leak := `(^|[^0-9a-z])` + kindWords + `[ :("'\x60\[]*` + words + `([^0-9a-z]|$)|(^|[^0-9a-z])` + words + `[ :)"'\x60\],(]*(` + kindWords + `|` + nextVersion + `)([^0-9a-z]|$)`
		if len(parts) > 1 || hasDigit(n) {
			leak = anywhere
		}
		leaks[i] = regexp.MustCompile(`(?i)` + leak)
	}

	var bad []string
	check := func(where, s string) {
		s = strings.Join(strings.Fields(fold(tf.Sanitize(s))), " ")
		for _, at := range idsIn(s) {
			id := strings.ToLower(at.id)
			switch {
			case strings.HasPrefix(id, "site-") || strings.HasPrefix(id, "f-") || strings.HasPrefix(id, "b-"):
				bad = append(bad, where+" has a number of the brief, "+at.id)
			case hidden[id] && !open[id]:
				bad = append(bad, where+" names "+at.id+", which only an accepted finding has")
			}
		}
		if w := reInternal.FindString(s); w != "" {
			bad = append(bad, where+" has internal words, \""+w+"\"")
		} else if w := reAccept.FindString(s); accepting && w != "" {
			bad = append(bad, where+" has \""+w+"\", and the brief has accepted findings")
		}
		s = dashes.Replace(s)
		for i, p := range patterns {
			if !slugs[names[i]] && leaks[i].MatchString(s) {
				bad = append(bad, where+" names "+names[i]+", which only an accepted finding has")
			}
			s = p.ReplaceAllString(p.ReplaceAllString(s, "$1|$2"), "$1|$2")
		}
	}
	check("the summary", a.Summary)
	for i, x := range a.Batches {
		check(fmt.Sprintf("the title of batch %d", i+1), x.Title)
		check(fmt.Sprintf("the text of batch %d", i+1), x.Text)
	}
	return bad
}
