package brief

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
	tf "github.com/fleetrune/fleetrune/internal/report/textfmt"
)

// forClient has every warning in words for the owner of a website. The empty ones
// are about the developer's own work, so the developer is told instead.
var forClient = map[string]string{
	WarnNotRead:         "",
	WarnEarlierOnly:     "",
	WarnNotChecked:      "The software of the website was not compared with the list of known vulnerabilities.",
	WarnOnlyComposer:    "WordPress itself, the plugins and the themes were not compared with the list of known vulnerabilities.",
	WarnComposerListed:  "Some software packages that the website is built with (Composer packages) were not checked.",
	WarnCoreFailed:      "WordPress itself could not be read, so it was not checked.",
	WarnPluginsFailed:   "The plugins of the website could not be read, so none of them was checked.",
	WarnThemesFailed:    "The themes of the website could not be read, so none of them was checked.",
	WarnComposerFailed:  "The list of the software packages that the website is built with (Composer packages) could not be read, so none of them was checked.",
	WarnPartly:          "A part of the check could not be finished, so something may be missing in this report.",
	WarnCoreMissing:     "Vulnerabilities of WordPress itself may be missing in this report.",
	WarnNotCompared:     "Some software has a version that could not be compared. It may have a known vulnerability.",
	WarnNotFound:        "Some plugins or themes that should be there were not found, so they were not checked.",
	WarnStale:           "The list of known vulnerabilities was not up to date, so newer ones are missing.",
	WarnOldScan:         "The check is more than a week old. Updates and vulnerabilities since then are missing.",
	WarnFuture:          "The date of this check is not certain.",
	WarnComposerSkipped: "Software packages that some websites are built with (Composer packages) were not looked at.",
	WarnNoExploited:     "It was not checked which of the vulnerabilities are known to be used in attacks.",
	WarnOldExploited:    "The list of vulnerabilities that are known to be used in attacks was not up to date.",
	WarnSameName:        "",
	WarnEndsSoon:        "",
	WarnLeftOut:         "Less severe vulnerabilities are left out of this report.",
}

const clientNote = "The versions of the software were compared with a public list of known vulnerabilities. " +
	"This does not tell whether a vulnerability can be used on this website, or whether the website was attacked."

// ClientReport prints an answer as a draft for the owner of one website, in
// Markdown. It has no IDs of the brief and nothing about accepted findings. internal
// has the warnings that it leaves out, for the developer.
func ClientReport(b *Brief, a *Answer, names Names) (out []byte, internal []string, err error) {
	if len(b.Sites) != 1 {
		return nil, nil, fmt.Errorf("the brief has %s: a report for a client is about one", plural(len(b.Sites), "site", "sites"))
	}
	texts := []string{a.Summary}
	for _, x := range a.Batches {
		texts = append(texts, x.Title+"\n"+x.Text)
	}
	var bad []string
	for i, s := range texts {
		where := "the summary"
		if i > 0 {
			where = fmt.Sprintf("batch %d", i)
		}
		for _, at := range idsIn(fold(tf.Sanitize(s))) {
			if l := strings.ToLower(at.id); strings.HasPrefix(l, "site-") || strings.HasPrefix(l, "f-") || strings.HasPrefix(l, "b-") {
				bad = append(bad, where+" names "+at.id)
			}
		}
	}
	if len(bad) > 0 {
		return nil, nil, errors.New("a client cannot know the numbers of the brief: " + strings.Join(bad, ", "))
	}

	var o strings.Builder
	name := "your website"
	if n := names[b.Sites[0].ID]; n != "" {
		name = n
	}
	fmt.Fprintf(&o, "# Security report for %s\n\nDate of the check: %s\n\n%s\n", md(name), md(b.Sites[0].Scanned), md(strings.TrimSpace(tf.Sanitize(a.Summary))))
	l := lister{b: b, a: a}
	for i, batch := range a.Batches {
		fmt.Fprintf(&o, "\n## %d. %s\n\n%s\n\n", i+1, md(l.said(batch.Title)), md(l.said(batch.Text)))
		t := tf.MarkdownTable{Headers: []string{"Software", "Installed", "Version with the fix", "Possible known vulnerabilities"}}
		for _, w := range l.work(batch) {
			var fs []string
			for i, f := range w.findings {
				id := "without a CVE number"
				if f.CVE != nil {
					id = *f.CVE
				}
				s := tf.MarkdownLink(id, b.link(f)) + " (" + report.SeverityLabel(f.Severity)
				if f.Exploited == ExploitedYes {
					s += ", known to be used in attacks on other websites"
				}
				for _, in := range w.rows[i] {
					if in.LowConfidence {
						s += ", perhaps about another product with this name"
						break
					}
				}
				fs = append(fs, s+")")
			}
			label := strings.Replace(w.label, "WordPress core", "WordPress", 1)
			t.Add(md(label), md(w.version), md(w.update), strings.Join(fs, "; "))
		}
		t.Render(&o)
	}
	if len(a.Batches) == 0 && b.Sites[0].Checked != CheckedNo && b.Totals.Accepted == 0 && b.Totals.LeftOut == 0 {
		o.WriteString("\nNo known vulnerabilities were found in what was checked.\n")
	}
	o.WriteString("\n## What was not checked\n\n")
	for _, w := range b.Coverage.Warnings {
		if s := forClient[w.ID]; s != "" && (w.ID != WarnPartly || !onlyFailed(b)) {
			o.WriteString("- " + md(s) + "\n")
		} else if s == "" {
			internal = append(internal, w.ID)
		}
	}
	o.WriteString("- " + md(clientNote) + "\n")
	for _, s := range b.Attribution {
		o.WriteString("\n_" + md(s) + "_\n")
	}
	return []byte(o.String()), internal, nil
}

// onlyFailed tells that every unfinished check has a sentence of its own. A list that
// could not be read leaves the vulnerability check unfinished too.
func onlyFailed(b *Brief) bool {
	uncompared := slices.ContainsFunc(b.Coverage.Warnings, func(w Warning) bool { return w.ID == WarnNotCompared })
	for _, c := range b.Coverage.IncompleteChecks {
		if c.Check == model.CheckAdvisories && slices.Equal(c.Reasons, []string{model.ReasonUndetermined}) && !uncompared {
			continue
		}
		if c.Status != model.CheckFailed || failedChecks[c.Check] == "" {
			return false
		}
	}
	return len(b.Coverage.IncompleteChecks) > 0
}
