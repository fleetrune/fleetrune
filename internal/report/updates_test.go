package report

import (
	"fmt"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/model"
)

func vf(typ, slug, entry, installed, id, sev, fixed string) model.Finding {
	f := model.Finding{ComponentType: typ, Slug: slug, InstalledVersion: installed, AdvisoryID: id, Title: "T " + id,
		Severity: sev, Source: "wordfence", Confidence: model.ConfidenceSlugAndVersion}
	if entry != "" {
		f.EntryID = &entry
	}
	if fixed != "" {
		f.FixedVersion = &fixed
	}
	return f
}

// neglected is a site with many findings: core 5.8 with one finding without
// a fix, a plugin with seven findings, a theme that has only an unfixed one.
func neglected() *model.Inventory {
	inv := completeWithFindings()
	inv.WordPress.Version = model.Str("5.8")
	inv.Plugins = []model.Plugin{{Slug: "forms", EntryID: "forms/forms.php", Version: model.Str("1.0"), Kind: model.PluginStandard, OriginHint: model.OriginUnknown}}
	inv.Themes = []model.Theme{{Slug: "oldtheme", Version: model.Str("2.0")}}
	inv.Advisories.Undetermined = []model.ComponentRef{}
	inv.Findings = []model.Finding{
		vf("core", "wordpress", "", "5.8", "c1", "high", "5.8.3"),
		vf("core", "wordpress", "", "5.8", "c2", "medium", "5.8.12"),
		vf("core", "wordpress", "", "5.8", "c3", "medium", ""),
		vf("plugin", "forms", "forms/forms.php", "1.0", "p1", "critical", "1.9"),
		vf("plugin", "forms", "forms/forms.php", "1.0", "p2", "critical", "1.10"),
		vf("plugin", "forms", "forms/forms.php", "1.0", "p3", "critical", "1.2"),
		vf("plugin", "forms", "forms/forms.php", "1.0", "p4", "critical", "1.2"),
		vf("plugin", "forms", "forms/forms.php", "1.0", "p5", "high", "1.2"),
		vf("plugin", "forms", "forms/forms.php", "1.0", "p6", "high", "1.2"),
		vf("plugin", "forms", "forms/forms.php", "1.0", "p7", "unknown", "3.0"),
		vf("theme", "oldtheme", "", "2.0", "t1", "low", ""),
	}
	return inv
}

func squash(s string) string { return strings.Join(strings.Fields(s), " ") }

// TestUpdateTable: the report starts with what to do per component, worst
// first. "Update to" is the highest fixed version by PHP ordering (1.10, not
// 1.9), informational notices do not raise it, and it is "at least" unless
// the matcher confirmed the version is outside every matched range.
func TestUpdateTable(t *testing.T) {
	inv := neglected()
	forms := "forms/forms.php"
	verified := []advisory.UpdateTarget{
		{Component: model.ComponentRef{ComponentType: "plugin", Slug: "forms", EntryID: &forms}, Installed: "1.0", Version: "1.10"},
		{Component: model.ComponentRef{ComponentType: "core", Slug: "wordpress"}, Installed: "5.8", Version: "5.8.11"}, // another version: not a confirmation
	}
	text := string(render(t, inv, FormatText, Options{Updates: verified}))
	md := string(render(t, inv, FormatMarkdown, Options{Updates: verified}))

	rows := []string{"forms (plugin) 1.0 4 2 0 0 0 1.10", "WordPress core 5.8 0 1 2 0 1 at least 5.8.12", "oldtheme (theme) 2.0 0 0 0 1 1 no fix listed"}
	last := -1
	for _, want := range rows {
		i := strings.Index(squash(text), want)
		if i < 0 || i < last {
			t.Errorf("text: row %q missing or out of order:\n%s", want, text)
		}
		last = i
	}
	for _, want := range []string{
		"| forms (plugin) | 1.0 | 4 | 2 | 0 | 0 | 0 | 1.10 |",
		"| WordPress core | 5.8 | 0 | 1 | 2 | 0 | 1 | at least 5.8.12 |",
		"| oldtheme (theme) | 2.0 | 0 | 0 | 0 | 1 | 1 | no fix listed |",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown: row %q missing:\n%s", want, md)
		}
	}
	const head = "10 possible known vulnerabilities in 3 components: 4 critical, 3 high, 2 medium, 1 low (2 without a fix), plus 1 informational notice"
	for name, out := range map[string]string{"text": text, "markdown": strings.ReplaceAll(md, `\`, "")} {
		if !strings.Contains(squash(out), head) {
			t.Errorf("%s: headline lacks %q:\n%s", name, head, out)
		}
		if !strings.Contains(squash(out), "at least") || !strings.Contains(out, "may still") {
			t.Errorf("%s: the meaning of \"at least\" is not explained", name)
		}
	}
}

// TestUpdateCells: what the cell says for each answer of the matcher, and that an answer
// about other findings than those in the row is not used.
func TestUpdateCells(t *testing.T) {
	fs := []model.Finding{vf("core", "wordpress", "", "5.8", "c1", "high", "5.8.3"), vf("core", "wordpress", "", "5.8", "c2", "high", "5.9")}
	target := func(version, instead string, state advisory.TargetState) []advisory.UpdateTarget {
		return []advisory.UpdateTarget{{Component: model.ComponentRef{ComponentType: "core", Slug: "wordpress"}, Installed: "5.8", Version: version, Instead: instead, State: state}}
	}
	for _, c := range []struct {
		targets    []advisory.UpdateTarget
		want, note string
	}{
		{target("5.9", "", advisory.Clean), "5.9", ""},
		{target("6.0", "5.9", advisory.Clean), "6.0, not 5.9", `after "not"`},
		{target("5.9", "", advisory.Unfixed), "at least 5.9", "one without a fix covers it"},
		{target("6.0", "5.9", advisory.Unfixed), "at least 6.0, not 5.9", "one without a fix covers it"},
		{target("5.9", "", advisory.Uncertain), "at least 5.9", AtLeastMeaning},
		{target("5.9", "", advisory.NoneKnown), "later than 5.9", `"later than"`},
		{nil, "at least 5.9", AtLeastMeaning},
		// The finding that needs 6.0 is accepted and not in the row.
		{target("6.0", "", advisory.Clean), "at least 5.9", AtLeastMeaning},
		{target("6.1", "6.0", advisory.Clean), "at least 5.9", AtLeastMeaning},
	} {
		us := componentUpdates(fs, false, c.targets)
		note := updateNote(us)
		if len(us) != 1 || us[0].to() != c.want || !strings.Contains(note, c.note) || strings.Contains(note, "Where it says") != (strings.Contains(c.want, "at least") || strings.Contains(c.want, "later")) {
			t.Errorf("%+v: %q, want %q; %s", c.targets, us[0].to(), c.want, note)
		}
	}
}

// TestFindingsCut: text shows at most three findings per component, says how
// many of each severity are hidden, and --all-findings shows them all.
// Markdown and JSON always hold every finding.
func TestFindingsCut(t *testing.T) {
	inv := neglected()
	text := string(render(t, inv, FormatText, Options{}))
	for _, id := range []string{"p1", "p2", "p3", "c1", "c2", "c3", "t1"} {
		if !strings.Contains(text, "T "+id) {
			t.Errorf("finding %s is missing:\n%s", id, text)
		}
	}
	for _, id := range []string{"p4", "p5", "p6", "p7"} {
		if strings.Contains(text, "T "+id) {
			t.Errorf("finding %s is not cut", id)
		}
	}
	const more = "… and 4 more for forms (plugin): 1 critical, 2 high, 1 informational; use --all-findings or --format=json"
	if strings.Count(squash(text), more) != 1 || strings.Count(text, "… and ") != 1 {
		t.Errorf("want exactly the line %q:\n%s", more, text)
	}
	all := string(render(t, inv, FormatText, Options{AllFindings: true}))
	js := string(render(t, inv, FormatJSON, Options{}))
	md := string(render(t, inv, FormatMarkdown, Options{}))
	for _, f := range inv.Findings {
		for name, out := range map[string]string{"--all-findings": all, "json": js, "markdown": md} {
			if !strings.Contains(out, "T "+f.AdvisoryID) {
				t.Errorf("%s: finding %s is missing", name, f.AdvisoryID)
			}
		}
	}
	if strings.Contains(all, "… and ") {
		t.Error("--all-findings still cuts")
	}
	// Exactly three is not cut.
	inv.Findings = inv.Findings[:3]
	if strings.Contains(string(render(t, inv, FormatText, Options{})), "… and ") {
		t.Error("three findings were cut")
	}
}

// TestNoDoubleBlankLines: sections that are left out leave no gap.
func TestNoDoubleBlankLines(t *testing.T) {
	inv := neglected()
	inv.Findings = inv.Findings[:3]
	for _, i := range []*model.Inventory{inv, neglected(), completeWithFindings(), completeNoDataset()} {
		if out := string(render(t, i, FormatText, Options{})); strings.Contains(out, "\n\n\n") {
			t.Errorf("double blank line in:\n%s", out)
		}
	}
}

// TestReportLengthBounded: the default text report grows with the number of
// components, not findings.
func TestReportLengthBounded(t *testing.T) {
	inv := neglected()
	short := strings.Count(string(render(t, inv, FormatText, Options{})), "\n")
	for i := 0; i < 300; i++ {
		inv.Findings = append(inv.Findings, vf("core", "wordpress", "", "5.8", fmt.Sprintf("x%03d", i), "medium", "5.8.2"))
	}
	if long := strings.Count(string(render(t, inv, FormatText, Options{})), "\n"); long > short+5 {
		t.Errorf("300 more findings add %d lines", long-short)
	}
}

// confirmedUpdates are what the matcher would confirm for the golden
// fixtures, except gravityforms: its row shows the "at least" wording.
var confirmedUpdates = func() []advisory.UpdateTarget {
	cf7, woo := "contact-form-7/contact-form-7.php", "woocommerce/woocommerce.php"
	return []advisory.UpdateTarget{
		{Component: model.ComponentRef{ComponentType: "plugin", Slug: "contact-form-7", EntryID: &cf7}, Installed: "5.3.1", Version: "5.3.2"},
		{Component: model.ComponentRef{ComponentType: "plugin", Slug: "woocommerce", EntryID: &woo}, Installed: "8.2.0", Version: "8.2.1"},
	}
}()
