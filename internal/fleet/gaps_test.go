package fleet

import (
	"reflect"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

// TestListGap: a list is incomplete when something in the folder was not read.
// A component that is listed without a version is not missing from it.
func TestListGap(t *testing.T) {
	for _, tc := range []struct {
		name, check, status, reason string
		skipped                     []model.SkippedCount
		want                        string
	}{
		{"complete", model.CheckPlugins, model.CheckOK, "", nil, ""},
		{"a link", model.CheckPlugins, model.CheckPartial, model.ReasonSymlinkSkipped, nil, "symlink_skipped"},
		{"failed", model.CheckPlugins, model.CheckFailed, model.ReasonDeadline, nil, "deadline_exceeded"},
		{"no version", model.CheckPlugins, model.CheckPartial, model.ReasonUnknownVersion, nil, ""},
		{"theme with an odd parent", model.CheckThemes, model.CheckPartial, model.ReasonMalformed, nil, ""},
		{"package entry not parsed", model.CheckComposer, model.CheckPartial, model.ReasonMalformed, nil, "malformed"},
		{"several", model.CheckPlugins, model.CheckPartial, model.ReasonMultipleReasons,
			[]model.SkippedCount{{Reason: model.ReasonSymlinkSkipped, Count: 2}, {Reason: model.ReasonUnreadable, Count: 1}}, "symlink_skipped, unreadable"},
		{"several, none counted", model.CheckPlugins, model.CheckPartial, model.ReasonMultipleReasons, nil, "multiple"},
	} {
		i := inv("a", newScan, "6.8")
		for n := range i.Checks {
			if i.Checks[n].ID == tc.check {
				i.Checks[n] = model.Check{ID: tc.check, Status: tc.status, Reason: &tc.reason, Skipped: tc.skipped}
			}
		}
		if got := listGap(i, tc.check); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestFindNamesEveryGap: find reports the lists its type asks for, and only
// those; a site without a composer.lock has no packages to miss.
func TestFindNamesEveryGap(t *testing.T) {
	a := inv("a", newScan, "6.8")
	a.Plugins, a.Themes = nil, nil
	b := inv("b", newScan, "6.8")
	b.Composer = []model.ComposerPackage{cp("acme/lib", "1.0.0", model.ComposerRuntime)}
	b.Checks[1] = chk(model.CheckPlugins, model.CheckPartial, model.ReasonSymlinkSkipped)
	b.Checks[2] = chk(model.CheckThemes, model.CheckPartial, model.ReasonUnreadable)
	b.Checks[3] = chk(model.CheckComposer, model.CheckPartial, model.ReasonMalformed)
	c := inv("c", newScan, "6.8")
	c.Checks[3] = chk(model.CheckComposer, model.CheckSkipped, model.ReasonNotFound)
	for typ, want := range map[string][2]string{
		"plugin":   {"a plugins", "b plugins symlink_skipped"},
		"theme":    {"a themes", "b themes unreadable"},
		"composer": {"a composer, c composer", "b composer malformed"},
		"core":     {"", ""},
		"any":      {"a plugins, a themes, a composer", "b plugins symlink_skipped, b themes unreadable, b composer malformed"},
	} {
		q, err := ParseQuery(typ, "zzz*", "")
		if err != nil {
			t.Fatal(err)
		}
		r := Search(sites(a, b, c), q)
		var missing, incomplete []string
		for _, n := range r.NotChecked {
			missing = append(missing, n.Site+" "+n.List)
		}
		for _, n := range r.IncompleteLists {
			incomplete = append(incomplete, n.Site+" "+n.List+" "+n.Cause)
		}
		if got := [2]string{strings.Join(missing, ", "), strings.Join(incomplete, ", ")}; got != want {
			t.Errorf("%s: %q, want %q", typ, got, want)
		}
	}
}

// TestFindingsNothingChecked: without any site that was checked there is no
// sentence about sites that were.
func TestFindingsNothingChecked(t *testing.T) {
	a := inv("a", newScan, "6.8")
	a.Checks[4] = chk(model.CheckAdvisories, model.CheckSkipped, model.ReasonNoDataset)
	b := scanOf("b", newScan)
	// A failed check with an empty list of findings is no result either.
	c := scanOf("c", newScan)
	c.Status, c.Checks[4] = model.StatusPartial, chk(model.CheckAdvisories, model.CheckFailed, model.ReasonLimitReached)
	unchecked := []*model.Inventory{a, c}
	for _, f := range []Format{FormatText, FormatMarkdown} {
		if got := flat(rendered(t, Findings(sites(unchecked...), ""), f)); !strings.Contains(got, "Not checked for vulnerabilities: a, c.") || !strings.Contains(got, "No site was checked for vulnerabilities, so this says nothing.") || strings.Contains(got, "that were checked") {
			t.Errorf("%s: %s", f, got)
		}
		if got := flat(rendered(t, Findings(sites(a, b), ""), f)); !strings.Contains(got, "on the sites that were checked. This is not proof") {
			t.Errorf("%s: %s", f, got)
		}
	}
}

// TestMessagesAreBounded: stderr names ten sites and counts the rest, in
// natural order, and repeats nothing that --fail-on or every format says.
func TestMessagesAreBounded(t *testing.T) {
	var invs []*model.Inventory
	for _, n := range []string{"s10", "s2", "s1", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s11", "s12"} {
		i := inv(n, newScan, "6.8")
		i.Checks[4] = chk(model.CheckAdvisories, model.CheckSkipped, model.ReasonNoDataset)
		invs = append(invs, i)
	}
	l := Findings(sites(invs...), "")
	if got, want := Messages(l, false), []Message{{true, "Not checked for vulnerabilities: s1, s2, s3, s4, s5, s6, s7, s8, s9, s10 and 2 more."}}; !reflect.DeepEqual(got, want) {
		t.Errorf("%+v", got)
	}
	if got := Messages(l, true); len(got) != 0 {
		t.Errorf("with --fail-on: %+v", got)
	}
	b, a := scanOf("x", oldScan), scanOf("y", newScan)
	d := Diff(sites(b)[0], sites(a)[0])
	if len(d.Warnings) == 0 {
		t.Fatal("no warning about the labels")
	}
	for _, m := range Messages(d, false) {
		if m.Text == d.Warnings[0] {
			t.Errorf("printed twice: %q", m.Text)
		}
	}
}

func TestClientTotalsAfterFailedCheck(t *testing.T) {
	i := inv("shop", newScan, "6.8")
	i.Client, i.Status = "north", model.StatusPartial
	i.Checks[4] = chk(model.CheckAdvisories, model.CheckFailed, model.ReasonLimitReached)
	i.Findings = []model.Finding{}
	for name, build := range map[string]func(string, []Site) any{
		"summary":  func(_ string, group []Site) any { return Summary(group, testNow) },
		"findings": func(_ string, group []Site) any { return Findings(group, "") },
	} {
		c := ByClient(sites(i), nil, build).ByClient[0]
		if c.Open != nil || c.Accepted != nil {
			t.Errorf("%s: counts for a failed check", name)
		}
	}
}
