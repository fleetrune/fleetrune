package fleet

import (
	"slices"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

// TestFleetDiffCheckedLess: what the new scan checks less than the old one is
// told apart from what neither of them could check. Each case changes two equal
// complete scans.
func TestFleetDiffCheckedLess(t *testing.T) {
	type invs = *model.Inventory
	partial := func(in invs, i int, id, reason string, skipped ...model.SkippedCount) {
		in.Status = model.StatusPartial
		in.Checks[i] = chk(id, model.CheckPartial, reason)
		in.Checks[i].Skipped = append(in.Checks[i].Skipped, skipped...)
	}
	// undetermined: a must-use plugin without a version that has an advisory,
	// as on many Bedrock sites.
	undetermined := func(in invs, slugs ...string) {
		partial(in, 4, model.CheckAdvisories, model.ReasonUndetermined)
		for _, s := range slugs {
			in.Plugins = append(in.Plugins, pl(s, ""))
			in.Advisories.Undetermined = append(in.Advisories.Undetermined, model.ComponentRef{ComponentType: "plugin", Slug: s, EntryID: ptr(s + "/" + s + ".php")})
		}
	}
	plugins := func(in invs, reason string, skipped ...model.SkippedCount) {
		partial(in, 1, model.CheckPlugins, reason, skipped...)
	}
	links := func(n int) model.SkippedCount {
		return model.SkippedCount{Reason: model.ReasonSymlinkSkipped, Count: n}
	}
	packages := func(in invs) {
		in.Composer = []model.ComposerPackage{{Name: "a/b", Version: "1.0"}}
		in.ComposerAdvisories = meta(in.CollectedAt)
		in.Checks[3] = ok(model.CheckComposer)
	}
	for _, tc := range []struct {
		name   string
		change func(b, a invs)
		less   bool
		want   string // in the text of --new-only
	}{
		{"same component", func(b, a invs) { undetermined(b, "mu"); undetermined(a, "mu") }, false, "1 not fully checked, as in the old scan"},
		{"newly partial", func(_, a invs) { undetermined(a, "mu") }, true, "Only partly checked now (mu (plugin) has no usable version): acme."},
		{"another component", func(b, a invs) { undetermined(b, "mu"); undetermined(a, "mu", "lost") }, true, "Only partly checked now (lost (plugin) has no usable version): acme."},
		{"the same component, old data", func(b, a invs) {
			undetermined(b, "mu")
			undetermined(a, "mu")
			a.Advisories.Stale, a.Checks[4].Reason = true, ptr(model.ReasonMultipleReasons)
		}, false, "Checked now with data that is too old or has a date in the future, so recent vulnerabilities can be missing: acme. - Not fully checked, as in the old scan: acme."},
		{"the same component and an unknown reason", func(b, a invs) {
			undetermined(b, "mu")
			undetermined(a, "mu")
			a.Checks[4].Reason = ptr(model.ReasonMultipleReasons)
		}, true, "advisories check: multiple"},
		{"fewer components", func(b, a invs) { undetermined(b, "mu", "lost"); undetermined(a, "mu") }, false, "as in the old scan"},
		{"complete again", func(b, _ invs) { undetermined(b, "mu") }, false, "Nothing new (1 site compared)."},
		{"another reason", func(b, a invs) {
			undetermined(b, "mu")
			undetermined(a, "mu")
			plugins(a, model.ReasonUnreadable)
		}, true, "Only partly checked now (plugins check: unreadable): acme."},
		{"more links", func(b, a invs) {
			plugins(b, model.ReasonSymlinkSkipped, links(1))
			plugins(a, model.ReasonSymlinkSkipped, links(2))
		}, true, "plugins check: symlink_skipped"},
		{"the same links", func(b, a invs) {
			plugins(b, model.ReasonSymlinkSkipped, links(2))
			plugins(a, model.ReasonSymlinkSkipped, links(2))
		}, false, "as in the old scan"},
		{"one of several reasons is gone", func(b, a invs) {
			plugins(b, model.ReasonMultipleReasons, links(1))
			plugins(a, model.ReasonSymlinkSkipped, links(1))
		}, false, "as in the old scan"},
		{"partial, then failed", func(b, a invs) {
			plugins(b, model.ReasonUnreadable)
			plugins(a, model.ReasonUnreadable)
			a.Checks[1].Status = model.CheckFailed
		}, true, "plugins check: unreadable"},
		{"a list that ends earlier", func(b, a invs) {
			b.Plugins = append(b.Plugins, pl("late", "1.0"))
			plugins(b, model.ReasonDeadline)
			plugins(a, model.ReasonDeadline)
		}, true, "late (plugin) is not in the incomplete list"},
		{"removed from a full list", func(b, a invs) {
			b.Plugins = append(b.Plugins, pl("removed", "1.0"))
			for _, in := range []invs{b, a} {
				in.Plugins = append(in.Plugins, pl("odd", ""))
				plugins(in, model.ReasonUnknownVersion)
			}
		}, false, "as in the old scan"},
		{"no list now", func(b, _ invs) { withList(b) }, true, "Scanned now without --exploited"},
		{"no Composer data now", func(b, a invs) { packages(b); packages(a); a.ComposerAdvisories = nil }, true, "Composer packages listed but not checked now: acme."},
		{"only Composer data now", func(b, a invs) { packages(b); packages(a); a.Advisories = nil }, true, "Only Composer packages checked now, not core, plugins and themes: acme."},
		{"only Composer data in both", func(b, a invs) { packages(b); packages(a); a.Advisories, b.Advisories = nil, nil }, false, "as in the old scan"},
		{"a plugin with a finding is a link now, another link is gone", func(b, a invs) {
			b.Findings = append(b.Findings, cf7Crit("5.3.1"))
			b.Plugins = append(b.Plugins, pl("contact-form-7", "5.3.1"))
			plugins(b, model.ReasonSymlinkSkipped, links(1))
			plugins(a, model.ReasonSymlinkSkipped, links(1))
		}, true, "1 finding of the old scan could not be checked now, so not shown as resolved. Severity then: 1 critical. On: acme."},
		{"no composer.lock now", func(b, a invs) {
			packages(b)
			a.ComposerAdvisories = meta(newScan)
			a.Checks[3] = chk(model.CheckComposer, model.CheckSkipped, model.ReasonNotFound)
		}, true, "Composer packages no longer checked: acme."},
		{"no Composer data in both", func(b, a invs) {
			for _, in := range []invs{b, a} {
				packages(in)
				in.ComposerAdvisories = nil
			}
		}, false, "as in the old scan"},
		{"Composer data for the first time", func(_, a invs) { packages(a) }, false, "Nothing new (1 site compared)."},
		{"... with a finding", func(_, a invs) {
			packages(a)
			a.Findings = append(a.Findings, fd(TypeComposer, "a/b", "1.0", "GHSA-1", "high", "1.1", "", "B"))
		}, true, "Composer packages not compared, because the old scan did not check them: acme. ! 1 open finding could not be compared and may be new."},
		{"no result now", func(_, a invs) { a.Advisories, a.Findings = nil, nil }, true, "Not checked for vulnerabilities now: acme."},
		{"no result in both", func(b, a invs) { a.Advisories, a.Findings, b.Advisories, b.Findings = nil, nil, nil, nil }, false, "as in the old scan"},
	} {
		b, a := scanOf("acme", oldScan), scanOf("acme", newScan)
		tc.change(b, a)
		d := DiffFleets(sites(b), sites(a), false, nil)
		if got := d.Totals.CheckedLess == 1; got != tc.less {
			t.Errorf("%s: checked less %v; problems %q, new %q", tc.name, got, d.Sites[0].Problems, d.Sites[0].ProblemsNew)
		}
		if got := slices.ContainsFunc(d.Unanswered(), func(u SitesWithProblem) bool { return !u.Known }); got != tc.less {
			t.Errorf("%s: %+v", tc.name, d.Unanswered())
		}
		text := flat(rendered(t, d.Filter("", true), FormatText))
		if !strings.Contains(text, tc.want) || tc.less && strings.HasPrefix(text, "Nothing new") {
			t.Errorf("%s: want %q in:\n%s", tc.name, tc.want, text)
		}
		if n := len(d.Sites[0].Problems) - len(d.Sites[0].ProblemsNew); n > 0 {
			if full := flat(rendered(t, d, FormatText)); !strings.Contains(full, ", as in the old scan") || !strings.Contains(full, ": acme.") {
				t.Errorf("%s: without --new-only the gap is not named:\n%s", tc.name, full)
			}
		}
	}

	// A site of the old scan that is missing, or whose findings cannot be
	// checked now, and a new site that is only partly checked.
	lost := scanOf("lost", newScan)
	undetermined(lost, "contact-form-7")
	fresh := scanOf("fresh", newScan)
	undetermined(fresh, "mu")
	d := DiffFleets(sites(scanOf("gone", oldScan), scanOf("lost", oldScan, cf7Crit("5.3.1"))), sites(lost, fresh), false, nil)
	if d.Totals.CheckedLess != 3 {
		t.Errorf("%+v", d.Totals)
	}
	text := flat(rendered(t, d.Filter("", true), FormatText))
	for _, want := range []string{"Not scanned now: gone.", "Severity then: 1 critical. On: lost.", "Only partly checked now (contact-form-7 (plugin) has no usable version): lost.", "(mu (plugin) has no usable version): fresh."} {
		if !strings.Contains(text, want) {
			t.Errorf("lacks %q: %s", want, text)
		}
	}

	// Composer packages that are no longer listed are not resolved.
	b, a := scanOf("acme", oldScan, fd(TypeComposer, "a/b", "1.0", "GHSA-1", "high", "1.1", "", "B")), scanOf("acme", newScan)
	packages(b)
	a.ComposerAdvisories = meta(newScan)
	if d := DiffFleets(sites(b), sites(a), false, nil); d.Totals.Unsure != 1 || d.Totals.Resolved != 0 {
		t.Errorf("no composer.lock now: %+v", d.Totals)
	}
	// With a plugin whose version is odd, the list is still complete: a removed
	// plugin takes its findings with it.
	b, a = scanOf("acme", oldScan, cf7Crit("5.3.1")), scanOf("acme", newScan)
	a.Plugins = []model.Plugin{pl("odd", "")}
	plugins(a, model.ReasonUnknownVersion)
	if d := DiffFleets(sites(b), sites(a), false, nil); d.Totals.Unsure != 0 || d.Totals.Resolved != 1 {
		t.Errorf("removed plugin: %+v", d.Totals)
	}
}
