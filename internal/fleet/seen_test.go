package fleet

import (
	"slices"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
	tf "github.com/fleetrune/fleetrune/internal/report/textfmt"
)

// TestListComplete: what a missing component proves, for each state of a list.
func TestListComplete(t *testing.T) {
	for _, tc := range []struct {
		name   string
		want   bool
		change func(in *model.Inventory)
	}{
		{"complete", true, func(*model.Inventory) {}},
		{"empty", true, func(in *model.Inventory) { in.Themes = []model.Theme{} }},
		{"missing", false, func(in *model.Inventory) { in.Themes = nil }},
		{"version unknown", true, func(in *model.Inventory) {
			in.Checks[2] = chk(model.CheckThemes, model.CheckPartial, model.ReasonUnknownVersion)
		}},
		{"parent unknown", true, func(in *model.Inventory) {
			in.Checks[2] = chk(model.CheckThemes, model.CheckPartial, model.ReasonMalformed)
		}},
		{"a link", false, func(in *model.Inventory) {
			in.Checks[2] = chk(model.CheckThemes, model.CheckPartial, model.ReasonSymlinkSkipped)
		}},
		{"several reasons", false, func(in *model.Inventory) {
			in.Checks[2] = chk(model.CheckThemes, model.CheckPartial, model.ReasonMultipleReasons)
		}},
		{"failed, but with a list", false, func(in *model.Inventory) {
			in.Checks[2] = chk(model.CheckThemes, model.CheckFailed, model.ReasonDeadline)
		}},
		{"another list is incomplete", true, func(in *model.Inventory) {
			in.Checks[1] = chk(model.CheckPlugins, model.CheckPartial, model.ReasonSymlinkSkipped)
		}},
	} {
		in := siteWithAll("acme", newScan)
		tc.change(in)
		if got := listComplete(in, model.ComponentTheme); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
	in := siteWithAll("acme", newScan)
	in.Checks[3] = chk(model.CheckComposer, model.CheckPartial, model.ReasonMalformed) // an entry that could not be read
	if listComplete(in, TypeComposer) || listComplete(in, model.ComponentCore) {
		t.Error("packages or core")
	}
}

// TestFleetNotSeen: several sites share a line for an unreadable list, and
// --new-only says what is missing although it shows no components.
func TestFleetNotSeen(t *testing.T) {
	var old, now []*model.Inventory
	for _, name := range []string{"acme", "bakery", "clinic"} {
		b, a := siteWithAll(name, oldScan), siteWithAll(name, newScan)
		a.Status = model.StatusPartial
		if name == "clinic" { // foo is a link now
			a.Plugins, a.Findings = a.Plugins[:1], append(a.Findings[:1:1], a.Findings[2:]...)
			a.Checks[1] = chk(model.CheckPlugins, model.CheckPartial, model.ReasonSymlinkSkipped)
		} else {
			a.Plugins, a.Findings = nil, append(a.Findings[:1:1], a.Findings[2:]...)
			a.Checks[1] = chk(model.CheckPlugins, model.CheckFailed, model.ReasonUnreadable)
		}
		old, now = append(old, b), append(now, a)
	}
	d := DiffFleets(sites(old...), sites(now...), false, nil)
	if d.Totals.NotSeen != 5 || d.Totals.ComponentChanges != 0 || d.Totals.CheckedLess != 3 {
		t.Errorf("%+v", d.Totals)
	}
	for _, f := range []Format{FormatText, FormatMarkdown} {
		out := flat(rendered(t, d, f))
		for _, want := range []string{"so 4 plugins of the old scan were not seen. That is no proof that they were removed. On: acme, bakery.", map[Format]string{FormatText: "plugin foo", FormatMarkdown: "| foo (plugin) |"}[f], unseenMeansNote} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: lacks %q:\n%s", f, want, out)
			}
		}
		if strings.Contains(out, "akismet") {
			t.Errorf("%s: a row for a plugin of an unreadable list:\n%s", f, out)
		}
	}
	short := d.Filter("", true)
	if s := short.Sites[2]; len(s.NotSeen) != 0 || short.Totals.NotSeen != 5 || !strings.Contains(s.PartialCauseNew, "foo (plugin) is not in the incomplete list") {
		t.Errorf("--new-only: %+v", s)
	}
	if s := d.Sites[0].PartialCauseNew; s != "plugins check: unreadable" {
		t.Errorf("an unreadable list names its plugins: %q", s)
	}
}

// TestDiffPackageCase: a package whose name is written otherwise is the same.
func TestDiffPackageCase(t *testing.T) {
	b, a := siteWithAll("acme", oldScan), siteWithAll("acme", newScan)
	a.Composer[1].Name = "Twig/Twig"
	if d := Diff(sites(b)[0], sites(a)[0]); len(d.Added)+len(d.Removed) != 0 {
		t.Errorf("added %v, removed %v", d.Added, d.Removed)
	}
}

// TestRowTable: at any width nothing is dropped, and a cell that does not fit
// its column leaves the others in theirs.
func TestRowTable(t *testing.T) {
	table := componentTable("SITES")
	table.add([]tf.Cell{tf2("updated"), tf2("plugin a"), tf2(""), tf2("1.0"), tf2("1.1"), tf2("2 sites: one.example, two.example")})
	table.add([]tf.Cell{tf2("removed"), tf2("plugin a-name-that-is-longer-than-the-column"), tf2(""), tf2("9.9"), tf2(""), tf2("one.example")}, tf2("a note"))
	o := &textOut{width: 64}
	table.render(o)
	const want = `  CHANGE   COMPONENT             FROM  TO   SITES
  updated  plugin a              1.0   1.1  2 sites:
                                            one.example,
                                            two.example
  removed  plugin a-name-that-is-longer-than-the-column
                                 9.9        one.example
    a note
`
	if o.b.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", o.b.String(), want)
	}
	for width := 10; width <= 130; width++ {
		o := &textOut{width: width}
		table.render(o)
		out := o.b.String()
		got := strings.Join(strings.Fields(out), "")
		for _, w := range []string{"a-name-that-is-longer-than-the-column", "two.example", "anote", "9.9"} {
			if !strings.Contains(got, w) {
				t.Errorf("width %d: %q is missing:\n%s", width, w, out)
			}
		}
		for _, l := range strings.Split(out, "\n") {
			if len(l) > width {
				t.Errorf("width %d: %q", width, l)
			}
		}
	}
}

// TestUnreadListsApart: an incomplete list is not called unreadable, and the
// lines for different lists, causes and scans are not joined.
func TestUnreadListsApart(t *testing.T) {
	failed := func(in *model.Inventory, plugins bool, reason string) {
		in.Status = model.StatusPartial
		if plugins {
			in.Plugins, in.Checks[1] = nil, chk(model.CheckPlugins, model.CheckFailed, reason)
		} else {
			in.Themes, in.Checks[2] = nil, chk(model.CheckThemes, model.CheckFailed, reason)
		}
	}
	var old, now []*model.Inventory
	for i, name := range []string{"a", "b", "c", "d", "e"} {
		b, a := siteWithAll(name, oldScan), siteWithAll(name, newScan)
		switch i {
		case 0:
			failed(a, true, model.ReasonUnreadable)
		case 1:
			failed(a, false, model.ReasonUnreadable)
		case 2:
			failed(a, true, model.ReasonDeadline)
		case 3:
			failed(b, true, model.ReasonUnreadable)
		case 4:
			a.Status, a.Plugins = model.StatusPartial, a.Plugins[:1]
			a.Checks[1] = chk(model.CheckPlugins, model.CheckPartial, model.ReasonSymlinkSkipped)
		}
		old, now = append(old, b), append(now, a)
	}
	want := []string{
		"The plugin list could not be read now (unreadable), so 2 plugins of the old scan were not seen. That is no proof that they were removed. On: a.",
		"The theme list could not be read now (unreadable), so 2 themes of the old scan were not seen. That is no proof that they were removed. On: b.",
		"The plugin list could not be read now (deadline_exceeded), so 2 plugins of the old scan were not seen. That is no proof that they were removed. On: c.",
		"The plugin list could not be read before (unreadable), so 2 plugins of the new scan were not known then. That is no proof that they were added. On: d.",
	}
	if got := DiffFleets(sites(old...), sites(now...), false, nil).unreadNotices(); !slices.Equal(got, want) {
		t.Errorf("%s", strings.Join(got, "\n"))
	}
	if out := flat(rendered(t, Diff(sites(old[4])[0], sites(now[4])[0]), FormatText)); strings.Contains(out, "could not be read") ||
		!strings.Contains(out, `1 component of the "before" scan was not seen now, but the list it would be in is incomplete (plugins: symlink_skipped).`) {
		t.Errorf("incomplete list: %s", out)
	}
}

// TestNotSeenOrderAndNames: the new rows are in natural order, and hostile
// names cannot write to the terminal.
func TestNotSeenOrderAndNames(t *testing.T) {
	b, a := scanOf("acme", oldScan), scanOf("acme", newScan)
	b.Plugins = []model.Plugin{pl("shop-10", "1.0"), pl("shop-9", "1.0")}
	a.Plugins = []model.Plugin{}
	a.Status, a.Checks[1] = model.StatusPartial, chk(model.CheckPlugins, model.CheckPartial, model.ReasonSymlinkSkipped)
	for _, d := range []DiffResult{Diff(sites(b)[0], sites(a)[0]), Diff(sites(a)[0], sites(b)[0])} {
		if out := rendered(t, d, FormatText); strings.Index(out, "shop-9") > strings.Index(out, "shop-10") {
			t.Errorf("order:\n%s", out)
		}
	}
	table := componentTable("SITES")
	const evil = "a\x1b[31m\u202eb\nc"
	table.add([]tf.Cell{tf2(evil), tf2(evil), tf2(evil), tf2(evil), tf2(evil), tf2(evil)}, tf2(evil))
	for _, width := range []int{20, 100} {
		o := &textOut{width: width}
		table.render(o)
		if strings.ContainsAny(o.b.String(), "\x1b\u202e") {
			t.Errorf("width %d: %q", width, o.b.String())
		}
	}
}

// TestRowTableLastColumn: a long site name is not broken while the names can
// give way.
func TestRowTableLastColumn(t *testing.T) {
	const site = "a-site-with-a-very-long-name.example.com"
	table := componentTable("SITES")
	table.add([]tf.Cell{tf2("removed"), tf2("plugin a-rather-long-plugin-name"), tf2(""), tf2("1.0"), tf2(""), tf2(site)})
	table.add([]tf.Cell{tf2("updated"), tf2("plugin b"), tf2(""), tf2("1.0"), tf2("1.1"), tf2(site)})
	o := &textOut{width: 80}
	table.render(o)
	if !strings.Contains(o.b.String(), "1.0   1.1  "+site+"\n") {
		t.Errorf("\n%s", o.b.String())
	}
}

// TestFindingTableLongID: one long ID goes on a line of its own and leaves the
// other rows as they are.
func TestFindingTableLongID(t *testing.T) {
	table := findingTable()
	table.add([]tf.Cell{tf2("not checked now"), tf2("critical"), tf2("plugin acme-premium"), tf2("00000000-0000-4000-8000-000000000011")}, tf2("One"))
	table.add([]tf.Cell{tf2("not checked now"), tf2("high"), tf2("plugin agency-tools"), tf2("CVE-2026-90010")}, tf2("Two"))
	o := &textOut{width: 80}
	table.render(o)
	const want = `  CHANGE           SEVERITY  COMPONENT            ADVISORY
  not checked now  critical  plugin acme-premium
    00000000-0000-4000-8000-000000000011
    One
  not checked now  high      plugin agency-tools  CVE-2026-90010
    Two
`
	if o.b.String() != want {
		t.Errorf("\n%s", o.b.String())
	}
}

// TestRowTableWidths: only names and the last column give way.
func TestRowTableWidths(t *testing.T) {
	table := componentTable("SITES")
	line := []tf.Cell{tf2("not known before"), tf2("plugin a-rather-long-plugin-name"), tf2(""), tf2("10.10.10-beta2-59200"), tf2(""), tf2("one.example, two.example")}
	table.add(line)
	if got := table.widths([]rowLine{{}, {cells: line}}, 50); !slices.Equal(got, []int{len("not known before"), rowMinLong, 0, len("10.10.10-beta2-59200"), 0, rowMinLast}) {
		t.Error(got)
	}
}
