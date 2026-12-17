package fleet

import (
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
		for _, want := range []string{"so 4 plugins of the old scan were not seen. That is no proof that they were removed. On: acme, bakery.", "plugin foo", unseenMeansNote} {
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
