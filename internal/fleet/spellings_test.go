package fleet

import (
	"slices"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

func spellingSites() []Site {
	a, b := scanOf("one", oldScan), scanOf("two", newScan)
	a.ScannerVersion, b.ScannerVersion = "0.3.1", "0.3.1"
	a.WordPress.Version, b.WordPress.Version = ptr("6.9"), ptr("6.9.0")
	a.Plugins, b.Plugins = []model.Plugin{pl("forms", "v3.4.1")}, []model.Plugin{pl("forms", "3.4.1")}
	a.Themes, b.Themes = []model.Theme{th("base", "2.0")}, []model.Theme{th("base", "2.0.0")}
	return sites(a, b)
}

func TestSpellings(t *testing.T) {
	ss := spellingSites()
	p := pl("forms", "V.3.4.1")
	p.EntryID = "forms/other.php"
	ss[0].Inv.Plugins = append(ss[0].Inv.Plugins, p)
	for range 2 {
		got := Components(ss, false).Components[0]
		if got.Drift() || len(got.Versions) != 1 || deref(got.Versions[0].Version) != "3.4.1" || got.Versions[0].Count != 2 || !slices.Equal(got.Versions[0].Sites, []string{"one", "two"}) {
			t.Errorf("plugin: %+v", got)
		}
		if drift := Components(ss, true).Components; len(drift) != 1 || drift[0].Slug != "base" {
			t.Errorf("drift: %+v", drift)
		}
		if v := Summary(ss, testNow).CoreVersions; len(v) != 1 || v[0].Count != 2 {
			t.Errorf("core: %+v", v)
		}
		for _, format := range []Format{FormatText, FormatMarkdown, FormatCSV, FormatJSON} {
			out := rendered(t, Components(ss, false), format)
			for _, v := range []string{"V.3.4.1", "v3.4.1", "2.0.0"} {
				if !strings.Contains(out, v) {
					t.Errorf("%s missing from %s", v, out)
				}
			}
		}
		slices.Reverse(ss)
	}
}

func TestSpellingDiff(t *testing.T) {
	ss := spellingSites()
	ss[1].Name = ss[0].Name
	ss[1].Inv.Label = ss[0].Inv.Label
	d := Diff(ss[0], ss[1])
	if d.Core != nil || len(d.Updated) != 1 || d.Updated[0].Slug != "base" || d.Updated[0].Direction != "" {
		t.Errorf("updates: %+v, %+v", d.Core, d.Updated)
	}
	f := DiffFleets(ss[:1], ss[1:], false, nil)
	if f.Totals.ComponentChanges != 1 {
		t.Errorf("totals: %+v", f.Totals)
	}
	for _, v := range []any{d, f} {
		for _, format := range []Format{FormatText, FormatMarkdown, FormatCSV, FormatJSON} {
			out := strings.ToLower(rendered(t, v, format))
			if !strings.Contains(out, "spelling") || !strings.Contains(out, "v3.4.1") || !strings.Contains(out, "6.9.0") {
				t.Errorf("missing spellings: %s", out)
			}
		}
	}
}

func TestSpellingOrder(t *testing.T) {
	for _, tc := range []struct {
		filter, typ, v string
		want           bool
	}{
		{"=V.3.4.1", "plugin", "3.4.1", true}, {"=6.9", "core", "6.9-src", true}, {"=1.0-beta2", "theme", "1.0b2", true},
		{">1", "plugin", "trunk", false}, {"<1", "theme", "trunk", false}, {"!=1", "plugin", "", false},
		{"<1", "composer", "dev-main", false}, {"=1.0", "composer", "1.0+build", true},
	} {
		c, err := ParseConstraint(tc.filter)
		if err != nil || c.Match(tc.typ, tc.v) != tc.want {
			t.Errorf("%+v: %v", tc, err)
		}
	}
	b, a := scanOf("one", oldScan), scanOf("one", newScan)
	b.Composer = []model.ComposerPackage{cp("example/lib", "dev-main", model.ComposerRuntime)}
	a.Composer = []model.ComposerPackage{cp("example/lib", "1.2", model.ComposerRuntime)}
	d := Diff(sites(b)[0], sites(a)[0])
	if len(d.Updated) != 1 || d.Updated[0].Direction != "" || !strings.Contains(rendered(t, d, FormatText), "not comparable") {
		t.Errorf("branch: %+v", d.Updated)
	}
	q, _ := ParseQuery("composer", "example/lib", ">2")
	if hits := Find(sites(b), q); len(hits) != 1 || !hits[0].VersionUnknown || !strings.Contains(hitNote(hits[0]), "not comparable") {
		t.Errorf("branch: %+v", hits)
	}
}

func TestSpellingsGolden(t *testing.T) {
	ss := spellingSites()
	for _, f := range formats {
		golden(t, "spellings."+f.ext, Components(ss, false), f.f, f.o)
	}
}

func TestSpellingsAcrossSites(t *testing.T) {
	a, b := scanOf("one", oldScan), scanOf("two", oldScan)
	c, d := scanOf("one", newScan), scanOf("two", newScan)
	for i, inv := range []*model.Inventory{a, b, c, d} {
		inv.Plugins = []model.Plugin{pl("forms", []string{"v1.1", "1.1", "2.1", "V2.1"}[i])}
	}
	diff := DiffFleets(sites(a, b), sites(c, d), false, nil)
	if got := diff.componentChanges(); len(got) != 1 || len(got[0].sites) != 2 {
		t.Errorf("changes: %+v", got)
	}
	for _, format := range []Format{FormatText, FormatMarkdown} {
		if out := rendered(t, diff, format); !strings.Contains(out, "v1.1") || !strings.Contains(out, "V2.1") {
			t.Errorf("missing versions: %s", out)
		}
	}
	a = scanOf("one", oldScan, fd("plugin", "forms", "1.1", "wf-1", "high", "v3.4.1", "", "Forms"))
	b = scanOf("two", oldScan, fd("plugin", "forms", "1.1", "wf-1", "high", "3.4.1", "", "Forms"))
	out := rendered(t, Findings(sites(a, b), ""), FormatText)
	if strings.Count(out, "fixed in") != 1 || !strings.Contains(out, "also written v3.4.1") || !strings.Contains(out, "forms (plugin) · fixed in 3.4.1") {
		t.Errorf("fixes: %s", out)
	}
}

func TestUpdateSpellings(t *testing.T) {
	a := advisedSite("one", model.UpdateAdvice{Version: "v1.7", InsteadOf: ptr("v1.5"), State: model.AdviceClean}, "v1.5")
	b := advisedSite("two", model.UpdateAdvice{Version: "1.7", InsteadOf: ptr("1.5"), State: model.AdviceClean}, "1.5")
	valid(t, a, b)
	summary := Summary(sites(a, b), testNow)
	if e := summary.TopComponents[0]; e.UpdateTo == nil || updateText(e) != "1.7 (also written v1.7), not 1.5 (also written v1.5)" {
		t.Errorf("target: %q, confirmed %v", updateText(e), e.UpdateTo != nil)
	}
	out := rendered(t, summary, FormatJSON)
	if !strings.Contains(out, "v1.5") || !strings.Contains(out, "v1.7") {
		t.Errorf("missing versions: %s", out)
	}
}

func TestTiedWords(t *testing.T) {
	a, b := scanOf("one", oldScan), scanOf("one", newScan)
	a.Plugins = []model.Plugin{pl("forms", "9.4.2-hotfix")}
	b.Plugins = []model.Plugin{pl("forms", "9.4.2-lts")}
	a.WordPress.Version, b.WordPress.Version = ptr("6.9-beta1"), ptr("6.9-bogus1")
	d := Diff(sites(a)[0], sites(b)[0])
	if len(d.Spellings) != 0 || d.Core == nil || len(d.Updated) != 1 || d.Updated[0].Direction != "" || d.Updated[0].NotComparable {
		t.Errorf("core %+v, updates %+v, spellings %+v", d.Core, d.Updated, d.Spellings)
	}
	if got := Components(sites(a, b), true).Components; len(got) != 1 || len(got[0].Versions) != 2 {
		t.Errorf("drift: %+v", got)
	}
}

func TestMainSpelling(t *testing.T) {
	ss := spellingSites()
	c := scanOf("three", newScan)
	c.Plugins = []model.Plugin{pl("forms", "v3.4.1")}
	c.WordPress.Version = ptr("6.9.0")
	ss = append(ss, sites(c)...)
	for range 2 {
		for _, tc := range []struct {
			got  VersionCount
			want string
		}{
			{Components(ss, false).Components[0].Versions[0], "v3.4.1"},
			{Summary(ss, testNow).CoreVersions[0], "6.9.0"},
		} {
			if deref(tc.got.Version) != tc.want || !strings.HasPrefix(tc.got.text(), tc.want+" (") {
				t.Errorf("main spelling %s: %+v, %s", tc.want, tc.got, tc.got.text())
			}
		}
		slices.Reverse(ss)
	}
	// Count sites, even when one has several main files.
	a, b := "one", "two"
	v := countVersions("core", [][2]*string{{&a, ptr("06.9")}, {&a, ptr("06.9")}, {&b, ptr("6.9")}})
	if len(v) != 1 || deref(v[0].Version) != "6.9" {
		t.Errorf("canonical spelling: %+v", v)
	}
}

func TestSpellingFields(t *testing.T) {
	ss := spellingSites()
	for _, sites := range [][]Site{nil, ss[:1], ss} {
		out := rendered(t, Components(sites, false), FormatCSV)
		if !strings.HasSuffix(strings.TrimSpace(strings.SplitN(out, "\n", 2)[0]), ",also_written") {
			t.Errorf("header: %s", out)
		}
	}
	for _, tc := range []struct {
		view   any
		fields []string
	}{
		{Components(ss[:1], false), []string{`"spellings": []`}},
		{Summary(ss[:1], testNow), []string{`"spellings": []`, `"core_differences": null`, `"sites_with_core_differences": null`}},
		{Findings(ss, ""), []string{`"core_files":`}},
		{Diff(ss[0], ss[0]), []string{`"spellings": []`, `"core_files":`}},
		{Diff(ss[0], ss[1]), []string{`"not_comparable": false`}},
	} {
		out := rendered(t, tc.view, FormatJSON)
		for _, field := range tc.fields {
			if !strings.Contains(out, field) {
				t.Errorf("missing %s in %T", field, tc.view)
			}
		}
	}
	out := strings.Split(rendered(t, Summary(ss, testNow), FormatJSON), `"core_versions":`)[1]
	if strings.Index(out, `"version"`) > strings.Index(out, `"spellings"`) {
		t.Error("version should come first")
	}
}

func TestConstraintWhitespace(t *testing.T) {
	for _, v := range []string{"\u00a06.9", ">=\f6.9", "6.9\u2000"} {
		if _, err := ParseConstraint(v); err == nil {
			t.Errorf("accepted %q", v)
		}
	}
}

func TestMainFixSpelling(t *testing.T) {
	one := func(name, v string) *model.Inventory {
		return advisedSite(name, model.UpdateAdvice{Version: v + "1.7", InsteadOf: ptr(v + "1.5"), State: model.AdviceClean}, v+"1.5")
	}
	ss := sites(one("one", ""), one("two", "v"), one("three", "v"))
	e := Summary(ss, testNow).TopComponents[0]
	if deref(e.FixedIn) != "v1.5" || deref(e.UpdateTo) != "v1.7" || updateText(e) != "v1.7 (also written 1.7), not v1.5 (also written 1.5)" {
		t.Errorf("fix %s, update %s: %s", deref(e.FixedIn), deref(e.UpdateTo), updateText(e))
	}
}
