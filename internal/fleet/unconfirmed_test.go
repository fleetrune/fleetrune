package fleet

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

// siteWithAll has one finding in core, a plugin, a theme and a package.
func siteWithAll(label, at string) *model.Inventory {
	i := inv(label, at, "6.6.1")
	i.Plugins = []model.Plugin{pl("akismet", "5.3"), pl("foo", "1.0")}
	i.Themes = []model.Theme{th("astra", "1.0"), th("storefront", "4.0")}
	i.Composer = []model.ComposerPackage{cp("acme/other", "2.0.0", model.ComposerRuntime), cp("twig/twig", "3.14.0", model.ComposerRuntime)}
	i.Advisories, i.ComposerAdvisories = meta(at), composerMeta(at)
	i.Findings = []model.Finding{
		fd("core", "wordpress", "6.6.1", "wf-core", "high", "6.6.2", "", "Core"),
		fd("plugin", "foo", "1.0", "wf-foo", "high", "1.1", "", "Foo"),
		fd("theme", "astra", "1.0", "wf-astra", "high", "1.1", "", "Astra"),
		twigHigh("3.14.0", model.ComposerRuntime),
	}
	i.Checks[3] = ok(model.CheckComposer)
	i.Extend()
	return i
}

// TestDiffResolvedNeedsProof: a finding that is gone is resolved only when the
// second scan could judge the component. Otherwise it is counted and listed
// apart, in both diff views and every format.
func TestDiffResolvedNeedsProof(t *testing.T) {
	drop := func(i *model.Inventory, slug string) {
		i.Findings = slices.DeleteFunc(i.Findings, func(f model.Finding) bool { return f.Slug == slug })
	}
	partial := func(i *model.Inventory, n int, id, status, reason string) {
		i.Status, i.Checks[n] = model.StatusPartial, chk(id, status, reason)
	}
	undetermined := func(i *model.Inventory, m *model.AdvisoryMeta, typ, slug string) {
		m.Undetermined = []model.ComponentRef{{ComponentType: typ, Slug: slug}}
		partial(i, 4, model.CheckAdvisories, model.CheckPartial, model.ReasonUndetermined)
	}
	for _, tc := range []struct {
		name     string
		slug     string // whose finding is gone
		resolved bool
		change   func(a *model.Inventory)
	}{
		{"core updated", "wordpress", true, func(a *model.Inventory) { a.WordPress.Version = ptr("6.6.2") }},
		{"core version unknown", "wordpress", false, func(a *model.Inventory) {
			a.WordPress.Version = nil
			partial(a, 0, model.CheckCore, model.CheckPartial, model.ReasonUnknownVersion)
		}},
		{"plugin updated", "foo", true, func(a *model.Inventory) { a.Plugins[1] = pl("foo", "1.1") }},
		{"plugin updated, another one skipped", "foo", true, func(a *model.Inventory) {
			a.Plugins[1] = pl("foo", "1.1")
			partial(a, 1, model.CheckPlugins, model.CheckPartial, model.ReasonSymlinkSkipped)
		}},
		{"plugin removed", "foo", true, func(a *model.Inventory) { a.Plugins = a.Plugins[:1] }},
		{"last plugin removed", "foo", true, func(a *model.Inventory) { a.Plugins = []model.Plugin{} }},
		{"plugin replaced by a link", "foo", false, func(a *model.Inventory) {
			a.Plugins = a.Plugins[:1]
			partial(a, 1, model.CheckPlugins, model.CheckPartial, model.ReasonSymlinkSkipped)
		}},
		{"must-use plugin with the same slug left", "foo", false, func(a *model.Inventory) {
			a.Plugins[1] = model.Plugin{Slug: "foo", EntryID: "foo.php", Kind: model.PluginMustUse, Version: ptr("2.0"), OriginHint: model.OriginUnknown}
			partial(a, 1, model.CheckPlugins, model.CheckPartial, model.ReasonSymlinkSkipped)
		}},
		{"plugins not readable", "foo", false, func(a *model.Inventory) {
			a.Plugins = nil
			partial(a, 1, model.CheckPlugins, model.CheckFailed, model.ReasonUnreadable)
		}},
		{"plugin version unknown", "foo", false, func(a *model.Inventory) {
			a.Plugins[1] = pl("foo", "")
			undetermined(a, a.Advisories, "plugin", "foo")
		}},
		{"plugin version unknown, no record any more", "foo", false, func(a *model.Inventory) {
			a.Plugins[1] = pl("foo", "")
			partial(a, 1, model.CheckPlugins, model.CheckPartial, model.ReasonUnknownVersion)
		}},
		{"theme removed", "astra", true, func(a *model.Inventory) { a.Themes = a.Themes[1:] }},
		{"theme replaced by a link", "astra", false, func(a *model.Inventory) {
			a.Themes = a.Themes[1:]
			partial(a, 2, model.CheckThemes, model.CheckPartial, model.ReasonSymlinkSkipped)
		}},
		{"themes not readable", "astra", false, func(a *model.Inventory) {
			a.Themes = nil
			partial(a, 2, model.CheckThemes, model.CheckFailed, model.ReasonUnreadable)
		}},
		{"package updated", "twig/twig", true, func(a *model.Inventory) { a.Composer[1].Version = "3.14.1" }},
		{"package removed", "twig/twig", true, func(a *model.Inventory) { a.Composer = a.Composer[:1] }},
		{"package on a branch", "twig/twig", false, func(a *model.Inventory) {
			a.Composer[1].Version = "dev-main"
			undetermined(a, a.ComposerAdvisories, TypeComposer, "Twig/Twig")
		}},
		{"entry of composer.lock broken", "twig/twig", false, func(a *model.Inventory) {
			a.Composer = a.Composer[:1]
			partial(a, 3, model.CheckComposer, model.CheckPartial, model.ReasonMalformed)
		}},
		{"composer.lock broken", "twig/twig", false, func(a *model.Inventory) {
			a.Composer = nil
			partial(a, 3, model.CheckComposer, model.CheckFailed, model.ReasonMalformed)
		}},
		{"composer.lock missing", "twig/twig", false, func(a *model.Inventory) {
			a.Composer = nil
			a.Checks[3] = chk(model.CheckComposer, model.CheckSkipped, model.ReasonNotFound)
		}},
		{"packages not listed", "twig/twig", false, func(a *model.Inventory) {
			a.Composer, a.ComposerAdvisories = nil, nil
			a.Checks[3] = chk(model.CheckComposer, model.CheckSkipped, model.ReasonNotEnabled)
		}},
		{"packages listed, no dataset", "twig/twig", false, func(a *model.Inventory) { a.ComposerAdvisories = nil }},
		{"more findings than fit", "foo", false, func(a *model.Inventory) {
			partial(a, 4, model.CheckAdvisories, model.CheckPartial, model.ReasonLimitReached)
			for len(a.Findings) < policy.MaxFindings {
				a.Findings = append(a.Findings, a.Findings[0])
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, a := siteWithAll("acme", oldScan), siteWithAll("acme", newScan)
			drop(a, tc.slug)
			tc.change(a)
			d := Diff(sites(b)[0], sites(a)[0])
			gone, apart := d.Resolved, d.Unconfirmed
			if !tc.resolved {
				gone, apart = apart, gone
			}
			if len(gone) != 1 || gone[0].Slug != tc.slug || len(apart) != 0 || len(d.New) != 0 {
				t.Fatalf("resolved %d, unconfirmed %d, new %d", len(d.Resolved), len(d.Unconfirmed), len(d.New))
			}
			for _, fd := range []FleetDiff{DiffSites(sites(b)[0], sites(a)[0], false), DiffFleets(sites(b), sites(a), false, nil)} {
				if fd.Totals.Resolved != len(d.Resolved) || fd.Totals.Unsure != len(d.Unconfirmed) {
					t.Errorf("folder view: %d resolved, %d not checked now", fd.Totals.Resolved, fd.Totals.Unsure)
				}
				// The job that fails on new findings has no full answer either.
				if u := fd.Unanswered(); !tc.resolved && len(u) == 0 {
					t.Error("folder view: every site is said to be fully checked")
				}
				// The findings themselves are listed, as for two files.
				var got struct {
					Sites []struct {
						Unconfirmed []model.Finding `json:"findings_unconfirmed"`
					} `json:"sites"`
				}
				if err := json.Unmarshal([]byte(rendered(t, fd, FormatJSON)), &got); err != nil {
					t.Fatal(err)
				}
				if len(got.Sites) != 1 || got.Sites[0].Unconfirmed == nil || len(got.Sites[0].Unconfirmed) != len(d.Unconfirmed) {
					t.Errorf("folder view json: %+v", got.Sites)
				}
				if csv := rendered(t, fd, FormatCSV); strings.Count(csv, "finding_unconfirmed") != len(d.Unconfirmed) {
					t.Errorf("folder view csv, want %d finding_unconfirmed rows:\n%s", len(d.Unconfirmed), csv)
				}
				if !tc.resolved {
					if out := flat(rendered(t, fd, FormatText)); !strings.Contains(strings.ToLower(out), "not checked now") || !strings.Contains(strings.ToLower(out), tc.slug) {
						t.Errorf("folder view text does not name %s:\n%s", tc.slug, out)
					}
				}
			}
			head, row := "1 resolved, 0 new.", "finding_resolved"
			if !tc.resolved {
				head, row = "0 resolved, 0 new, 1 could not be checked now.", "finding_unconfirmed"
			}
			for _, f := range []Format{FormatText, FormatMarkdown} {
				out := flat(rendered(t, d, f))
				if !strings.Contains(out, head) {
					t.Errorf("%s lacks %q:\n%s", f, head, out)
				}
				if got := strings.Contains(out, "That is no proof that it is resolved."); got == tc.resolved {
					t.Errorf("%s, note: %v", f, got)
				}
			}
			out := rendered(t, d, FormatCSV)
			if strings.Count(out, "finding_") != 1 || !strings.Contains(out, row+","+apartType(tc.slug)+","+tc.slug) || !strings.Contains(out, "synthetic test attribution") {
				t.Errorf("csv lacks the row %s with its attribution:\n%s", row, out)
			}
			var got struct {
				Resolved    []model.Finding `json:"findings_resolved"`
				Unconfirmed []model.Finding `json:"findings_unconfirmed"`
			}
			if err := json.Unmarshal([]byte(rendered(t, d, FormatJSON)), &got); err != nil {
				t.Fatal(err)
			}
			if len(got.Resolved) != len(d.Resolved) || got.Unconfirmed == nil || len(got.Unconfirmed) != len(d.Unconfirmed) {
				t.Errorf("json: %d resolved, %d unconfirmed", len(got.Resolved), len(got.Unconfirmed))
			}
		})
	}
}

func apartType(slug string) string {
	switch slug {
	case "wordpress":
		return "core"
	case "foo":
		return "plugin"
	case "astra":
		return "theme"
	}
	return TypeComposer
}

// TestDiffUnconfirmedSeveral: several at once have a plural note and keep
// their order.
func TestDiffUnconfirmedSeveral(t *testing.T) {
	b, a := scanOf("acme", oldScan), scanOf("acme", newScan)
	for i := range 11 {
		slug := fmt.Sprintf("p%d", i+1)
		b.Plugins = append(b.Plugins, pl(slug, "1.0"))
		b.Findings = append(b.Findings, fd("plugin", slug, "1.0", "wf-"+slug, "high", "", "", "T"))
	}
	a.Plugins, a.Status, a.Checks[1] = nil, model.StatusPartial, chk(model.CheckPlugins, model.CheckFailed, model.ReasonUnreadable)
	out := flat(rendered(t, Diff(sites(b)[0], sites(a)[0]), FormatText))
	for _, want := range []string{"0 resolved, 0 new, 11 could not be checked now.", "11 findings of the \"before\" scan", "That is no proof that they are resolved."} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	if x, y := strings.Index(out, "not checked now high plugin p2 "), strings.Index(out, "not checked now high plugin p10 "); x < 0 || y < x {
		t.Errorf("natural order: p2 at %d, p10 at %d\n%s", x, y, out)
	}
}

// TestCheckedNow: each reason on its own, also those that a real scan never
// writes without another one, so that the judgement does not lean on that.
func TestCheckedNow(t *testing.T) {
	for _, tc := range []struct {
		name   string
		find   int // the finding of siteWithAll
		want   bool
		change func(*model.Inventory)
	}{
		{"core", 0, true, func(*model.Inventory) {}},
		{"plugin", 1, true, func(*model.Inventory) {}},
		{"theme", 2, true, func(*model.Inventory) {}},
		{"package", 3, true, func(*model.Inventory) {}},
		{"no WordPress dataset", 1, false, func(i *model.Inventory) { i.Advisories = nil }},
		{"no Composer dataset", 3, false, func(i *model.Inventory) { i.ComposerAdvisories = nil }},
		{"check failed", 1, false, func(i *model.Inventory) {
			i.Checks[4] = chk(model.CheckAdvisories, model.CheckFailed, model.ReasonLimitReached)
		}},
		{"no findings", 1, false, func(i *model.Inventory) { i.Findings = nil }},
		{"no plugin list", 1, false, func(i *model.Inventory) { i.Plugins = nil }},
		{"plugin without a version", 1, false, func(i *model.Inventory) { i.Plugins[1].Version = nil }},
		{"no theme list", 2, false, func(i *model.Inventory) { i.Themes = nil }},
		{"theme without a version", 2, false, func(i *model.Inventory) { i.Themes[0].Version = nil }},
		{"no package list", 3, false, func(i *model.Inventory) { i.Composer = nil }},
		{"no core version", 0, false, func(i *model.Inventory) { i.WordPress.Version = nil }},
	} {
		in := siteWithAll("acme", newScan)
		f := in.Findings[tc.find]
		tc.change(in)
		if got, same := checkedNow(in, in, f, ""); got != tc.want || same != tc.want {
			t.Errorf("%s: checked %v, same %v", tc.name, got, same)
		}
	}
}
