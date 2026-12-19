package fleet

import (
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

// TestNewBecauseOfTheOldProgram: a diff says that findings may be new only
// because FleetRune 0.2.0 missed them, and only where that can be so.
func TestNewBecauseOfTheOldProgram(t *testing.T) {
	forms := func(v string) model.Finding { return fd("plugin", "forms", v, "wf-1", "high", "9.1", "", "Forms") }
	wp := func(v string) model.Finding {
		return fd("core", "wordpress", v, "wf-2", "high", "6.9.11", "", "WordPress")
	}
	for name, c := range map[string]struct {
		f        model.Finding
		was, now string // the version of the plugin, or of WordPress, before; the program now
		want     bool
	}{
		"plugin with two numbers":     {forms("2.0"), "2.0", "0.2.1", true},
		"plugin that ends in zero":    {forms("2.0.0"), "2.0.0", "0.2.1", true},
		"plugin with three numbers":   {forms("2.0.3"), "2.0.3", "0.2.1", false},
		"plugin in another version":   {forms("2.0"), "1.9", "0.2.1", false},
		"the same program":            {forms("2.0"), "2.0", "0.2.0", false},
		"a candidate of that program": {forms("2.0"), "2.0", "0.2.0-rc.1", false},
		"WordPress":                   {wp("6.9"), "6.9", "0.2.1", true},
		"a development build":         {wp("6.9"), "6.9", "0.2.1-dev", true},
		"an old development build":    {wp("6.9"), "6.9", "0.2.0-dev", false},
		"plugin with a v":             {forms("v2.0.3"), "v2.0.3", "0.2.1", true},
		"WordPress with three":        {wp("6.9.1"), "6.9.1", "0.2.1", false},
		"WordPress, updated":          {wp("6.9"), "6.8", "0.2.1", false},
	} {
		b, a := scanOf("acme", oldScan), scanOf("acme", newScan, c.f)
		b.ScannerVersion, a.ScannerVersion = "0.2.0", c.now
		if c.f.ComponentType == model.ComponentCore {
			b.WordPress.Version, a.WordPress.Version = ptr(c.was), ptr(c.f.InstalledVersion)
		} else {
			b.Plugins = append(b.Plugins, pl("forms", c.was))
		}
		for view, out := range map[string]string{
			"folders": rendered(t, DiffFleets(sites(b), sites(a), false, nil), FormatText),
			"files":   rendered(t, Diff(sites(b)[0], sites(a)[0]), FormatText),
		} {
			if got := strings.Contains(strings.Join(strings.Fields(out), " "), "may have been there before"); got != c.want {
				t.Errorf("%s, %s: %v, want %v:\n%s", name, view, got, c.want, out)
			}
		}
	}
}

// TestGoneBecauseOfTheNewProgram: it also says where an old finding was wrong, and
// only there. What 0.2.0 said of 2.0 of a plugin still stands.
func TestGoneBecauseOfTheNewProgram(t *testing.T) {
	for name, c := range map[string]struct {
		f    model.Finding
		now  string
		want bool
	}{
		"WordPress":            {fd("core", "wordpress", "6.9", "wf-2", "high", "6.9.0", "", "WordPress"), "6.9", true},
		"WordPress, updated":   {fd("core", "wordpress", "6.9", "wf-2", "high", "6.9.0", "", "WordPress"), "6.9.1", false},
		"WordPress with three": {fd("core", "wordpress", "6.9.1", "wf-2", "high", "6.9.2", "", "WordPress"), "6.9.1", false},
		"plugin with a v":      {fd("plugin", "forms", "v3.4.1", "wf-1", "high", "1.0.2", "", "Forms"), "v3.4.1", true},
		"plugin, updated":      {fd("plugin", "forms", "v3.4.1", "wf-1", "high", "1.0.2", "", "Forms"), "v3.5", false},
		"plugin with two":      {fd("plugin", "forms", "2.0", "wf-1", "high", "2.0.0", "", "Forms"), "2.0", false},
	} {
		b, a := scanOf("acme", oldScan, c.f), scanOf("acme", newScan)
		b.ScannerVersion, a.ScannerVersion = "0.2.0", "0.2.1"
		a.Advisories = meta(oldScan)
		if c.f.ComponentType == model.ComponentCore {
			b.WordPress.Version, a.WordPress.Version = ptr(c.f.InstalledVersion), ptr(c.now)
		} else {
			b.Plugins, a.Plugins = append(b.Plugins, pl("forms", c.f.InstalledVersion)), append(a.Plugins, pl("forms", c.now))
		}
		for view, out := range map[string]string{
			"folders": rendered(t, DiffFleets(sites(b), sites(a), false, nil), FormatText),
			"files":   rendered(t, Diff(sites(b)[0], sites(a)[0]), FormatText),
		} {
			out = strings.Join(strings.Fields(out), " ")
			if got := strings.Contains(out, "shown as resolved may have been wrong"); got != c.want || strings.Contains(out, "shown as new") {
				t.Errorf("%s, %s: %v, want %v:\n%s", name, view, got, c.want, out)
			}
		}
		a.Advisories = meta(newScan)
		out := flat(rendered(t, DiffSites(sites(b)[0], sites(a)[0], false), FormatText))
		if strings.Contains(out, "missing from the new data may have been wrong") != c.want {
			t.Errorf("%s, different data: %s", name, out)
		}
	}
}

// TestCoreReleaseInViews: 6.9 and 6.9.0 are one release.
func TestCoreReleaseInViews(t *testing.T) {
	b, a := scanOf("acme", oldScan), scanOf("acme", newScan)
	b.WordPress.Version, a.WordPress.Version = ptr("6.9"), ptr("6.9.0")
	if d := Diff(sites(b)[0], sites(a)[0]); d.Core != nil {
		t.Errorf("an update from 6.9 to 6.9.0: %+v", d.Core)
	}
	a.WordPress.Version = ptr("6.9.1")
	if d := Diff(sites(b)[0], sites(a)[0]); d.Core == nil || d.Core.Direction != "upgrade" {
		t.Errorf("no update from 6.9 to 6.9.1: %+v", d.Core)
	}
	// The sites' fixes are one release, so the summary is sure of it.
	one := scanOf("one", oldScan, fd("core", "wordpress", "6.6.1", "wf-2", "high", "6.9", "", "WordPress"))
	two := scanOf("two", oldScan, fd("core", "wordpress", "6.6.1", "wf-3", "high", "6.9.0", "", "WordPress"))
	extend(one)
	extend(two)
	e := Summary(sites(one, two), testNow).TopComponents[0]
	if e.UpdateTo == nil || *e.UpdateTo != "6.9" || *e.FixedIn != "6.9" ||
		strings.Join(e.FixedInSpellings, " ") != "6.9 6.9.0" || strings.Join(e.UpdateToSpellings, " ") != "6.9 6.9.0" {
		t.Errorf("update to %s, fixed in %s", deref(e.UpdateTo), deref(e.FixedIn))
	}
	// A list of versions has the newest first, whatever the number of parts.
	var invs []*model.Inventory
	for _, v := range []string{"6.9", "6.9-RC1", "6.10", "6.9.1", "6.8.3"} {
		i := scanOf(v, oldScan)
		i.WordPress.Version = ptr(v)
		invs = append(invs, i)
	}
	var got []string
	for _, v := range Summary(sites(invs...), testNow).CoreVersions {
		got = append(got, *v.Version)
	}
	if s := strings.Join(got, " "); s != "6.10 6.9.1 6.9 6.9-RC1 6.8.3" {
		t.Errorf("versions %s", s)
	}
}
