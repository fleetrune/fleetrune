package fleet

import (
	"slices"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

// gapKind is one thing that a scan of the site of this file can be unable to
// check.
type gapKind struct {
	name string
	set  func(*model.Inventory)
	says string // what the fleet diff says when it is new
	// not are the kinds that cannot be there too, or that it includes.
	not []string
}

func addReason(i *model.Inventory, n int, status, reason string) {
	c := &i.Checks[n]
	switch {
	case c.Reason == nil || *c.Reason == reason || c.Status == model.CheckSkipped:
		c.Reason = ptr(reason)
	default:
		c.Reason = ptr(model.ReasonMultipleReasons)
	}
	if n == 4 && c.Status == model.CheckStale || c.Status != model.CheckFailed {
		c.Status = status
	}
	if status == model.CheckPartial || status == model.CheckFailed {
		i.Status = model.StatusPartial
	}
	if *c.Reason == model.ReasonMultipleReasons {
		c.Status, i.Status = model.CheckPartial, model.StatusPartial
	}
}

func undetermined(i *model.Inventory) {
	addReason(i, 4, model.CheckPartial, model.ReasonUndetermined)
}

var gapKinds = []gapKind{
	{"a plugin without a version", func(i *model.Inventory) {
		if i.Plugins == nil {
			return
		}
		i.Plugins = append(i.Plugins, pl("nover", ""))
		addReason(i, 1, model.CheckPartial, model.ReasonUnknownVersion)
		if i.Advisories != nil {
			i.Advisories.Undetermined = append(i.Advisories.Undetermined, model.ComponentRef{ComponentType: "plugin", Slug: "nover", EntryID: ptr("nover/nover.php")})
			undetermined(i)
		}
	}, "nover (plugin) has no usable version", []string{"plugins not readable"}},
	{"a skipped link", func(i *model.Inventory) {
		addReason(i, 1, model.CheckPartial, model.ReasonSymlinkSkipped)
		i.Checks[1].Skipped = []model.SkippedCount{{Reason: model.ReasonSymlinkSkipped, Count: 1}}
	}, "plugins check: symlink_skipped", []string{"plugins not readable"}},
	{"plugins not readable", func(i *model.Inventory) {
		i.Plugins, i.MissingSoftware = nil, nil
		i.Checks[1] = chk(model.CheckPlugins, model.CheckFailed, model.ReasonUnreadable)
		i.Status = model.StatusPartial
		if i.Advisories != nil {
			undetermined(i)
		}
	}, "plugins check: unreadable", []string{"a plugin without a version", "a skipped link", "a plugin only in composer.lock"}},
	{"themes not readable", func(i *model.Inventory) {
		i.Themes, i.MissingSoftware = nil, nil
		i.Checks[2] = chk(model.CheckThemes, model.CheckFailed, model.ReasonUnreadable)
		i.Status = model.StatusPartial
		if i.Advisories != nil {
			undetermined(i)
		}
	}, "themes check: unreadable", nil},
	{"a package on a branch", func(i *model.Inventory) {
		i.Composer[0].Version = "dev-main"
		i.ComposerAdvisories.Undetermined = []model.ComponentRef{{ComponentType: TypeComposer, Slug: "acme/lib", InstalledVersion: ptr("dev-main"), ComposerGroup: ptr(model.ComposerRuntime)}}
		undetermined(i)
	}, "acme/lib (Composer package) has a version that cannot be compared", []string{"no data for packages", "composer.lock broken", "composer.lock gone"}},
	{"composer.lock broken", func(i *model.Inventory) {
		i.Composer, i.MissingSoftware = nil, nil
		i.Checks[3] = chk(model.CheckComposer, model.CheckFailed, model.ReasonMalformed)
		undetermined(i)
	}, "composer check: malformed", []string{"composer.lock gone", "a package on a branch", "a plugin only in composer.lock", "no data for packages"}},
	{"composer.lock gone", func(i *model.Inventory) {
		i.Composer, i.MissingSoftware = nil, nil
		i.Checks[3] = chk(model.CheckComposer, model.CheckSkipped, model.ReasonNotFound)
	}, "Composer packages no longer checked", []string{"composer.lock broken", "a package on a branch", "a plugin only in composer.lock", "no data for packages"}},
	{"no data for packages", func(i *model.Inventory) {
		i.ComposerAdvisories = nil
	}, "Composer packages listed but not checked now", []string{"a package on a branch", "composer.lock broken", "composer.lock gone", "no data for WordPress"}},
	{"no data for WordPress", func(i *model.Inventory) {
		i.Advisories = nil
		i.Checks[4].Reason = nil
		addReason(i, 4, model.CheckPartial, model.ReasonNoDataset)
	}, "Only Composer packages checked now", []string{"no data for packages", "a plugin only in composer.lock", "a plugin without a version", "themes not readable", "plugins not readable", "a package on a branch", "composer.lock broken"}},
	{"a plugin only in composer.lock", func(i *model.Inventory) {
		i.Composer = append(i.Composer, cp("wpackagist-plugin/shop", "1.0", model.ComposerRuntime))
	}, notFoundText, []string{"composer.lock broken", "composer.lock gone", "plugins not readable", "no data for WordPress"}},
	{"no list of exploited vulnerabilities", func(i *model.Inventory) { i.KnownExploited = nil }, "Scanned now without --exploited", nil},
}

// gapSite is a site with all data, and the gaps given. Old data is no gap.
func gapSite(at string, stale bool, kinds ...gapKind) *model.Inventory {
	i := scanOf("acme", at)
	i.Plugins = []model.Plugin{pl("akismet", "5.3")}
	i.Composer, i.ComposerAdvisories = []model.ComposerPackage{cp("acme/lib", "1.0", model.ComposerRuntime)}, composerMeta(at)
	i.Checks[3] = ok(model.CheckComposer)
	i.KnownExploited = &model.ExploitedMeta{}
	if stale {
		i.ComposerAdvisories.Stale = true
		i.Advisories.Stale, i.Checks[4] = true, chk(model.CheckAdvisories, model.CheckStale, model.ReasonStaleDataset)
	}
	i.Extend()
	for _, k := range kinds {
		k.set(i)
	}
	if i.MissingSoftware != nil {
		i.MissingSoftware = intp(len(model.MissingSoftware(i)))
	}
	return i
}

// TestNoGapHidesAnother: whatever could not be checked before, what else cannot
// be checked now is said, with its own words. What both scans have is not, also
// when the data got old or is fresh again in between.
func TestNoGapHidesAnother(t *testing.T) {
	diff := func(b, a *model.Inventory) (SiteDiff, string) {
		d := DiffFleets(sites(b), sites(a), true, nil)
		if d.Totals.CheckedLess != min(1, len(d.Sites[0].ProblemsNew)) {
			t.Errorf("%d sites checked less, %v", d.Totals.CheckedLess, d.Sites[0].ProblemsNew)
		}
		return d.Sites[0], flat(rendered(t, d, FormatText))
	}
	for _, stale := range [][2]bool{{false, false}, {true, true}, {false, true}, {true, false}} {
		for _, known := range gapKinds {
			s, text := diff(gapSite(oldScan, stale[0], known), gapSite(newScan, stale[1], known))
			if len(s.ProblemsNew) != 0 {
				t.Errorf("%s in both, old data %v: %v: %s", known.name, stale, s.ProblemsNew, text)
			}
			for _, now := range gapKinds {
				if now.name == known.name || slices.Contains(known.not, now.name) || slices.Contains(now.not, known.name) {
					continue
				}
				for _, both := range [][]gapKind{{known, now}, {now, known}} {
					s, text := diff(gapSite(oldScan, stale[0], known), gapSite(newScan, stale[1], both...))
					if len(s.ProblemsNew) == 0 || !strings.Contains(strings.ReplaceAll(text, now.says+", as in the old scan", ""), now.says) {
						t.Errorf("%s after %s, old data %v: %v: %s", now.name, known.name, stale, s.ProblemsNew, text)
					}
				}
			}
			// One that the old scan had and the new one has not is no news.
			if s, text := diff(gapSite(oldScan, stale[0], known), gapSite(newScan, stale[1])); len(s.ProblemsNew) != 0 {
				t.Errorf("without %s, old data %v: %v: %s", known.name, stale, s.ProblemsNew, text)
			}
		}
	}
}

// TestGapsAfterAScanWithoutAResult: a site that was not checked at all is named
// for that alone. What else is missing is said when it is checked again.
func TestGapsAfterAScanWithoutAResult(t *testing.T) {
	failed := func(at string, kinds ...gapKind) *model.Inventory {
		i := gapSite(at, false, kinds...)
		i.Advisories, i.ComposerAdvisories, i.Findings = nil, nil, nil
		i.Checks[4], i.Status = chk(model.CheckAdvisories, model.CheckFailed, model.ReasonDeadline), model.StatusPartial
		return i
	}
	for _, k := range gapKinds {
		if k.name == "no data for WordPress" || k.name == "no data for packages" {
			continue // without a result there is neither
		}
		first := DiffFleets(sites(gapSite(oldScan, false)), sites(failed(newScan, k)), true, nil)
		second := DiffFleets(sites(failed(oldScan, k)), sites(gapSite(newScan, false, k)), true, nil)
		said := flat(rendered(t, first, FormatText)) + flat(rendered(t, second, FormatText))
		if !strings.Contains(said, k.says) || strings.Contains(flat(rendered(t, second, FormatText)), k.says+", as in the old scan") {
			t.Errorf("%s: %s", k.name, said)
		}
		if s := second.Sites[0]; len(s.ProblemsNew) == 0 || len(s.ProblemsNew) != len(s.Problems) {
			t.Errorf("%s: nobody was told, but of %v only %v are new", k.name, s.Problems, s.ProblemsNew)
		}
	}
}

// TestLockGoneWhenNothingElseIsCompared: an old scan that is the newer one says
// nothing about findings, but the packages are not checked any more.
func TestLockGoneWhenNothingElseIsCompared(t *testing.T) {
	var gone gapKind
	for _, k := range gapKinds {
		if k.name == "composer.lock gone" {
			gone = k
		}
	}
	d := DiffFleets(sites(gapSite(newScan, false)), sites(gapSite(oldScan, false, gone)), true, nil)
	if s := d.Sites[0]; !slices.Contains(s.ProblemsNew, ProblemComposerDropped) || !slices.Contains(s.ProblemsNew, ProblemOldScanNewer) {
		t.Errorf("%v", s.ProblemsNew)
	}
}

// TestComposerDropped: each way in which the packages can be unchecked now is
// said once, here or as a problem of its own.
func TestComposerDropped(t *testing.T) {
	type M = model.Inventory
	noLock := func(i *M) { i.Composer = nil }
	noData := func(i *M) { i.ComposerAdvisories = nil }
	badLock := func(i *M) {
		i.Composer = nil
		addReason(i, 3, model.CheckFailed, model.ReasonMalformed)
	}
	failed := func(i *M) { i.Findings = nil }
	for _, tc := range []struct {
		name          string
		before, after []func(*M)
		want          bool
	}{
		{"as before", nil, nil, false},
		{"composer.lock gone", nil, []func(*M){noLock}, true},
		{"composer.lock and the data gone", nil, []func(*M){noLock, noData}, true},
		{"no composer.lock, the data gone", []func(*M){noLock}, []func(*M){noLock, noData}, true},
		{"never a composer.lock", []func(*M){noLock}, []func(*M){noLock}, false},
		{"only the data gone, which is a problem of its own", nil, []func(*M){noData}, false},
		{"composer.lock broken, which is a gap of its own", nil, []func(*M){badLock}, false},
		{"not checked before", []func(*M){noData}, []func(*M){noLock}, false},
		{"composer.lock gone and no result", nil, []func(*M){noLock, failed}, true},
		{"never a composer.lock, no result and no data", []func(*M){noLock}, []func(*M){noLock, noData, failed}, false},
	} {
		b, a := gapSite(oldScan, false), gapSite(newScan, false)
		for _, f := range tc.before {
			f(b)
		}
		for _, f := range tc.after {
			f(a)
		}
		if got := composerDropped(b, a); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}
