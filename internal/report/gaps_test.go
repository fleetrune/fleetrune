package report

import (
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

// partialSite has the datasets and a reason for each check that is named.
func partialSite(set func(*model.Inventory)) *model.Inventory {
	inv := completeWithFindings()
	inv.Advisories.Undetermined, inv.Findings = nil, nil
	inv.Checks[4].Status, inv.Checks[4].Reason = model.CheckOK, nil
	set(inv)
	return inv
}

func partial(inv *model.Inventory, n int, reason string) {
	inv.Checks[n].Status, inv.Checks[n].Reason = model.CheckPartial, model.Str(reason)
}

func withoutVersion(inv *model.Inventory) {
	partial(inv, 4, model.ReasonUndetermined)
	inv.Advisories.Undetermined = []model.ComponentRef{{ComponentType: model.ComponentTheme, Slug: "nova"}}
}

// The reason of a check is "multiple" for any two. Each of them is compared for
// itself, as far as the inventory names it.
func TestGapsBehindMultiple(t *testing.T) {
	const nova = "nova (theme) has no usable version"
	limit := func(inv *model.Inventory) {
		partial(inv, 4, model.ReasonMultipleReasons)
		inv.Findings = make([]model.Finding, policy.MaxFindings)
	}
	noThemes := func(inv *model.Inventory) {
		inv.Themes = nil
		inv.Checks[2].Status, inv.Checks[2].Reason = model.CheckFailed, model.Str(model.ReasonUnreadable)
		partial(inv, 4, model.ReasonUndetermined)
	}
	stale := func(set func(*model.Inventory)) func(*model.Inventory) {
		return func(inv *model.Inventory) {
			set(inv)
			partial(inv, 4, model.ReasonMultipleReasons)
			inv.Advisories.Stale = true
		}
	}
	// The list has a plugin without a version.
	plugins := func(reason string, skipped ...string) func(*model.Inventory) {
		return func(inv *model.Inventory) {
			partial(inv, 1, reason)
			for _, s := range skipped {
				inv.Checks[1].Skipped = append(inv.Checks[1].Skipped, model.SkippedCount{Reason: s, Count: 1})
			}
		}
	}
	for _, tc := range []struct {
		name        string
		before, now func(*model.Inventory)
		want        string
	}{
		{"a stale collection and another problem", func(*model.Inventory) {}, func(inv *model.Inventory) {
			inv.CollectionStale = true
			partial(inv, 4, model.ReasonMultipleReasons)
		}, "advisories check: stale_collection, advisories check: multiple"},
		{"old data and a theme, then the limit too", stale(withoutVersion), stale(func(inv *model.Inventory) { withoutVersion(inv); limit(inv) }), "advisories check: limit_reached"},
		{"a theme, then the limit too", withoutVersion, func(inv *model.Inventory) { withoutVersion(inv); limit(inv) }, "advisories check: limit_reached"},
		{"the limit with and without old data", stale(limit), func(inv *model.Inventory) { limit(inv); partial(inv, 4, model.ReasonLimitReached) }, ""},
		{"the limit, then a theme too", func(inv *model.Inventory) { limit(inv); partial(inv, 4, model.ReasonLimitReached) }, func(inv *model.Inventory) { withoutVersion(inv); limit(inv) }, nova},
		{"fresh data again, a theme", stale(withoutVersion), withoutVersion, ""},
		{"fresh data again, no list of themes", stale(noThemes), noThemes, ""},
		{"old data, no list of themes", noThemes, stale(noThemes), ""},
		{"no list of themes, then a theme", noThemes, withoutVersion, nova},
		{"a theme, then no list", withoutVersion, noThemes, "themes check: unreadable"},
		{"a reason that nothing explains", func(*model.Inventory) {}, func(inv *model.Inventory) { partial(inv, 4, model.ReasonUndetermined) }, "advisories check: undetermined"},
		{"old data and the limit, with findings that several advisories report", stale(func(*model.Inventory) {}), stale(func(inv *model.Inventory) {
			inv.Findings = make([]model.Finding, policy.MaxFindings/2)
			for i := range inv.Findings {
				inv.Findings[i].AlsoReported = make([]model.OtherReport, 1)
			}
		}), "advisories check: limit_reached"},
		{"no data for plugins and themes", func(*model.Inventory) {}, func(inv *model.Inventory) { partial(inv, 4, model.ReasonUndetermined); inv.Advisories = nil }, "advisories check: undetermined, advisories check: no_dataset"},
		{"one that is named and one that is not", withoutVersion, func(inv *model.Inventory) { withoutVersion(inv); partial(inv, 4, model.ReasonMultipleReasons) }, "advisories check: multiple"},
		{"two that are named, then one and another", plugins(model.ReasonMultipleReasons, model.ReasonSymlinkSkipped), plugins(model.ReasonMultipleReasons), "plugins check: multiple"},
		{"one named and another, as before", plugins(model.ReasonMultipleReasons), plugins(model.ReasonMultipleReasons), ""},
		{"failed, after links", plugins(model.ReasonSymlinkSkipped, model.ReasonSymlinkSkipped), func(inv *model.Inventory) {
			plugins(model.ReasonSymlinkSkipped, model.ReasonSymlinkSkipped)(inv)
			inv.Checks[1].Status = model.CheckFailed
		}, "plugins check: symlink_skipped"},
	} {
		if got := GapCause(NewGaps(partialSite(tc.before), partialSite(tc.now))); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}
