package report

import (
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
)

// Gap is one thing that a partial scan could not check. Two scans of a site
// have the same gap when Key is the same.
type Gap struct {
	Key   string
	Count int    // how many entries were refused; 1 for every other gap
	Text  string // a few words for people
}

// Gaps lists what the incomplete checks of a scan could not check: each
// component without a usable version, the refused entries by reason, and every
// other reason of a check.
func Gaps(inv *model.Inventory) []Gap {
	var out []Gap
	for _, c := range IncompleteChecks(inv) {
		n := len(out)
		reason := deref(c.Reason)
		for _, r := range checkRefs(inv, c) {
			for _, x := range causesOf(inv, r) {
				out = append(out, Gap{strings.Join([]string{c.ID, r.ComponentType, strings.ToLower(r.Slug), deref(r.EntryID), x.kind}, "\x00"), 1, x.text})
			}
		}
		for _, s := range c.Skipped {
			out = append(out, Gap{c.ID + "\x00skipped\x00" + s.Reason, s.Count, c.ID + " check: " + s.Reason})
		}
		// What is listed above explains the check, unless it failed or has
		// several reasons, of which the inventory names only some.
		if len(out) == n || c.Status == model.CheckFailed || reason == model.ReasonMultipleReasons && !staleExplains(inv, c, len(out) > n) {
			out = append(out, Gap{c.ID + "\x00" + c.Status + "\x00" + reason, 1, c.ID + " check: " + reason})
		}
	}
	return out
}

// staleExplains reports whether old data is one of exactly two reasons of the
// advisories check, and the other one is known too. Old data is no gap of the
// site: every report says it in its own words.
func staleExplains(inv *model.Inventory, c model.Check, components bool) bool {
	return c.ID == model.CheckAdvisories && len(StaleDatasets(inv)) > 0 && (components || inv.Advisories == nil)
}

// NewGaps returns the gaps of now that before did not have, or had fewer of.
func NewGaps(before, now *model.Inventory) []Gap {
	had := map[string]int{}
	for _, g := range Gaps(before) {
		had[g.Key] = g.Count
	}
	var out []Gap
	for _, g := range Gaps(now) {
		if g.Count > had[g.Key] {
			out = append(out, g)
		}
	}
	return out
}

// GapCause says in a few words what gaps are about, each thing once.
func GapCause(gaps []Gap) string {
	var causes []string
	for _, g := range gaps {
		if !slices.Contains(causes, g.Text) {
			causes = append(causes, g.Text)
		}
	}
	return joinCauses(causes)
}
