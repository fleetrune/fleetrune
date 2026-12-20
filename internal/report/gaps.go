package report

import (
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

// Gap is one thing that a partial scan could not check. Two scans of a site
// have the same gap when Key is the same.
type Gap struct {
	Key   string
	Count int    // how many entries were refused or, of a package, not compared; 1 for every other gap
	Text  string // a few words for people
}

// Gaps lists what the incomplete checks of a scan could not check: each
// component without a usable version, the refused entries by reason, and every
// other reason of a check.
func Gaps(inv *model.Inventory) []Gap {
	var out []Gap
	for _, c := range IncompleteChecks(inv) {
		if c.ID == model.CheckAdvisories && c.Status != model.CheckFailed {
			out = append(out, advisoryGaps(inv, c)...)
			continue
		}
		reason := deref(c.Reason)
		refs := refGaps(inv, c)
		out = append(out, refs...)
		named := min(len(refs), 1) + len(c.Skipped)
		for _, s := range c.Skipped {
			out = append(out, Gap{c.ID + "\x00skipped\x00" + s.Reason, s.Count, c.ID + " check: " + s.Reason})
		}
		// What is listed above explains the check, unless it failed or has
		// several reasons, of which the inventory names only some. With one of
		// them named, there is another for certain.
		if named == 0 || c.Status == model.CheckFailed || reason == model.ReasonMultipleReasons {
			key := c.ID + "\x00" + c.Status + "\x00" + reason
			if named == 1 {
				key += "\x00another"
			}
			out = append(out, Gap{key, 1, c.ID + " check: " + reason})
		}
	}
	return out
}

// refGaps are the components that made a check incomplete.
func refGaps(inv *model.Inventory, c model.Check) []Gap {
	var out []Gap
	for _, r := range checkRefs(inv, c) {
		for _, x := range causesOf(inv, r) {
			out = append(out, Gap{strings.Join([]string{c.ID, r.ComponentType, strings.ToLower(r.Slug), deref(r.EntryID), x.kind}, "\x00"), entries(inv, r), x.text})
		}
	}
	return out
}

// advisoryGaps are the gaps of a partial advisories check, each with a key of its
// own. Its reason is "multiple" for any two, so that one would hide another, and
// it changes when the data gets old or is fresh again. Match in internal/advisory
// has the rules. Old data is no gap of the site: every report says it in its own
// words. A list that was not read is a gap of the check that reads it.
func advisoryGaps(inv *model.Inventory, c model.Check) []Gap {
	out := refGaps(inv, c)
	add := func(reason string) {
		out = append(out, Gap{c.ID + "\x00" + reason, 1, c.ID + " check: " + reason})
	}
	explained := 0
	if len(StaleDatasets(inv)) > 0 {
		explained++
	}
	if len(out) > 0 || inv.Advisories != nil && !inv.WordPress.Component && (inv.Plugins == nil || inv.Themes == nil) || inv.ComposerAdvisories != nil && composerFailed(inv) {
		explained++
	} else if deref(c.Reason) == model.ReasonUndetermined {
		add(model.ReasonUndetermined) // nothing in the inventory says why
	}
	if inv.CollectionStale {
		explained++
		add(model.ReasonStaleCollection)
	}
	if inv.Advisories == nil {
		explained++
		add(model.ReasonNoDataset)
	}
	found := len(inv.Findings)
	for _, f := range inv.Findings {
		found += len(f.AlsoReported)
	}
	switch reason := deref(c.Reason); {
	case reason == model.ReasonLimitReached, reason == model.ReasonMultipleReasons && found >= policy.MaxFindings:
		add(model.ReasonLimitReached)
	case reason == model.ReasonMultipleReasons && explained < 2:
		add(reason)
	}
	return out
}

// composerFailed reports whether composer.lock is there but could not be read.
func composerFailed(inv *model.Inventory) bool {
	c := findCheck(inv, model.CheckComposer)
	return inv.Composer == nil && c != nil && c.Status == model.CheckFailed
}

// entries returns how many entries of composer.lock r stands for: a package can
// be in both groups. Any other component is one.
func entries(inv *model.Inventory, r model.ComponentRef) int {
	n := 0
	for _, p := range inv.Composer {
		if r.ComponentType == model.ComponentComposer && strings.EqualFold(p.Name, r.Slug) && p.Version == deref(r.InstalledVersion) {
			n++
		}
	}
	return max(n, 1)
}

// NewGaps returns the gaps of now that before did not have, or had fewer of. Two
// versions of a package are two gaps with one key: when there are more than
// before, those that before did not have are returned.
func NewGaps(before, now *model.Inventory) []Gap {
	had, has, same := map[string]int{}, map[string]int{}, map[string]int{}
	for _, g := range Gaps(before) {
		had[g.Key] += g.Count
		same[g.Key+"\x00"+g.Text] += g.Count
	}
	gaps := Gaps(now)
	for _, g := range gaps {
		has[g.Key] += g.Count
	}
	var out []Gap
	for _, g := range gaps {
		if has[g.Key] > had[g.Key] && g.Count > same[g.Key+"\x00"+g.Text] {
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
