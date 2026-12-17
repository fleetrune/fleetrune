package fleet

import (
	"cmp"
	"strings"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
)

// Which version clears the findings of a component. A finding's fixed version
// clears that finding only. An inventory of format 1.1 has the version that the
// scan compared with all it knew about the component; for every other one a
// later version can be needed, and the views say "at least".

// target is what the inventory of a finding says about the component.
type target struct {
	version string // "" when no update clears the finding
	sure    bool
	tell    bool // the fixed version of the finding does not say it
	// unfixed counts the open findings of the component without a fix, which
	// stay after the update: -1 when the sites differ.
	unfixed int
}

// text is the cell "update to" of a finding.
func (u target) text() string {
	switch {
	case u.version == "" || u.sure && u.unfixed == 0:
		return u.version
	case u.sure:
		return u.version + " (" + report.FormatInt(u.unfixed) + " unfixed)"
	}
	return "at least " + u.version
}

// updatesOf returns the update for each finding of inv.
func updatesOf(inv *model.Inventory) func(model.Finding) target {
	high := advisory.HighestFixes(inv.Findings)
	fixes, unfixed := map[string][]*model.Finding{}, map[string]int{}
	key := func(f *model.Finding) string {
		return strings.Join([]string{f.ComponentType, f.Slug, deref(f.EntryID), f.InstalledVersion}, "\x00")
	}
	for i := range inv.Findings {
		switch f := &inv.Findings[i]; {
		case advisory.Updatable(f):
			fixes[key(f)] = append(fixes[key(f)], f)
		case f.FixedVersion == nil && f.Severity != model.SeverityUnknown && !f.Malicious && f.Accepted == nil:
			unfixed[key(f)]++
		}
	}
	return func(f model.Finding) target {
		switch {
		case !advisory.Updatable(&f):
			return target{}
		case f.UpdateTo != nil:
			return target{*f.UpdateTo, true, *f.UpdateTo != *f.FixedVersion, unfixed[key(&f)]}
		}
		// Format 1.0 does not know. When every finding has the same fix, outside
		// its own range, there is nothing to add to it. A branch fix has its note.
		tell := inv.Extended() && !f.FixedVersionBranchDependent
		for _, g := range fixes[key(&f)] {
			tell = tell || *g.FixedVersion != *f.FixedVersion || g.FixedVersionBranchDependent != f.FixedVersionBranchDependent
		}
		return target{high(&f), false, tell, 0}
	}
}

// commonUpdate joins what several sites say: the one version that all of them
// are sure of, or the highest as "at least".
func commonUpdate(typ string, us []target) target {
	var out target
	for i, u := range us {
		if i == 0 {
			out = u
			continue
		}
		out.sure = out.sure && u.sure && advisory.SameRelease(typ, out.version, u.version)
		out.tell = out.tell || u.tell
		if out.unfixed != u.unfixed {
			out.unfixed = -1
		}
		out.version = advisory.HigherVersion(typ, out.version, u.version)
	}
	return out
}

// updateLine is the line below a finding whose fixed version alone would say too
// little; "" when there is nothing to add.
func updateLine(u target) string {
	switch {
	case !u.tell:
		return ""
	case u.sure:
		s := "update to " + u.version + ", which also clears its other findings that have a fix"
		switch {
		case u.unfixed < 0:
			s += "; some without a fix remain"
		case u.unfixed > 0:
			s += "; " + plural(u.unfixed, "without a fix remains", "without a fix remain")
		}
		return s
	}
	return "update to " + u.text() + "; a later version can be needed"
}

// updateText is the cell "update to" of a component in the summary.
func updateText(e ComponentExposure) string {
	var notes []string
	s := ""
	switch {
	case e.Malicious:
		return "remove it"
	case e.FixedIn == nil:
		return "no fix listed"
	case e.UpdateTo != nil:
		s = *e.UpdateTo
	default:
		s = "at least " + cmp.Or(e.atLeast, *e.FixedIn)
		if e.FixedInBranchDependent {
			notes = append(notes, "branch fix")
		}
	}
	if e.SomeUnfixed {
		notes = append(notes, "some unfixed")
	}
	if len(notes) > 0 {
		s += " (" + strings.Join(notes, ", ") + ")"
	}
	return s
}

const atLeastNote = `"At least" means that ` + report.AtLeastMeaning

// atLeastText explains the cells that say "at least"; "" without one.
func atLeastText(es []ComponentExposure) string {
	for _, e := range es {
		if strings.HasPrefix(updateText(e), "at least ") {
			return atLeastNote
		}
	}
	return ""
}
