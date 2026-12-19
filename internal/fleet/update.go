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
// scan compared with all it knew about the component, when that is the highest
// fix; one of format 1.2 also what the scan found when it is not. For every
// other one a later version can be needed, and the views say "at least".

// target is what the inventory of a finding says about the component.
type target struct {
	site      string
	version   string   // "" when no update clears the finding
	spellings []string // all spellings of version when there is more than one
	sure      bool
	tell      bool // the fixed version of the finding does not say it
	// unfixed counts the open findings of the component without a fix, which
	// stay after the update: -1 when the sites differ.
	unfixed int
	// From update_advice: instead is the highest fix when version is a later
	// one, because that one is vulnerable itself. later: version is the highest
	// fix, and every later fix in the data is vulnerable too. covered: version
	// is the least, because an advisory without a fix covers it as well.
	instead        string
	later, covered bool
}

// text is the cell "update to" of a finding.
func (u target) text() string {
	s := u.written()
	if u.instead != "" {
		s += ", not " + u.instead
	}
	switch {
	case u.version == "" || u.sure && u.unfixed == 0:
		return s
	case u.sure:
		return s + " (" + report.FormatInt(u.unfixed) + " unfixed)"
	case u.later:
		return "later than " + s
	}
	return "at least " + s
}

// updatesOf returns the update for each finding of inv.
//
// What the scan checked, in update_to or update_advice, is about all findings of
// the component, accepted ones too. For an open finding it counts only when it
// is about the highest fix of the open ones, as in the report of the scan;
// otherwise the view says "at least" and that fix.
func updatesOf(inv *model.Inventory) func(model.Finding) target {
	var open []model.Finding
	fixes, openFixes, unfixed := map[string][]*model.Finding{}, map[string][]*model.Finding{}, map[string]int{}
	key := func(f *model.Finding) string {
		return strings.Join([]string{f.ComponentType, f.Slug, deref(f.EntryID), f.InstalledVersion}, "\x00")
	}
	for i := range inv.Findings {
		switch f := &inv.Findings[i]; {
		case advisory.Updatable(f):
			fixes[key(f)] = append(fixes[key(f)], f)
			if f.Accepted == nil {
				openFixes[key(f)] = append(openFixes[key(f)], f)
				open = append(open, *f)
			}
		case f.FixedVersion == nil && f.Severity != model.SeverityUnknown && !f.Malicious && f.Accepted == nil:
			unfixed[key(f)]++
		}
	}
	high, highOpen := advisory.HighestFixes(inv.Findings), advisory.HighestFixes(open)
	return func(f model.Finding) target {
		if !advisory.Updatable(&f) {
			return target{}
		}
		h, others := high(&f), fixes[key(&f)]
		if f.Accepted == nil {
			h, others = highOpen(&f), openFixes[key(&f)]
		}
		// Format 1.0 does not know. When every finding has the same fix, outside
		// its own range, there is nothing to add to it. A branch fix has its note.
		tell := inv.Extended() && !f.FixedVersionBranchDependent
		for _, g := range others {
			tell = tell || *g.FixedVersion != *f.FixedVersion || g.FixedVersionBranchDependent != f.FixedVersionBranchDependent
		}
		switch a := f.UpdateAdvice; {
		case f.UpdateTo != nil && advisory.SameVersion(f.ComponentType, *f.UpdateTo, h):
			return target{version: *f.UpdateTo, sure: true, tell: *f.UpdateTo != *f.FixedVersion, unfixed: unfixed[key(&f)]}
		case f.UpdateTo == nil && a != nil && advisory.SameVersion(f.ComponentType, cmp.Or(deref(a.InsteadOf), a.Version), h):
			u := target{version: a.Version, sure: a.State == model.AdviceClean, later: a.State == model.AdviceNoneKnown,
				covered: a.State == model.AdviceUnfixed, instead: deref(a.InsteadOf)}
			// As with update_to, a version that is this finding's own fix needs
			// no line of its own.
			u.tell = u.instead != "" || a.Version != *f.FixedVersion || u.later || !u.sure && tell
			if u.sure {
				u.unfixed = unfixed[key(&f)]
			}
			return u
		}
		return target{version: h, tell: tell}
	}
}

// commonUpdate joins what several sites say: the one version that all of them
// are sure of, or the highest as "at least". What update_advice adds stays only
// when all of them say it.
func commonUpdate(typ string, us []target) target {
	var out target
	written := Spellings{}
	for i, u := range us {
		if i == 0 {
			out = u
			written.Add(u.version, u.site)
			continue
		}
		same := out.version == u.version || advisory.SameRelease(typ, out.version, u.version)
		if !same || out.later != u.later || out.covered != u.covered ||
			out.instead != u.instead && !advisory.SameRelease(typ, out.instead, u.instead) {
			out.sure, out.instead, out.later, out.covered = false, "", false, false
		}
		out.sure = out.sure && u.sure
		out.tell = out.tell || u.tell
		if out.unfixed != u.unfixed {
			out.unfixed = -1
		}
		higher := advisory.HigherVersion(typ, out.version, u.version)
		if !same && higher != out.version {
			clear(written)
		}
		if same || higher == u.version {
			written.Add(u.version, u.site)
		}
		out.version = higher
	}
	out.version = written.Main(typ)
	out.spellings = written.list()
	return out
}

func (u target) written() string {
	if len(u.spellings) > 0 {
		return Written(u.version, u.spellings)
	}
	return u.version
}

// updateLine is the line below a finding whose fixed version alone would say too
// little; "" when there is nothing to add.
func updateLine(u target) string {
	switch {
	case !u.tell:
		return ""
	case u.sure:
		s := "update to " + u.written() + ", which also clears its other findings that have a fix"
		if u.instead != "" {
			s += "; not to " + u.instead + ", which has a known vulnerability itself"
		}
		switch {
		case u.unfixed < 0:
			s += "; some without a fix remain"
		case u.unfixed > 0:
			s += "; " + plural(u.unfixed, "without a fix remains", "without a fix remain")
		}
		return s
	case u.later:
		return "update to a version later than " + u.written() + ": the data lists it, and every later fix that it names, as affected by a known vulnerability"
	}
	return "update to " + u.text() + "; a later version can be needed"
}

// updateText is the cell "update to" of a component in the summary.
func updateText(e ComponentExposure) string {
	var notes []string
	s := ""
	instead := e.to.instead
	if instead != "" && len(e.FixedInSpellings) > 0 {
		instead = Written(*e.FixedIn, e.FixedInSpellings)
	}
	switch {
	case e.Malicious:
		return "remove it"
	case e.FixedIn == nil:
		return "no fix listed"
	case e.UpdateTo != nil:
		s = cmp.Or(e.to.written(), *e.UpdateTo)
		if instead != "" {
			s += ", not " + instead
		}
	case e.to.later:
		s = "later than " + e.to.written()
	default:
		s = "at least " + cmp.Or(e.to.written(), e.atLeast, *e.FixedIn)
		if instead != "" {
			s += ", not " + instead
		}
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

// atLeastText explains the cells that say "at least", "not" or "later than", as
// the report of one site does; "" without one.
func atLeastText(es []ComponentExposure) string {
	not, later, atLeast, covered := false, false, false, false
	for _, e := range es {
		cell := updateText(e)
		not = not || strings.Contains(cell, ", not ")
		later = later || strings.HasPrefix(cell, "later than ")
		if strings.HasPrefix(cell, "at least ") {
			atLeast, covered = atLeast || !e.to.covered, covered || e.to.covered
		}
	}
	var parts []string
	if not {
		parts = append(parts, report.NotMeaning)
	}
	if later {
		parts = append(parts, report.LaterMeaning)
	}
	switch {
	case atLeast:
		parts = append(parts, atLeastNote)
	case covered:
		parts = append(parts, report.CoveredMeaning)
	}
	return strings.Join(parts, " ")
}
