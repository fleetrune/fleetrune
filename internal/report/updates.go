package report

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report/textfmt"
)

// maxShownPerComponent is how many findings per component the text report
// details unless Options.AllFindings is set.
const maxShownPerComponent = 3

// componentUpdate is one row of the action table at the top of the
// vulnerability section: one installed component with rated findings.
type componentUpdate struct {
	typ, slug string
	entry     *string
	installed string
	counts    SeverityCounts
	exploited int    // findings known to be exploited
	group     string // of a Composer package
	malicious bool   // the installed package is malware
	packages  bool   // updating means updating a Composer package
	unfixed   int    // findings that list no fix above the installed version
	target    string // highest fixed version, "" when nothing has a fix
	sure      string // the version that the matcher compared with all records
	confirmed bool   // target is that version
	// found is what the matcher says when target is not that version. A saved
	// inventory does not have it.
	found *advisory.UpdateTarget
}

func (u componentUpdate) urgent() bool { return u.exploited > 0 || u.malicious }

// to renders the "update to" cell.
func (u componentUpdate) to() string {
	switch {
	case u.malicious:
		return "remove it"
	case u.target == "":
		return "no fix listed"
	case u.confirmed:
		return u.target
	case u.found == nil:
		return "at least " + u.target
	case u.found.State == advisory.NoneKnown:
		return "later than " + u.target
	}
	s := u.found.Version
	if u.found.State != advisory.Clean {
		s = "at least " + s
	}
	if u.found.Instead != "" {
		s += ", not " + u.found.Instead
	}
	return s
}

// WithoutFix counts rated findings that list no fixed version above the
// installed one. A malicious package is left out: removing it is the fix.
func WithoutFix(fs []model.Finding) int {
	n := 0
	for _, f := range fs {
		if f.FixedVersion == nil && f.Severity != model.SeverityUnknown && !f.Malicious {
			n++
		}
	}
	return n
}

// componentUpdates groups the rated findings by component: those
// with an urgent one first (see CompareUrgent), then worst first. Which target
// is confirmed is in the findings (extended), or only targets knows.
func componentUpdates(fs []model.Finding, extended bool, targets []advisory.UpdateTarget) []componentUpdate {
	to, found := advisory.ConfirmedUpdates(fs, targets), advisory.TargetOf(targets)
	if extended {
		to = func(f *model.Finding) string { return deref(f.UpdateTo) }
	}
	idx := map[string]int{}
	var out []componentUpdate
	for _, f := range fs {
		if f.Severity == model.SeverityUnknown {
			continue
		}
		k := componentKey(f.ComponentType, f.Slug, f.EntryID, f.InstalledVersion) + "\x00" + deref(f.ComposerGroup)
		i, seen := idx[k]
		if !seen {
			i = len(out)
			idx[k] = i
			out = append(out, componentUpdate{typ: f.ComponentType, slug: f.Slug, entry: f.EntryID, installed: f.InstalledVersion, group: deref(f.ComposerGroup)})
		}
		u := &out[i]
		u.counts.Add(f.Severity)
		if f.KnownExploited != nil {
			u.exploited++
		}
		u.malicious = u.malicious || f.Malicious
		u.packages = u.packages || f.ComponentType == model.ComponentComposer || len(f.AlsoReported) > 0
		switch {
		case f.Malicious:
		case f.FixedVersion == nil:
			u.unfixed++
		case u.target == "":
			u.target = *f.FixedVersion
		default:
			u.target = advisory.HigherVersion(u.typ, u.target, *f.FixedVersion)
		}
		if v := to(&f); v != "" {
			u.sure = v
		}
		u.found = found(&f)
	}
	for i := range out {
		u := &out[i]
		if u.sure != "" && u.target != "" && advisory.SameVersion(u.typ, u.target, u.sure) {
			u.target, u.confirmed = u.sure, true
		}
		// The matcher's answer is about all findings. It says nothing about
		// the highest fix of some of them, when the others are accepted.
		if u.found != nil && !advisory.SameVersion(u.typ, cmp.Or(u.found.Instead, u.found.Version), u.target) {
			u.found = nil
		}
	}
	slices.SortStableFunc(out, func(a, b componentUpdate) int {
		if a.urgent() != b.urgent() {
			return pick(a.urgent(), -1, 1)
		}
		for _, s := range severityOrder {
			if c := cmp.Compare(b.counts.Get(s), a.counts.Get(s)); c != 0 {
				return c
			}
		}
		return cmp.Or(cmp.Compare(typeRank(a.typ), typeRank(b.typ)),
			textfmt.NaturalCompare(a.slug, b.slug), textfmt.NaturalCompare(deref(a.entry), deref(b.entry)))
	})
	return out
}

// AtLeastMeaning explains "at least" where no more is known. The fleet views use it too.
const AtLeastMeaning = "a later version can be needed: the one named may still have a known vulnerability, one of the findings or another."

// What the other answers of the matcher mean. The fleet views use them too.
const (
	NotMeaning     = "The version after \"not\" fixes a finding here, but the data also lists it as affected by a known vulnerability, which the one before it does not have."
	LaterMeaning   = "Where it says \"later than\", the data lists that version, and every later one that it names as a fix, as affected by a known vulnerability: look for a newer one."
	CoveredMeaning = "Where it says \"at least\", that version clears every finding that has a fix, but one without a fix covers it as well, and the data names no version that is free of it."
)

// updateNote explains the table's last columns, as far as this table uses
// them.
func updateNote(us []componentUpdate) string {
	fixable, not, atLeast, covered, none, unfixed, malicious, packages := false, false, false, false, false, false, false, false
	for _, u := range us {
		malicious = malicious || u.malicious
		if u.malicious {
			continue
		}
		fixable = fixable || u.target != ""
		if cell := u.to(); u.target != "" && !u.confirmed {
			not = not || strings.Contains(cell, ", not ")
			none = none || strings.HasPrefix(cell, "later than ")
			if strings.HasPrefix(cell, "at least ") {
				known := u.found != nil && u.found.State == advisory.Unfixed
				covered, atLeast = covered || known, atLeast || !known
			}
		}
		unfixed = unfixed || u.unfixed > 0
		packages = packages || u.packages && u.target != ""
	}
	var parts []string
	if malicious {
		parts = append(parts, "First remove the packages marked \"remove it\": they are malware, and no update makes them safe.")
	}
	if fixable {
		parts = append(parts, "Next step: update each component to the version under \"Update to\", or later, and scan again. That clears every finding here that has a fix.")
	}
	if packages {
		parts = append(parts, textComposerUpdate)
	}
	if not {
		parts = append(parts, NotMeaning)
	}
	if none {
		parts = append(parts, LaterMeaning)
	}
	switch {
	case atLeast:
		parts = append(parts, "Where it says \"at least\", "+AtLeastMeaning)
	case covered:
		parts = append(parts, CoveredMeaning)
	}
	if unfixed {
		parts = append(parts, "\"No fix\" counts findings that list no fixed version, which no update is known to clear; consider replacing a plugin or theme that has one.")
	}
	return strings.Join(parts, " ")
}

// hiddenText describes findings left out of the details: "… and 4 more for
// forms (plugin): 1 critical, 2 high, 1 informational; use ...".
func hiddenText(comp string, hidden SeverityCounts) string {
	return fmt.Sprintf("… and %s more for %s: %s; use --all-findings or --format=json", FormatInt(hidden.Total()), comp, hidden.FullBreakdown())
}
