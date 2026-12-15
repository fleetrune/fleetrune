package report

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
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
	unfixed   int    // findings that list no fix above the installed version
	target    string // highest fixed version, "" when nothing has a fix
	confirmed bool   // the matcher checked target against the affected ranges
}

// to renders the "update to" cell.
func (u componentUpdate) to() string {
	switch {
	case u.target == "":
		return "no fix listed"
	case u.confirmed:
		return u.target
	}
	return "at least " + u.target
}

// WithoutFix counts rated findings that list no fixed version above the
// installed one.
func WithoutFix(fs []model.Finding) int {
	n := 0
	for _, f := range fs {
		if f.FixedVersion == nil && f.Severity != model.SeverityUnknown {
			n++
		}
	}
	return n
}

// componentUpdates groups the rated findings by component, worst first.
func componentUpdates(fs []model.Finding, confirmed []advisory.UpdateTarget) []componentUpdate {
	ok := map[string]string{}
	for _, t := range confirmed {
		ok[componentKey(t.Component.ComponentType, t.Component.Slug, t.Component.EntryID)] = t.Version
	}
	idx := map[string]int{}
	var out []componentUpdate
	for _, f := range fs {
		if f.Severity == model.SeverityUnknown {
			continue
		}
		k := componentKey(f.ComponentType, f.Slug, f.EntryID)
		i, seen := idx[k]
		if !seen {
			i = len(out)
			idx[k] = i
			out = append(out, componentUpdate{typ: f.ComponentType, slug: f.Slug, entry: f.EntryID, installed: f.InstalledVersion})
		}
		u := &out[i]
		u.counts.Add(f.Severity)
		switch {
		case f.FixedVersion == nil:
			u.unfixed++
		case u.target == "":
			u.target = *f.FixedVersion
		default:
			u.target = advisory.HigherVersion(u.target, *f.FixedVersion)
		}
	}
	for i := range out {
		u := &out[i]
		u.confirmed = u.target != "" && ok[componentKey(u.typ, u.slug, u.entry)] == u.target
	}
	slices.SortStableFunc(out, func(a, b componentUpdate) int {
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

// updateNote explains the table's last columns, as far as this table uses
// them.
func updateNote(us []componentUpdate) string {
	fixable, atLeast, unfixed := false, false, false
	for _, u := range us {
		fixable = fixable || u.target != ""
		atLeast = atLeast || u.target != "" && !u.confirmed
		unfixed = unfixed || u.unfixed > 0
	}
	var parts []string
	if fixable {
		parts = append(parts, "Next step: update each component to the version under \"Update to\", or later, and scan again. That clears every finding here that has a fix.")
	}
	if atLeast {
		parts = append(parts, "Where it says \"at least\", one of the findings may still cover that version, so a later one can be needed.")
	}
	if unfixed {
		parts = append(parts, "\"No fix\" counts findings that list no fixed version, which no update is known to clear; consider replacing a plugin or theme that has one.")
	}
	return strings.Join(parts, " ")
}

// hiddenText describes findings left out of the details: "… and 4 more for
// forms (plugin): 1 critical, 2 high, 1 informational; use ...".
func hiddenText(comp string, hidden SeverityCounts) string {
	var parts []string
	for _, s := range severityOrder {
		if n := hidden.Get(s); n > 0 {
			parts = append(parts, strconv.Itoa(n)+" "+severityLabel(s))
		}
	}
	return fmt.Sprintf("… and %s more for %s: %s; use --all-findings or --format=json", FormatInt(hidden.Total()), comp, strings.Join(parts, ", "))
}
