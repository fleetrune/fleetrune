package fleet

import (
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
)

// Plugins and themes that only composer.lock has. They were not compared with
// the advisories for plugins and themes, so a site that has some is named. A scan
// is not partial because of them, and --fail-on of findings and scan lets them
// pass; a diff says what is new.

// missingSoftware returns how many there are; nil when nobody can tell. Where
// only one of the two lists was read, those of its kind are known for certain,
// and none of them is no answer.
func missingSoftware(inv *model.Inventory) *int {
	if inv.MissingSoftware != nil {
		return inv.MissingSoftware
	}
	n := len(model.MissingSoftware(inv))
	if n == 0 && (inv.Plugins == nil || inv.Themes == nil || inv.Composer == nil) {
		return nil
	}
	return &n
}

// hasMissing reports whether a site is to be named for them. One where no plugin
// was compared is named for that.
func hasMissing(inv *model.Inventory) bool {
	n := missingSoftware(inv)
	return n != nil && *n > 0 && inv.Advisories != nil && checked(inv)
}

// missingNames returns the packages; nil when only their number is known.
func missingNames(inv *model.Inventory) []string {
	var out []string
	for _, p := range model.MissingSoftware(inv) {
		out = append(out, p.Name)
	}
	return out
}

// newMissing reports whether now has some that before did not, and what they are.
func newMissing(before, now *model.Inventory) (bool, string) {
	if !hasMissing(now) || !hasMissing(before) { // what nobody was told is new
		return hasMissing(now), missingCause(now, missingNames(now))
	}
	if before.Composer == nil || now.Composer == nil {
		return *missingSoftware(now) > *missingSoftware(before), missingCause(now, missingNames(now))
	}
	old := missingNames(before)
	names := slices.DeleteFunc(missingNames(now), func(n string) bool {
		return slices.ContainsFunc(old, func(o string) bool { return strings.EqualFold(o, n) })
	})
	return len(names) > 0, missingCause(now, names)
}

// missingCause names them in a few words, or says how many there are.
func missingCause(inv *model.Inventory, names []string) string {
	const most = 3
	if len(names) == 0 {
		return plural(*missingSoftware(inv), "plugin or theme", "plugins or themes")
	}
	if more := len(names) - most; more > 0 {
		names = append(names[:most:most], report.FormatInt(more)+" more")
	}
	return strings.Join(names, ", ")
}

var textMissing = ProblemText(ProblemMissingSoftware)

// missingLines names the sites, those with the same packages in one sentence.
func missingLines(ms []MissingSoftware, join func([]string) string) []string {
	var names, causes, out []string
	for _, m := range ms {
		names, causes = append(names, m.Site), append(causes, m.cause)
	}
	for _, x := range ByCause(textMissing, names, causes) {
		out = append(out, x.Text+": "+join(x.Sites)+".")
	}
	return out
}

// missingSummary is the sentence of the summary, with the number on each site.
func missingSummary(s FleetSummary) string {
	var names []string
	for _, r := range s.Sites {
		if r.notFound {
			names = append(names, r.Name+" ("+report.FormatInt(*r.MissingSoftware)+")")
		}
	}
	if len(names) == 0 {
		return ""
	}
	return " " + textMissing + ": " + someNames(names) + "."
}
