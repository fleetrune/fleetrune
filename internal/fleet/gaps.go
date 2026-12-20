package fleet

import (
	"fmt"
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
)

// What a view cannot answer. "Nothing found" and "not looked at" must never
// look the same: text and Markdown say it in the view, and for CSV and JSON
// Messages gives the same sentences for stderr.

// PartlyChecked is a site whose findings may be incomplete, because the scan
// was partial.
type PartlyChecked struct {
	Site  string `json:"site"`
	Cause string `json:"cause"`
}

// IncompleteList is a list of a site that misses something the scan could not
// read, so that a component may be there without being in the list.
type IncompleteList struct {
	Site  string `json:"site"`
	List  string `json:"list"`  // plugins, themes or composer
	Cause string `json:"cause"` // reason codes of the check
}

// listGap returns why a list that is there may miss a component; "" when it is
// complete. A component without a version is in the list.
func listGap(inv *model.Inventory, check string) string {
	for _, c := range inv.Checks {
		reason := deref(c.Reason)
		switch {
		case c.ID != check || c.Status != model.CheckPartial && c.Status != model.CheckFailed:
		case reason == model.ReasonUnknownVersion:
		case reason == model.ReasonMalformed && check == model.CheckThemes: // only its parent is unknown
		case reason == model.ReasonMultipleReasons && len(c.Skipped) > 0:
			var codes []string
			for _, s := range c.Skipped {
				codes = append(codes, s.Reason)
			}
			return strings.Join(codes, ", ")
		default:
			return reason
		}
	}
	return ""
}

// listGaps notes which of a site's lists of plugins and themes, and with composer
// also of packages, are missing or incomplete.
func listGaps(site Site, plugins, themes, composer bool) (missing []NotChecked, incomplete []IncompleteList) {
	inv := site.Inv
	for _, l := range []struct {
		asked, there bool
		list, check  string
	}{
		{plugins, inv.Plugins != nil, "plugins", model.CheckPlugins},
		{themes, inv.Themes != nil, "themes", model.CheckThemes},
		{composer, inv.Composer != nil, "composer", model.CheckComposer},
	} {
		if !l.asked {
			continue
		}
		if !l.there {
			missing = append(missing, NotChecked{Site: site.Name, List: l.list})
		} else if cause := listGap(inv, l.check); cause != "" {
			incomplete = append(incomplete, IncompleteList{Site: site.Name, List: l.list, Cause: cause})
		}
	}
	return missing, incomplete
}

// partlyChecked returns the sites that were checked, but not completely.
func partlyChecked(sites []Site) []PartlyChecked {
	out := []PartlyChecked{}
	for _, s := range sites {
		if !incompleteCore(s.Inv) && (!checked(s.Inv) || s.Inv.Status != model.StatusPartial && report.MissedCore(s.Inv) == "") {
			continue
		}
		cause := CheckedPartly(s.Inv)
		if s.Inv.Advisories == nil && cause == model.CheckAdvisories+" check: "+model.ReasonNoDataset {
			continue // named as a site where only packages were checked
		}
		out = append(out, PartlyChecked{s.Name, cause})
	}
	slices.SortFunc(out, func(a, b PartlyChecked) int { return strings.Compare(a.Site, b.Site) })
	return out
}

func partlyCheckedText(ps []PartlyChecked, join func([]string) string) []string {
	var names, causes, out []string
	for _, p := range ps {
		names, causes = append(names, p.Site), append(causes, p.Cause)
	}
	for _, x := range ByCause("Only partly checked", names, causes) {
		out = append(out, x.Text+": "+join(x.Sites)+".")
	}
	return out
}

// Checked reports whether a site has a result of the check for known
// vulnerabilities at all.
func Checked(inv *model.Inventory) bool { return checked(inv) }

// NotFoundSoftware is how many plugins and themes only composer.lock names, on a
// site that is to be named for them, else 0.
func NotFoundSoftware(inv *model.Inventory) int {
	if !hasMissing(inv) {
		return 0
	}
	return *missingSoftware(inv)
}

// listWords are the names of the lists for people.
var listWords = map[string]string{"plugins": "plugin", "themes": "theme", "composer": "Composer package"}

// listGapText says which lists could not answer, and which answer may be
// incomplete.
func listGapText(missing []NotChecked, incomplete []IncompleteList, join func([]string) string) []string {
	out := notCheckedLines(missing, join)
	for _, list := range []string{"plugins", "themes", "composer"} {
		var names, causes []string
		for _, l := range incomplete {
			if l.List == list {
				names, causes = append(names, l.Site), append(causes, l.Cause)
			}
		}
		for _, x := range ByCause("", names, causes) {
			is := "lists of " + report.FormatInt(len(x.Sites)) + " sites are"
			if len(x.Sites) == 1 {
				is = "list of 1 site is"
			}
			out = append(out, fmt.Sprintf("The %s %s incomplete%s, so something may be missing from this answer: %s.", listWords[list], is, x.Text, join(x.Sites)))
		}
	}
	return out
}

func joinNames(names []string) string { return strings.Join(names, ", ") }

// Message is a sentence for stderr about a view in CSV or JSON.
type Message struct {
	Warning bool // something was not checked; else it is only a note
	Text    string
}

// Messages returns what a reader of the CSV or JSON of a view has to know and
// text shows in the view: the filter, and what was not checked. failOn says
// that the sites --fail-on cannot answer for are named anyway.
func Messages(v any, failOn bool) []Message {
	var out []Message
	add := func(warning bool, texts ...string) {
		for _, s := range texts {
			if s != "" {
				out = append(out, Message{warning, s})
			}
		}
	}
	add(false, listNotes(v)...)
	switch x := displayOrder(v).(type) {
	case CoverageList:
		add(true, x.gaps()...)
	case ClientViews:
		for _, c := range x.ByClient {
			for _, m := range Messages(c.View, failOn) {
				add(m.Warning, c.heading()+": "+m.Text)
			}
		}
	case FleetSummary:
		add(true, missedText(x.missed, someNames))
	case ReleaseList:
		add(false, x.note())
	case FindResult:
		add(false, x.Query.note())
		add(true, missedText(x.missed, someNames))
		add(true, listGapText(x.NotChecked, x.IncompleteLists, someNames)...)
	case ComponentMatrix:
		add(false, x.note())
		add(true, missedText(x.missed, someNames))
		add(true, listGapText(x.NotChecked, x.IncompleteLists, someNames)...)
	case FindingList:
		add(false, x.note(), leftOutText(x))
		gaps, other := notCheckedText(x, someNames)
		if !failOn {
			add(true, gaps...)
		}
		add(true, other...)
	case DiffResult:
		for _, n := range x.Notes {
			if !slices.Contains(x.Warnings, n) { // those are on stderr in every format
				add(false, n)
			}
		}
	case FleetDiff:
		add(false, x.collectionNote(), x.datasetNote(), x.filterText())
		unanswered, notes := x.notices()
		if !failOn {
			add(true, unanswered...)
			add(false, x.knownNotices()...)
		}
		add(false, notes...)
	}
	return out
}
