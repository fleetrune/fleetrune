package fleet

import (
	"fmt"
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
	tf "github.com/fleetrune/fleetrune/internal/report/textfmt"
)

// What the absence of a component from a list proves. Findings, components and
// the question whether less was checked all use listComplete.

// checkOf names the check that lists a type of component.
var checkOf = map[string]string{TypeComposer: model.CheckComposer, model.ComponentTheme: model.CheckThemes, model.ComponentPlugin: model.CheckPlugins}

// hasList reports whether the scan has the list for a type of component.
func hasList(inv *model.Inventory, typ string) bool {
	switch typ {
	case model.ComponentPlugin:
		return inv.Plugins != nil
	case model.ComponentTheme:
		return inv.Themes != nil
	case TypeComposer:
		return inv.Composer != nil
	}
	return false
}

// listComplete reports whether a component that is not in the list of the scan
// was not on the site either.
func listComplete(inv *model.Inventory, typ string) bool {
	// A repository cannot prove the removal of another installed component.
	if inv.WordPress.Component && typ != TypeComposer {
		return false
	}
	return hasList(inv, typ) && listGap(inv, checkOf[typ]) == ""
}

// componentKind is one way a component can differ between two scans.
type componentKind struct {
	what     string // for people; kind is the same for the CSV
	kind     string
	from, to bool // has a version in the old, the new scan
	style    tf.Style
	of       func(*SiteDiff) *[]Change
}

// componentKinds are in the order of the views.
var componentKinds = []componentKind{
	{"updated", "updated", true, true, tf.Cyan, func(d *SiteDiff) *[]Change { return &d.Updated }},
	{"spelling only", "spelling", true, true, tf.Dim, func(d *SiteDiff) *[]Change { return &d.Spellings }},
	{"added", "added", false, true, tf.Green, func(d *SiteDiff) *[]Change { return &d.Added }},
	{"not known before", "not_known_before", false, true, tf.Yellow, func(d *SiteDiff) *[]Change { return &d.NotKnown }},
	{"removed", "removed", true, false, tf.Magenta, func(d *SiteDiff) *[]Change { return &d.Removed }},
	{"not seen now", "not_seen_now", true, false, tf.Yellow, func(d *SiteDiff) *[]Change { return &d.NotSeen }},
}

// versions are the cells from and to.
func (k componentKind) versions(c Change) (from, to string) {
	if k.from {
		from = verText(c.Old)
	}
	if k.to {
		to = verText(c.New)
	}
	return from, to
}

// components returns the component part of d, so that both diff views share
// what they say about it.
func (d *DiffResult) components() *SiteDiff {
	return &SiteDiff{Core: d.Core, Added: d.Added, Removed: d.Removed, Updated: d.Updated, Spellings: d.Spellings, NotSeen: d.NotSeen, NotKnown: d.NotKnown, before: d.before, after: d.after}
}

// rows returns the changes of a kind that get a row in text and Markdown.
// Components of a list that one scan does not have at all are not among them:
// unreadLists has one line for each such list.
func (d *SiteDiff) rows(k componentKind) []Change {
	cs := slices.Clone(*k.of(d))
	switch k.kind {
	case "updated":
		if d.Core != nil {
			cs = append([]Change{*d.Core}, cs...)
		}
	case "not_seen_now":
		return slices.DeleteFunc(cs, func(c Change) bool { return !hasList(d.after, c.ComponentType) })
	case "not_known_before":
		return slices.DeleteFunc(cs, func(c Change) bool { return !hasList(d.before, c.ComponentType) })
	}
	return cs
}

// unreadList is a list that one of two scans does not have, although the other
// one lists components for it.
type unreadList struct {
	typ, cause string
	now        bool // it is the new scan that lacks it
	n          int
}

func (d *SiteDiff) unreadLists() []unreadList {
	var out []unreadList
	for _, side := range []struct {
		now bool
		inv *model.Inventory
		cs  []Change
	}{{true, d.after, d.NotSeen}, {false, d.before, d.NotKnown}} {
		for _, typ := range []string{model.ComponentPlugin, model.ComponentTheme, TypeComposer} {
			n := 0
			for _, c := range side.cs {
				if c.ComponentType == typ {
					n++
				}
			}
			if n > 0 && !hasList(side.inv, typ) {
				out = append(out, unreadList{typ, listGap(side.inv, checkOf[typ]), side.now, n})
			}
		}
	}
	return out
}

// noChanges is what stands in place of an empty table.
func (d *SiteDiff) noChanges() string {
	if len(d.unreadLists()) > 0 {
		return "No other component changes."
	}
	return "No component changes."
}

// text is the sentence about the list. scan names the scan that has the
// components: old or "before", new or "after".
func (l unreadList) text(scan string) string {
	name := map[string]string{model.ComponentPlugin: "plugin", model.ComponentTheme: "theme", TypeComposer: "Composer package"}[l.typ]
	when, what, was, then := "before", "added", "known then", "they were"
	if l.now {
		when, what, was = "now", "removed", "seen"
	}
	verb := "were"
	if l.n == 1 {
		verb, then = "was", "it was"
	}
	cause := ""
	if l.cause != "" {
		cause = " (" + l.cause + ")"
	}
	return fmt.Sprintf("The %s list could not be read %s%s, so %s of the %s scan %s not %s. That is no proof that %s %s.",
		name, when, cause, plural(l.n, name, name+"s"), scan, verb, was, then, what)
}

// seenNotes are the sentences of a diff of two files about components that are
// in only one scan while the other one could not say so.
func seenNotes(d *SiteDiff) []string {
	var out []string
	for _, l := range d.unreadLists() {
		out = append(out, l.text(map[bool]string{true: `"before"`, false: `"after"`}[l.now]))
	}
	for _, k := range componentKinds {
		var causes []string
		rows := d.rows(k)
		inv, text := d.after, `%s of the "before" scan %s not seen now, but the list %s would be in is incomplete (%s). That is no proof that %s removed.`
		switch k.kind {
		case "not_seen_now":
		case "not_known_before":
			inv, text = d.before, `%s of the "after" scan %s not known before, but the list %s would have been in was incomplete (%s). That is no proof that %s added.`
		default:
			continue
		}
		if len(rows) == 0 {
			continue
		}
		for _, c := range rows {
			check := checkOf[c.ComponentType]
			if s := check + ": " + listGap(inv, check); !slices.Contains(causes, s) {
				causes = append(causes, s)
			}
		}
		was, it, itWas := "were", "they", "they were"
		if len(rows) == 1 {
			was, it, itWas = "was", "it", "it was"
		}
		out = append(out, fmt.Sprintf(text, plural(len(rows), "component", "components"), was, it, strings.Join(causes, "; "), itWas))
	}
	return out
}

// unreadNotices says the same for many sites.
func (d FleetDiff) unreadNotices() []string {
	type group struct {
		l     unreadList
		sites []string
	}
	var groups []*group
	for i := range d.Sites {
		for _, l := range d.Sites[i].unreadLists() {
			j := slices.IndexFunc(groups, func(g *group) bool { return g.l.typ == l.typ && g.l.cause == l.cause && g.l.now == l.now })
			if j < 0 {
				groups, j = append(groups, &group{l: unreadList{l.typ, l.cause, l.now, 0}}), len(groups)
			}
			groups[j].l.n += l.n
			groups[j].sites = append(groups[j].sites, d.Sites[i].Site)
		}
	}
	var out []string
	for _, g := range groups {
		out = append(out, g.l.text(map[bool]string{true: "old", false: "new"}[g.l.now])+" On: "+someNames(g.sites)+".")
	}
	return out
}

const unseenMeansNote = "Not seen now, not known before: the list of that scan is incomplete, so it does not show whether the component was removed or added."

// lostComponents are those of the old scan that the incomplete list of the new
// one does not show: nobody can say whether they are still there. The count of
// links can be the same when one takes the place of another, so it proves
// nothing.
func lostComponents(d *SiteDiff) []report.Gap {
	var out []report.Gap
	for _, c := range d.NotSeen {
		text := c.Slug + " (" + c.ComponentType + ") is not in the incomplete list"
		if check := checkOf[c.ComponentType]; !hasList(d.after, c.ComponentType) {
			text = check + " check: " + listGap(d.after, check)
		}
		out = append(out, report.Gap{Text: text})
	}
	return out
}
