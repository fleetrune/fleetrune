package fleet

import (
	"slices"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/model"
)

// plugins/foo.php and mu-plugins/foo.php are two plugins with one slug and one
// entry ID. A finding does not say which of them it is about, but its version
// does. This file keeps the two apart when scans are compared.

// twins tells which plugin of the one scan is which in the other.
type twins struct {
	plugins    map[*model.Inventory]map[string][]model.Plugin // of each scan, by entry ID
	before     *model.Inventory
	after      *model.Inventory
	allVisible bool // both lists are complete
}

func newTwins(before, after *model.Inventory) twins {
	t := twins{map[*model.Inventory]map[string][]model.Plugin{}, before, after,
		listComplete(before, model.ComponentPlugin) && listComplete(after, model.ComponentPlugin)}
	for _, inv := range []*model.Inventory{before, after} {
		byEntry := map[string][]model.Plugin{}
		for _, p := range inv.Plugins {
			byEntry[p.EntryID] = append(byEntry[p.EntryID], p)
		}
		t.plugins[inv] = byEntry
	}
	return t
}

// moved reports whether a plugin is in one of the two folders before and in the
// other one after, so that it is taken for the same one. An incomplete list can
// hide the plugin that was there before.
func (t twins) moved(entry string) bool {
	b, a := t.plugins[t.before][entry], t.plugins[t.after][entry]
	return t.allVisible && len(b) == 1 && len(a) == 1 && b[0].Kind != a[0].Kind
}

// kinds returns the kinds of the plugins of inv that f is about: two when both
// have the version of the finding. "" stands for any, where there is nothing to
// keep apart.
func (t twins) kinds(inv *model.Inventory, f model.Finding) []string {
	if f.ComponentType != model.ComponentPlugin || f.EntryID == nil || t.moved(*f.EntryID) {
		return []string{""}
	}
	var out []string
	for _, p := range t.plugins[inv][*f.EntryID] {
		if deref(p.Version) == f.InstalledVersion {
			out = append(out, p.Kind)
		}
	}
	if len(out) == 0 {
		return []string{""}
	}
	return out
}

// meansTwin reports whether an undetermined plugin of inv is the other one of
// its name, not the one of this kind.
func meansTwin(inv *model.Inventory, slug, entry, kind string) bool {
	twin := false
	for _, p := range inv.Plugins {
		if p.Slug != slug || p.EntryID != entry || p.Version != nil && advisory.ValidVersion(*p.Version) {
			continue
		}
		if p.Kind == kind {
			return false
		}
		twin = true
	}
	return kind != "" && twin
}

// foundAs is a finding of one scan under one of its keys.
type foundAs struct {
	finding model.Finding
	kind    string
}

// findingIndex finds the findings of a scan by their keys. Under one key, those
// whose own key it is come before those that only have a merged report with it.
type findingIndex map[string][]foundAs

func (t twins) index(inv *model.Inventory, compared func(typ string) bool) findingIndex {
	x := findingIndex{}
	for _, own := range []bool{true, false} {
		for _, f := range inv.Findings {
			f = complete(f)
			for i, k := range findingKeys(f, compared) {
				if (i == 0) != own {
					continue
				}
				for _, kind := range t.kinds(inv, f) {
					x[k] = append(x[k], foundAs{f, kind})
				}
			}
		}
	}
	return x
}

// find returns the finding with one of the keys about the plugin of a kind.
func (x findingIndex) find(keys []string, kind string) (model.Finding, bool) {
	for _, k := range keys {
		if i := slices.IndexFunc(x[k], func(e foundAs) bool { return kind == "" || e.kind == "" || e.kind == kind }); i >= 0 {
			return x[k][i].finding, true
		}
	}
	return model.Finding{}, false
}
