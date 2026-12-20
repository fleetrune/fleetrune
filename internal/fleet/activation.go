package fleet

import (
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
)

// Activation selects entries for display. Neither flag includes unknowns.
type Activation struct {
	Active *bool `json:"active,omitempty"`
}

func (a Activation) matches(state *bool) bool {
	return a.Active == nil || state != nil && *state == *a.Active
}

func (a Activation) flag() string {
	if a.Active == nil {
		return ""
	}
	if *a.Active {
		return "--active"
	}
	return "--inactive"
}

func (a Activation) note() string {
	if a.Active == nil {
		return ""
	}
	return "Only " + strings.TrimPrefix(a.flag(), "--") + " plugins and themes are shown. Unknown states are left out."
}

// A finding can belong to both a normal and a must-use plugin, even at
// the same version. Keep just the matching entries for names and counts.
// Keep all findings for update advice. The threshold uses the original site.
func (a Activation) forFindings(inv *model.Inventory) (*model.Inventory, func(model.Finding) bool) {
	if a.Active == nil {
		return inv, func(model.Finding) bool { return true }
	}
	view := *inv
	view.Plugins = slices.DeleteFunc(slices.Clone(inv.Plugins), func(p model.Plugin) bool { return !a.matches(p.Active) })
	view.Themes = slices.DeleteFunc(slices.Clone(inv.Themes), func(t model.Theme) bool { return !a.matches(t.Active) })
	type key struct{ typ, slug, entry, version string }
	selected := map[key]bool{}
	for item := range view.Installations() {
		if item.Active == nil {
			continue
		}
		k := key{item.Type, item.Slug, deref(item.EntryID), deref(item.Version)}
		selected[k] = true
		k.version = ""
		selected[k] = true
	}
	filter := func(d model.AdvisoryMeta) model.AdvisoryMeta {
		d.Undetermined = slices.DeleteFunc(slices.Clone(d.Undetermined), func(r model.ComponentRef) bool {
			return !selected[key{r.ComponentType, r.Slug, deref(r.EntryID), ""}]
		})
		return d
	}
	if inv.Advisories != nil {
		d := filter(*inv.Advisories)
		view.Advisories = &d
		view.AdditionalAdvisories = slices.Clone(inv.AdditionalAdvisories)
		for i, d := range view.AdditionalAdvisories {
			view.AdditionalAdvisories[i] = filter(d)
		}
	}
	if inv.ComposerAdvisories != nil {
		d := *inv.ComposerAdvisories
		d.Undetermined = nil
		view.ComposerAdvisories = &d
	}
	return &view, func(f model.Finding) bool {
		return selected[key{f.ComponentType, f.Slug, deref(f.EntryID), f.InstalledVersion}]
	}
}
