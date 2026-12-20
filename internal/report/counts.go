package report

import (
	"cmp"
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
)

// A folder, a single file and a must-use plugin can all share a slug.
// A finding for one entry ID and version can cover both plugin directories.
type component struct{ typ, slug, kind, file string }

// ComponentKey lets other views group entries by the same rule as Groups.
type ComponentKey = component

// PluginKey identifies the installation independently of its version.
func PluginKey(p *model.Plugin) ComponentKey {
	k := component{typ: model.ComponentPlugin, slug: p.Slug, kind: p.Kind}
	if !strings.Contains(p.EntryID, "/") {
		k.file = p.EntryID
	}
	return k
}

func (n ComponentNames) components(typ, slug string, id *string, version string) []component {
	var keys []component
	for _, p := range n.plugins[deref(id)] {
		if deref(p.Version) != version {
			continue
		}
		keys = append(keys, PluginKey(p))
	}
	if len(keys) == 0 {
		return []component{{typ: typ, slug: slug}}
	}
	return keys
}

func (n ComponentNames) distinctComponents(fs []model.Finding) int {
	seen := map[component]bool{}
	for _, f := range fs {
		for _, k := range n.components(f.ComponentType, f.Slug, f.EntryID, f.InstalledVersion) {
			seen[k] = true
		}
	}
	return len(seen)
}

// FindingGroup is one advisory on one installed component of one site.
// Entries indexes the original findings, including every version and fix.
type FindingGroup struct {
	component
	Entries []int
}

// PluginKind distinguishes installations without putting a path in a brief.
func (g FindingGroup) PluginKind() string {
	kind := ""
	if g.kind == model.PluginMustUse {
		kind = "must-use"
	}
	if g.file != "" {
		kind += "/single"
	}
	return kind
}

// Groups is the counting rule for all views. Accepted findings are
// reported separately. Never replace the inventory's per-entry findings.
func (n ComponentNames) Groups(fs []model.Finding) []FindingGroup {
	type key struct {
		component
		advisory string
		accepted bool
	}
	seen := map[key]int{}
	var groups []FindingGroup
	for i, f := range fs {
		for _, c := range n.components(f.ComponentType, f.Slug, f.EntryID, f.InstalledVersion) {
			k := key{c, f.AdvisoryID, f.Accepted != nil}
			j, ok := seen[k]
			if !ok {
				j = len(groups)
				seen[k] = j
				groups = append(groups, FindingGroup{component: c})
			}
			groups[j].Entries = append(groups[j].Entries, i)
		}
	}
	return groups
}

// Counted keeps the highest severity and warnings from any matching
// entry. Use only for counts. The files can disagree about the fix.
func (g FindingGroup) Counted(fs []model.Finding) model.Finding {
	f := fs[g.Entries[0]]
	for _, i := range g.Entries[1:] {
		x := fs[i]
		if model.SeverityRank(x.Severity) > model.SeverityRank(f.Severity) {
			f.Severity = x.Severity
		}
		if x.FixedVersion == nil && !IsInformational(x) {
			f.FixedVersion = nil
		}
		f.KnownExploited = cmp.Or(f.KnownExploited, x.KnownExploited)
		f.ExpiredAcceptance = cmp.Or(f.ExpiredAcceptance, x.ExpiredAcceptance)
		f.SuspendedAcceptance = cmp.Or(f.SuspendedAcceptance, x.SuspendedAcceptance)
	}
	return f
}

// Distinct returns one finding per group for counts only.
func (n ComponentNames) Distinct(fs []model.Finding) []model.Finding {
	groups := n.Groups(fs)
	out := make([]model.Finding, 0, len(groups))
	for _, g := range groups {
		out = append(out, g.Counted(fs))
	}
	return out
}

// CountedFindings separates open and accepted counts for one inventory.
func CountedFindings(inv *model.Inventory) (open, accepted []model.Finding) {
	return SplitAccepted(NamesOf(inv.Plugins).Distinct(inv.Findings))
}

// ManualCheck is an advisory to compare by hand, never a finding. Older
// inventories may name only the component, without an ID or severity.
type ManualCheck struct {
	CheckedByHand      bool
	Until              string
	Name, ID, Severity string
}

// ManualChecks counts the same advisory once per component, as Groups does.
// Keep a reviewed branch separate from a pending check of the same package.
// An entry ID may name both an ordinary and a must-use plugin.
func (n ComponentNames) ManualChecks(refs []model.ComponentRef, id, minSeverity string) []ManualCheck {
	type key struct {
		component
		id      string
		checked bool
	}
	seen := map[key]int{}
	var out []ManualCheck
	for _, r := range refs {
		add := func(c component, name string) {
			record := func(d model.UncheckedAdvisory) {
				if id != "" && d.AdvisoryID != id || model.SeverityRank(d.Severity) < model.SeverityRank(minSeverity) {
					return
				}
				k := key{c, d.AdvisoryID, r.CheckedByHand}
				if i, ok := seen[k]; ok {
					if model.SeverityRank(d.Severity) > model.SeverityRank(out[i].Severity) {
						out[i].Severity = d.Severity
					}
					return
				}
				seen[k] = len(out)
				out = append(out, ManualCheck{r.CheckedByHand, r.Until, name, d.AdvisoryID, d.Severity})
			}
			if len(r.Details) == 0 {
				record(model.UncheckedAdvisory{})
			}
			for _, d := range r.Details {
				record(d)
			}
		}
		ps := n.plugins[deref(r.EntryID)]
		if len(ps) == 0 {
			add(component{typ: r.ComponentType, slug: r.Slug}, n.undeterminedLabel(r))
			continue
		}
		for _, p := range ps {
			if unusableVersion(p) || !slices.ContainsFunc(ps, unusableVersion) {
				add(PluginKey(p), pluginName(*p, false))
			}
		}
	}
	return out
}
