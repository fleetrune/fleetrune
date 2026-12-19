package report

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report/textfmt"
)

// A work item is about the installed component, even when several main
// files matched. Keep the table and the findings about individual files.
type workItem struct {
	site, name, installed, target                 string
	severity                                      string
	advisories                                    map[string]bool
	low, exploited, malicious, unfixed, different bool
}

func (w workItem) action() string {
	switch {
	case w.malicious:
		return "Remove"
	case w.different || w.target == "":
		return "Review"
	}
	return "Update"
}

func (w workItem) line() string {
	name := w.action() + " " + w.name + " " + w.installed
	if w.site != "" {
		name = w.site + ": " + name
	}
	switch {
	case w.malicious:
		name += " (malicious package)"
	case w.different:
		name += " (check each entry)"
	case w.target == "":
		name += " (no fix listed)"
	default:
		name += " → " + w.target
		if w.unfixed {
			name += " (some findings have no fix)"
		}
	}
	s := fmt.Sprintf("%s: %s, highest %s", name, plural(len(w.advisories), "advisory", "advisories"), w.severity)
	if w.low {
		s += " — check the plugin's origin first (its Update URI points elsewhere, so the name may match another plugin)"
	}
	if w.exploited {
		s += ", exploited"
	}
	return s
}

// WorkList groups the open findings shown in a report by action, with the
// most urgent first within each action.
type WorkList struct {
	items []*workItem
}

// AddSite uses the advice for all open findings, even when a severity
// filter leaves some out of the list. A lower severity can need a later fix.
func (l *WorkList) AddSite(site string, inv *model.Inventory, shown []model.Finding) {
	open, _ := SplitAccepted(inv.Findings)
	l.add(site, inv, shown, componentUpdates(open, inv.Extended(), Options{}.updates(inv)))
}

func (l *WorkList) add(site string, inv *model.Inventory, shown []model.Finding, updates []componentUpdate) {
	// A single file, a folder and a must-use plugin can share a slug.
	type entry struct{ path, version string }
	type component struct{ typ, slug, kind, file string }
	dups := duplicateSlugs(inv.Plugins)
	plugins := map[entry][]component{}
	for _, p := range inv.Plugins {
		k := component{typ: model.ComponentPlugin, slug: p.Slug, kind: p.Kind}
		if !strings.Contains(p.EntryID, "/") {
			k.file = p.EntryID
		}
		e := entry{p.EntryID, deref(p.Version)}
		// The matcher shares a finding between plugins/foo.php and
		// mu-plugins/foo.php if they have the same version.
		if !slices.Contains(plugins[e], k) {
			plugins[e] = append(plugins[e], k)
		}
	}
	keys := func(typ, slug string, id *string, version string) []component {
		if id != nil {
			if ks := plugins[entry{*id, version}]; len(ks) > 0 {
				return ks
			}
		}
		return []component{{typ: typ, slug: slug}}
	}
	items := map[component]*workItem{}
	for _, f := range shown {
		if IsInformational(f) || f.Accepted != nil {
			continue
		}
		for _, k := range keys(f.ComponentType, f.Slug, f.EntryID, f.InstalledVersion) {
			w := items[k]
			if w == nil {
				name := componentName(k.typ, k.slug, nil, nil)
				if k.kind == model.PluginMustUse {
					name = k.slug + " (must-use plugin)"
				} else if k.file != "" && dups[k.slug] {
					name = componentName(k.typ, k.slug, &k.file, dups)
				} else if IsDevelopment(f) {
					name = developmentName(k.slug)
				}
				w = &workItem{site: site, name: name, installed: f.InstalledVersion, advisories: map[string]bool{}}
				items[k] = w
				l.items = append(l.items, w)
			}
			w.advisories[f.AdvisoryID] = true
			if model.SeverityRank(f.Severity) > model.SeverityRank(w.severity) {
				w.severity = f.Severity
			}
			w.low = w.low || f.ComponentType == model.ComponentPlugin && f.Confidence == model.ConfidenceLow
			w.exploited = w.exploited || f.KnownExploited != nil
		}
	}
	for _, u := range updates {
		for _, k := range keys(u.typ, u.slug, u.entry, u.installed) {
			w := items[k]
			if w == nil {
				continue
			}
			if w.installed != u.installed {
				w.installed = "(multiple versions)"
				w.different = true
			}
			w.malicious = w.malicious || u.malicious
			w.unfixed = w.unfixed || u.unfixed > 0
			if u.target != "" {
				target := u.to()
				if w.target != "" && w.target != target {
					w.different = true
				}
				w.target = target
			}
		}
	}
}

func (l WorkList) Lines() []string {
	slices.SortStableFunc(l.items, func(a, b *workItem) int {
		return cmp.Or(cmp.Compare(a.action(), b.action()), cmp.Compare(pick(b.exploited, 1, 0), pick(a.exploited, 1, 0)),
			cmp.Compare(model.SeverityRank(b.severity), model.SeverityRank(a.severity)),
			textfmt.NaturalCompare(a.name, b.name), textfmt.NaturalCompare(a.site, b.site))
	})
	var out []string
	for _, w := range l.items {
		out = append(out, w.line())
	}
	return out
}
