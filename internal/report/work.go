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

// A work item is about the installed component, even when several main
// files matched. Keep differing advice for individual files.
type workItem struct {
	site, name, installed, target        string
	severity, unfixedSeverity            string
	advisories                           map[string]bool // true if at least one entry has no fix
	entries                              int
	low, exploited, malicious, different bool
	advice                               componentUpdate // of the last entry, for comparing spellings
}

func (w workItem) action() string {
	switch {
	case w.malicious:
		return "Remove"
	case w.different || w.target == "" || w.severity == w.unfixedSeverity:
		return "Review"
	}
	return "Update"
}

func (w workItem) line() string {
	name := w.action() + " " + w.name + " " + w.installed
	if w.site != "" {
		name = w.site + ": " + name
	}
	unfixed := 0
	for _, noFix := range w.advisories {
		if noFix {
			unfixed++
		}
	}
	detail := fmt.Sprintf("%s, highest %s", plural(len(w.advisories), "advisory", "advisories"), w.severity)
	switch {
	case w.malicious:
		name += " (malicious package)"
	case w.different:
		if w.severity == w.unfixedSeverity {
			detail += " has no fix"
		}
		detail += ", check each entry"
	case w.target == "":
		detail += ", no fix listed"
	case w.severity == w.unfixedSeverity:
		detail = "highest " + w.severity + " has no fix"
		if unfixed > 1 {
			detail += " (" + FormatInt(unfixed) + " without a fix)"
		}
		if n := len(w.advisories) - unfixed; n > 0 {
			detail += ". For " + pick(n == 1, "the other", "the "+FormatInt(n)+" others") + ", update to " + w.target
		}
	default:
		name += " → " + w.target
		if unfixed > 0 {
			name += " (some findings have no fix)"
		}
	}
	if w.entries > 1 && w.advice.typ == model.ComponentPlugin {
		detail += ", " + FormatInt(w.entries) + " entry files"
	}
	s := name + ": " + detail
	if w.exploited {
		s += ", exploited"
	}
	if w.low {
		s += " — check the plugin's origin first (its Update URI points elsewhere, so the name may match another plugin)"
	}
	return s
}

// WorkList groups open findings by site and component, most urgent first.
type WorkList struct {
	items []*workItem
}

// AddSite uses only the open findings shown at the chosen severity.
func (l *WorkList) AddSite(site string, inv *model.Inventory, shown []model.Finding) {
	open, _ := SplitAccepted(shown)
	l.add(site, inv, open, componentUpdates(open, inv.Extended(), Options{}.updates(inv)))
}

func (l *WorkList) add(site string, inv *model.Inventory, shown []model.Finding, updates []componentUpdate) {
	// A single file, a folder and a must-use plugin can share a slug.
	type component struct{ typ, slug, kind, file string }
	names := NamesOf(inv.Plugins)
	keys := func(typ, slug string, id *string, version string) []component {
		var keys []component
		for _, p := range names.plugins[deref(id)] {
			if deref(p.Version) != version {
				continue
			}
			k := component{typ: typ, slug: slug, kind: p.Kind}
			if !strings.Contains(p.EntryID, "/") {
				k.file = p.EntryID
			}
			keys = append(keys, k)
		}
		if len(keys) == 0 {
			return []component{{typ: typ, slug: slug}}
		}
		return keys
	}
	items := map[component]*workItem{}
	for _, f := range shown {
		if IsInformational(f) || f.Accepted != nil {
			continue
		}
		for _, k := range keys(f.ComponentType, f.Slug, f.EntryID, f.InstalledVersion) {
			w := items[k]
			if w == nil {
				name := names.Finding(f)
				if k.kind != "" {
					name = names.plugin(model.Plugin{Slug: k.slug, Kind: k.kind, EntryID: deref(f.EntryID)})
				}
				w = &workItem{site: site, name: name, installed: f.InstalledVersion, advisories: map[string]bool{}}
				items[k] = w
				l.items = append(l.items, w)
			}
			noFix := f.FixedVersion == nil && !f.Malicious
			w.advisories[f.AdvisoryID] = w.advisories[f.AdvisoryID] || noFix
			if noFix && model.SeverityRank(f.Severity) > model.SeverityRank(w.unfixedSeverity) {
				w.unfixedSeverity = f.Severity
			}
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
			// Two entries of one release are one version, however written.
			if !sameRelease(u.typ, w.installed, u.installed) {
				w.installed = "multiple versions"
			}
			w.malicious = w.malicious || u.malicious
			target := ""
			if u.target != "" {
				target = u.to()
			}
			if w.entries > 0 {
				w.different = w.different || w.target != target && !sameAdvice(u.typ, w.advice, u)
				if k.kind != "" {
					w.name = pluginName(model.Plugin{Slug: k.slug, Kind: k.kind}, false)
				}
			}
			w.entries++
			if w.entries == 1 || !sameAdvice(u.typ, w.advice, u) {
				w.target, w.advice = target, u
			}
		}
	}
}

// sameRelease is true for one release, however it is written. Identical
// strings are one release even outside the version grammar.
func sameRelease(typ, a, b string) bool {
	return a == b || advisory.SameRelease(typ, a, b)
}

// sameAdvice reports whether two entries get the same update, perhaps in
// another spelling. Then the work list names the first spelling.
func sameAdvice(typ string, a, b componentUpdate) bool {
	if a.malicious != b.malicious || a.confirmed != b.confirmed || (a.found == nil) != (b.found == nil) || !sameRelease(typ, a.target, b.target) {
		return false
	}
	if a.found == nil || a.confirmed {
		return true
	}
	return a.found.State == b.found.State && sameRelease(typ, a.found.Version, b.found.Version) && sameRelease(typ, a.found.Instead, b.found.Instead)
}

func (l WorkList) sort() {
	slices.SortStableFunc(l.items, func(a, b *workItem) int {
		return cmp.Or(cmp.Compare(pick(b.exploited, 1, 0), pick(a.exploited, 1, 0)),
			cmp.Compare(model.SeverityRank(b.severity), model.SeverityRank(a.severity)),
			cmp.Compare(a.action(), b.action()), textfmt.NaturalCompare(a.name, b.name), textfmt.NaturalCompare(a.site, b.site))
	})
}

// ComponentWork is the action and update advice for a component. Keep
// qualifications such as "at least" with the version in every format.
type ComponentWork struct {
	ComponentType string `json:"component_type"`
	Slug          string `json:"slug"`
	Component     string `json:"component"`
	Installed     string `json:"installed_version"`
	Action        string `json:"action"`
	Update        string `json:"update"`
	Severity      string `json:"severity"`
	Exploited     bool   `json:"known_exploited"`
	Advisories    int    `json:"advisories"`
	line          string
}

func (c ComponentWork) Line() string { return c.line }

func (l WorkList) Components() []ComponentWork {
	l.sort()
	out := make([]ComponentWork, 0, len(l.items))
	for _, w := range l.items {
		update := w.target
		if w.different {
			update = "check each entry"
		}
		out = append(out, ComponentWork{
			ComponentType: w.advice.typ, Slug: w.advice.slug, Component: w.name, Installed: w.installed,
			Action: w.action(), Update: update, Severity: w.severity, Exploited: w.exploited,
			Advisories: len(w.advisories), line: w.line(),
		})
	}
	return out
}

func (l WorkList) Lines() []string {
	l.sort()
	var out []string
	for _, w := range l.items {
		out = append(out, w.line())
	}
	return out
}
