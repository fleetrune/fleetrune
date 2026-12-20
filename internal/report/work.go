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
	advisories, unfixed                  int
	entries                              int
	low, exploited, malicious, different bool
	active                               *bool
	manual                               *ManualCheck
	advice                               componentUpdate // of the last entry, for comparing spellings
}

func (w workItem) action() string {
	switch {
	case w.manual != nil && w.manual.CheckedByHand:
		return textfmt.Capitalize(ReviewText(w.manual.Until))
	case w.manual != nil:
		return "Check by hand"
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
	if m := w.manual; m != nil {
		if m.ID == "" {
			return name + "(unconfirmed, severity unknown)"
		}
		return name + "(unconfirmed, " + m.Severity + "): " + m.ID
	}
	unfixed := w.unfixed
	detail := fmt.Sprintf("%s, highest %s", plural(w.advisories, "advisory", "advisories"), w.severity)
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
		if n := w.advisories - unfixed; n > 0 {
			detail += ". For " + pick(n == 1, "the other", "the "+FormatInt(n)+" others") + ", update to " + w.target
		}
	default:
		name += " → " + w.target
		if unfixed > 0 {
			name += " (some findings have no fix)"
		}
	}
	if w.entries > 1 && w.advice.typ == model.ComponentPlugin {
		detail += ", " + FormatInt(w.entries) + " plugin files"
	}
	s := name + ": " + detail
	if w.exploited {
		s += ", exploited"
	}
	if w.low {
		s += " — check the plugin's origin first (its Update URI points elsewhere, so the name may match another plugin)"
	}
	if w.active != nil && !*w.active && w.advice.typ == model.ComponentPlugin {
		s += ". Delete it if not needed."
	}
	return s
}

// WorkList groups open findings by site and component, most urgent first.
type WorkList struct {
	items []*workItem
}

// ManualSummary counts checks separately even when no finding matched.
type ManualSummary struct {
	advisories, unknown int
	worst               string
}

func (s *ManualSummary) Add(checks []ManualCheck) {
	for _, c := range checks {
		if c.CheckedByHand {
			continue
		}
		if c.ID == "" {
			s.unknown++
			continue
		}
		s.advisories++
		if s.worst == "" || model.SeverityRank(c.Severity) > model.SeverityRank(s.worst) {
			s.worst = c.Severity
		}
	}
}

func (s ManualSummary) Text() string {
	var parts []string
	if s.advisories > 0 {
		parts = append(parts, plural(s.advisories, "unconfirmed advisory", "unconfirmed advisories")+", highest "+s.worst)
	}
	if s.unknown > 0 {
		parts = append(parts, plural(s.unknown, "component", "components")+" without advisory details")
	}
	if len(parts) == 0 {
		return ""
	}
	return "To check by hand: " + strings.Join(parts, ". Also ") + "."
}

func (l *WorkList) AddManual(site string, checks []ManualCheck) {
	for _, c := range checks {
		l.items = append(l.items, &workItem{site: site, name: c.Name, severity: c.Severity, manual: &c})
	}
}

func siteWork(inv *model.Inventory, names ComponentNames, fs []model.Finding, targets []advisory.UpdateTarget) (WorkList, ManualSummary) {
	var work WorkList
	var summary ManualSummary
	work.add("", inv, fs, componentUpdates(fs, inv.Extended(), targets))
	for _, d := range Datasets(inv) {
		checks := names.ManualChecks(d.Undetermined, "", "")
		summary.Add(checks)
		work.AddManual("", checks)
	}
	return work, summary
}

// AddSite ranks and counts only the findings shown. A filter must not
// lower the update target checked against all the open findings.
func (l *WorkList) AddSite(site string, inv *model.Inventory, shown []model.Finding) {
	open, _ := SplitAccepted(shown)
	targets := Options{}.updates(inv)
	updates := componentUpdates(open, inv.Extended(), targets)
	if len(open) < len(inv.Findings) && inv.Extended() {
		all, _ := SplitAccepted(inv.Findings)
		byEntry := map[string]componentUpdate{}
		key := func(u componentUpdate) string {
			return componentKey(u.typ, u.slug, u.entry, u.installed) + "\x00" + u.group
		}
		for _, u := range componentUpdates(all, true, targets) {
			if u.confirmed || u.found != nil {
				byEntry[key(u)] = u
			}
		}
		for i, u := range updates {
			if full, ok := byEntry[key(u)]; ok && u.target != "" {
				updates[i] = full
			}
		}
	}
	l.add(site, inv, open, updates)
}

func (l *WorkList) add(site string, inv *model.Inventory, shown []model.Finding, updates []componentUpdate) {
	names := NamesIn(inv)
	items := map[component]*workItem{}
	for _, group := range names.Groups(shown) {
		f := group.Counted(shown)
		if IsInformational(f) || f.Accepted != nil {
			continue
		}
		k := group.component
		w := items[k]
		if w == nil {
			name := names.Finding(f)
			if k.kind != "" {
				name = names.plugin(model.Plugin{Slug: k.slug, Kind: k.kind, EntryID: deref(f.EntryID), Active: names.active[k]})
			}
			w = &workItem{site: site, name: name, installed: f.InstalledVersion, active: names.active[k]}
			items[k] = w
			l.items = append(l.items, w)
		}
		w.advisories++
		if f.FixedVersion == nil && !f.Malicious {
			w.unfixed++
		}
		if model.SeverityRank(f.Severity) > model.SeverityRank(w.severity) {
			w.severity = f.Severity
		}
		w.exploited = w.exploited || f.KnownExploited != nil
		for _, i := range group.Entries {
			entry := shown[i]
			if entry.FixedVersion == nil && !entry.Malicious && model.SeverityRank(entry.Severity) > model.SeverityRank(w.unfixedSeverity) {
				w.unfixedSeverity = entry.Severity
			}
			w.low = w.low || entry.ComponentType == model.ComponentPlugin && entry.Confidence == model.ConfidenceLow
		}
	}
	for _, u := range updates {
		for _, k := range names.components(u.typ, u.slug, u.entry, u.installed) {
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
					w.name = pluginName(model.Plugin{Slug: k.slug, Kind: k.kind, Active: w.active}, false)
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
			Advisories: w.advisories, line: w.line(),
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
