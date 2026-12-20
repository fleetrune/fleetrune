package report

import (
	"cmp"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report/textfmt"
)

// severityOrder lists severities worst first, for counts and legends.
var severityOrder = []string{model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow, model.SeverityUnknown}

func typeRank(t string) int {
	switch t {
	case model.ComponentCore:
		return 0
	case model.ComponentPlugin:
		return 1
	case model.ComponentTheme:
		return 2
	}
	return 3
}

// SortFindings returns a copy of fs ordered with the urgent ones first (see
// CompareUrgent), then worst severity first, then by
// component type (core, plugin, theme, composer), slug, entry ID and advisory ID, in
// byte order (for data formats).
func SortFindings(fs []model.Finding) []model.Finding { return sortFindings(fs, strings.Compare) }

// SortFindingsDisplay is SortFindings in natural order ("plugin-2" before
// "plugin-10"), for text and Markdown.
func SortFindingsDisplay(fs []model.Finding) []model.Finding {
	return sortFindings(fs, textfmt.NaturalCompare)
}

func sortFindings(fs []model.Finding, name func(a, b string) int) []model.Finding {
	out := slices.Clone(fs)
	slices.SortStableFunc(out, func(a, b model.Finding) int {
		return cmp.Or(
			CompareUrgent(a, b),
			cmp.Compare(model.SeverityRank(b.Severity), model.SeverityRank(a.Severity)),
			cmp.Compare(typeRank(a.ComponentType), typeRank(b.ComponentType)),
			name(a.Slug, b.Slug),
			name(deref(a.EntryID), deref(b.EntryID)),
			name(a.AdvisoryID, b.AdvisoryID),
		)
	})
	return out
}

// CompareUrgent orders what attackers use before everything else, whatever its
// severity: findings known to be exploited and malicious packages.
func CompareUrgent(a, b model.Finding) int {
	rank := func(f model.Finding) int {
		if f.KnownExploited != nil || f.Malicious {
			return 0
		}
		return 1
	}
	return cmp.Compare(rank(a), rank(b))
}

// displayPlugins, displayThemes, displayComposer and displayUndetermined
// return the inventory's lists in natural order for text and Markdown; the
// JSON keeps the byte order documented in docs/reference/inventory-schema.md.
func displayPlugins(ps []model.Plugin) []model.Plugin {
	out := slices.Clone(ps)
	slices.SortStableFunc(out, func(a, b model.Plugin) int {
		return cmp.Or(cmp.Compare(kindRank(a.Kind), kindRank(b.Kind)),
			textfmt.NaturalCompare(a.Slug, b.Slug), textfmt.NaturalCompare(a.EntryID, b.EntryID))
	})
	return out
}

func kindRank(k string) int {
	if k == model.PluginStandard {
		return 0
	}
	return 1
}

func displayThemes(ts []model.Theme) []model.Theme {
	out := slices.Clone(ts)
	slices.SortStableFunc(out, func(a, b model.Theme) int { return textfmt.NaturalCompare(a.Slug, b.Slug) })
	return out
}

func displayComposer(ps []model.ComposerPackage) []model.ComposerPackage {
	out := slices.Clone(ps)
	slices.SortStableFunc(out, func(a, b model.ComposerPackage) int {
		return cmp.Or(textfmt.NaturalCompare(a.Name, b.Name), strings.Compare(a.Group, b.Group))
	})
	return out
}

func displayUndetermined(us []model.ComponentRef) []model.ComponentRef {
	out := slices.Clone(us)
	slices.SortStableFunc(out, func(a, b model.ComponentRef) int {
		return cmp.Or(cmp.Compare(typeRank(a.ComponentType), typeRank(b.ComponentType)),
			textfmt.NaturalCompare(a.Slug, b.Slug), textfmt.NaturalCompare(deref(a.EntryID), deref(b.EntryID)),
			textfmt.NaturalCompare(deref(a.InstalledVersion), deref(b.InstalledVersion)))
	})
	return out
}

// undeterminedLabel names a component that could not be compared. A package has
// its version there, because the same one can be installed in another that was.
func (n ComponentNames) undeterminedLabel(r model.ComponentRef) string {
	if r.ComponentType == model.ComponentPlugin {
		var all, unusable []string
		for _, p := range n.plugins[deref(r.EntryID)] {
			label := n.plugin(*p)
			all = append(all, label)
			if unusableVersion(p) {
				unusable = append(unusable, label)
			}
		}
		if len(unusable) > 0 {
			return strings.Join(unusable, " and ")
		}
		if len(all) > 0 {
			return strings.Join(all, " and ")
		}
		return r.Slug + " (plugin)"
	}
	s := withActivation(ComponentLabel(r.ComponentType, r.Slug), n.active[component{typ: r.ComponentType, slug: r.Slug}])
	if r.InstalledVersion != nil {
		s += " " + *r.InstalledVersion
	}
	if deref(r.ComposerGroup) == model.ComposerDevelopment {
		s += " (development)"
	}
	return s
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// SeverityCounts counts findings by severity.
type SeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`
}

// Add counts one finding of severity s.
func (c *SeverityCounts) Add(s string) {
	switch s {
	case model.SeverityCritical:
		c.Critical++
	case model.SeverityHigh:
		c.High++
	case model.SeverityMedium:
		c.Medium++
	case model.SeverityLow:
		c.Low++
	default:
		c.Unknown++
	}
}

// Get returns the count for severity s.
func (c SeverityCounts) Get(s string) int {
	switch s {
	case model.SeverityCritical:
		return c.Critical
	case model.SeverityHigh:
		return c.High
	case model.SeverityMedium:
		return c.Medium
	case model.SeverityLow:
		return c.Low
	}
	return c.Unknown
}

// Total returns the number of findings counted.
func (c SeverityCounts) Total() int { return c.Critical + c.High + c.Medium + c.Low + c.Unknown }

// Worst returns the highest severity with a non-zero count, or "".
func (c SeverityCounts) Worst() string {
	for _, s := range severityOrder {
		if c.Get(s) > 0 {
			return s
		}
	}
	return ""
}

// Breakdown renders "1 critical, 2 high" for the non-zero counts of rated
// severities. Informational notices (unknown) are counted apart; see
// Headline.
func (c SeverityCounts) Breakdown() string {
	c.Unknown = 0
	return c.FullBreakdown()
}

// FullBreakdown is Breakdown with the informational notices.
func (c SeverityCounts) FullBreakdown() string {
	var parts []string
	for _, s := range severityOrder {
		if n := c.Get(s); n > 0 {
			parts = append(parts, FormatInt(n)+" "+severityLabel(s))
		}
	}
	return strings.Join(parts, ", ")
}

// CountFindings counts findings by severity.
func CountFindings(fs []model.Finding) SeverityCounts {
	var c SeverityCounts
	for _, f := range fs {
		c.Add(f.Severity)
	}
	return c
}

// SeverityStyle returns the terminal style for a severity.
func SeverityStyle(s string) textfmt.Style {
	switch s {
	case model.SeverityCritical:
		return textfmt.BoldRed
	case model.SeverityHigh:
		return textfmt.Red
	case model.SeverityMedium:
		return textfmt.Yellow
	case model.SeverityLow:
		return textfmt.Cyan
	}
	return textfmt.Dim
}

// SeverityLabel returns the display word for a severity ("informational" for unknown).
func SeverityLabel(s string) string { return severityLabel(s) }

// BranchFixNote follows a fixed version that only fixes its own branch
// (Finding.FixedVersionBranchDependent).
const BranchFixNote = "(branch fix; newer branches have their own, see the advisory)"

// FixedVersionText renders a finding's fixed version, with BranchFixNote
// when it only fixes its own branch; "" when no fix is listed.
func FixedVersionText(f model.Finding) string {
	if f.FixedVersion == nil {
		return ""
	}
	if f.FixedVersionBranchDependent {
		return *f.FixedVersion + " " + BranchFixNote
	}
	return *f.FixedVersion
}

// AdvisoryLabel returns the CVE ID when there is one, else the advisory ID.
func AdvisoryLabel(f model.Finding) string {
	if f.CVE != nil {
		return *f.CVE
	}
	return f.AdvisoryID
}

// ComponentLabel renders "plugin woocommerce", "theme astra" or "WordPress core".
func ComponentLabel(typ, slug string) string {
	if typ == model.ComponentCore {
		return "WordPress core"
	}
	return typ + " " + slug
}

// FindingLabel is ComponentLabel for the component of f, which says when it is
// a development package.
func FindingLabel(f model.Finding) string {
	s := ComponentLabel(f.ComponentType, f.Slug)
	if IsDevelopment(f) {
		s += " (development)"
	}
	return s
}

// IsDevelopment reports whether f is about a Composer development package.
func IsDevelopment(f model.Finding) bool { return deref(f.ComposerGroup) == model.ComposerDevelopment }

// ReasonOf returns the reason of an acceptance for a reader, or says that the
// report has none.
func ReasonOf(a *model.Acceptance) string {
	return cmp.Or(a.Reason, "(reason not in this report)")
}

// MaliciousAdvice stands where a fixed version would for a malicious package.
const MaliciousAdvice = "malicious package: remove it"

// RelatedText explains how a finding and the other dataset's view of the same
// software relate: "" for most findings, else sentences for the finding's
// details.
func RelatedText(f model.Finding) []string { return relatedText(f, true) }

// RelatedFleetText is RelatedText for a finding shown for several sites, which
// can have the package in different versions.
func RelatedFleetText(f model.Finding) []string { return relatedText(f, false) }

func relatedText(f model.Finding, oneSite bool) []string {
	var out []string
	if f.Malicious {
		out = append(out, "The package itself is malware. Remove it, do not update it, and treat what it could reach (files, database, keys) as exposed.")
	}
	if a := f.InstalledAs; a != nil {
		out = append(out, "Probably the same software as "+ComponentLabel(a.ComponentType, a.Slug)+", which is installed too.")
	}
	for _, r := range f.AlsoReported {
		if r.ComponentType != model.ComponentComposer {
			s := "Also reported by " + r.Source + " as " + r.AdvisoryID + " (" + severityLabel(r.Severity) + ")"
			if oneSite && r.FixedVersion != nil {
				s += ", fixed in " + *r.FixedVersion
			}
			out = append(out, s+".")
			continue
		}
		s := "Same vulnerability as " + r.AdvisoryID + " (" + severityLabel(r.Severity) + ", " + r.Source + ") in the Composer package " + r.Slug
		if oneSite {
			s += " " + r.InstalledVersion
		}
		if oneSite && r.FixedVersion != nil {
			s += ", fixed in " + *r.FixedVersion
		}
		out = append(out, s+". Update it with Composer.")
	}
	return out
}

// componentKey identifies an installed component. plugins/foo.php and
// mu-plugins/foo.php have the same type, slug and entry ID, so the version is
// part of it. Where that is the same too, the same findings are true of both.
func componentKey(typ, slug string, entry *string, version string) string {
	return typ + "\x00" + slug + "\x00" + deref(entry) + "\x00" + version
}

// pluginFindings returns the findings that refer to plugin p (see
// componentKey). A finding without an entry ID matches every entry with the
// slug.
func pluginFindings(fs []model.Finding, p model.Plugin) []model.Finding {
	var out []model.Finding
	for _, f := range fs {
		if f.ComponentType == model.ComponentPlugin && f.Slug == p.Slug && (f.EntryID == nil || *f.EntryID == p.EntryID) && f.InstalledVersion == deref(p.Version) {
			out = append(out, f)
		}
	}
	return out
}

func themeFindings(fs []model.Finding, slug string) []model.Finding {
	var out []model.Finding
	for _, f := range fs {
		if f.ComponentType == model.ComponentTheme && f.Slug == slug {
			out = append(out, f)
		}
	}
	return out
}

// PackageFindings returns the findings about p, also those listed under the
// plugin or theme it installs. One finding stands for a package that both
// groups have in the same version.
func PackageFindings(fs []model.Finding, p model.ComposerPackage) []model.Finding {
	var out []model.Finding
	for _, f := range fs {
		if f.ComponentType == model.ComponentComposer && f.Slug == p.Name && f.InstalledVersion == p.Version ||
			slices.ContainsFunc(f.AlsoReported, func(r model.OtherReport) bool {
				return r.Slug == p.Name && r.InstalledVersion == p.Version
			}) {
			out = append(out, f)
		}
	}
	return out
}

// corePackages are the Composer packages that install WordPress core. The
// Composer data has no advisories for them, so an empty note would read as
// "checked".
var corePackages = []string{"johnpbloch/wordpress", "johnpbloch/wordpress-core", "roots/wordpress", "roots/wordpress-full", "roots/wordpress-no-content"}

// IsCorePackage reports whether the Composer package name installs WordPress
// core.
func IsCorePackage(name string) bool { return slices.Contains(corePackages, strings.ToLower(name)) }

// ReviewText gives the last day when the operator supplied one.
func ReviewText(until string) string {
	if until != "" {
		return "checked by hand until " + until
	}
	return "checked by hand"
}

// packageNote is the note about a Composer package in the package lists: its
// advisories, or why there may be more than the list shows.
func packageNote(inv *model.Inventory, p model.ComposerPackage, fs []model.Finding) string {
	v := vulnNote(fs)
	if inv.ComposerAdvisories == nil {
		return v
	}
	if v == "" && IsCorePackage(p.Name) {
		return pick(inv.WordPress.Component, "not checked as a package", "not checked here: see WordPress core")
	}
	for _, r := range inv.ComposerAdvisories.Undetermined {
		if r.Slug == p.Name && deref(r.InstalledVersion) == p.Version {
			if v == "" {
				return pick(r.CheckedByHand, ReviewText(r.Until), "could not be checked")
			}
			if r.CheckedByHand {
				return v + ", " + ReviewText(r.Until)
			}
		}
	}
	return v
}

// missingSoftware says which plugins and themes composer.lock names and the scan
// did not find, or "".
func missingSoftware(inv *model.Inventory) string {
	const most = 5
	ps := model.MissingSoftware(inv)
	n := len(ps)
	if inv.Composer == nil && inv.MissingSoftware != nil {
		n = *inv.MissingSoftware // a copy without the list
	}
	if n == 0 {
		return ""
	}
	one := n == 1
	text := fmt.Sprintf("composer.lock names %s that %s not among the plugins and themes found%%s. %s not checked as %s.",
		plural(n, "plugin or theme", "plugins or themes"), pick(one, "is", "are"), pick(one, "It was", "They were"), pick(one, "a plugin or theme", "plugins or themes"))
	if len(ps) == 0 {
		return fmt.Sprintf(text, "") + " " + pick(one, "Its name was", "Their names were") + " left out of this copy."
	}
	var names []string
	for _, p := range ps[:min(len(ps), most)] {
		names = append(names, Sanitize(p.Name+" "+p.Version))
	}
	if n > most {
		names = append(names, FormatInt(n-most)+" more")
	}
	return fmt.Sprintf(text, ": "+strings.Join(names, ", ")) + " The folder may be missing, have another name or be in a place that the scan does not read."
}

type entryVersion struct{ file, version string }

// ComponentNames identifies a plugin by entry file and version. The same
// finding can cover a normal plugin and a must-use plugin.
type ComponentNames struct {
	plugins map[string][]*model.Plugin
	active  map[component]*bool
	shared  map[string]bool
	entries map[entryVersion]int
}

// rows joins identical findings from different entry files for display.
// Only join whole sets. The update table has one row per entry and must
// keep every advisory for each version, including any differing advice.
func (n *ComponentNames) rows(fs []model.Finding) []model.Finding {
	files := map[entryVersion][]int{}
	var order []entryVersion
	for i, f := range fs {
		if f.EntryID == nil || !strings.Contains(*f.EntryID, "/") {
			continue
		}
		k := entryVersion{*f.EntryID, f.InstalledVersion}
		if files[k] == nil {
			order = append(order, k)
		}
		files[k] = append(files[k], i)
	}
	same := func(i, j int) bool {
		a, b := fs[i], fs[j]
		b.EntryID = a.EntryID
		return reflect.DeepEqual(a, b)
	}
	first := map[string]entryVersion{}
	hide := map[entryVersion]bool{}
	n.entries = map[entryVersion]int{}
	for _, k := range order {
		group := files[k]
		id := n.Group(fs[group[0]]) + "\x00" + k.version
		if other, ok := first[id]; !ok {
			first[id] = k
		} else if slices.EqualFunc(files[other], group, same) {
			n.entries[other] = max(1, n.entries[other]) + 1
			hide[k] = true
		}
	}
	if len(hide) == 0 {
		return fs
	}
	return slices.DeleteFunc(slices.Clone(fs), func(f model.Finding) bool { return hide[entryVersion{deref(f.EntryID), f.InstalledVersion}] })
}

// NamesOf indexes the entries of one inventory.
func NamesOf(ps []model.Plugin) ComponentNames {
	names := ComponentNames{plugins: map[string][]*model.Plugin{}, shared: map[string]bool{}}
	seen := map[string]bool{}
	for i := range ps {
		p := &ps[i]
		names.plugins[p.EntryID] = append(names.plugins[p.EntryID], p)
		k := p.Kind + "/" + p.Slug
		names.shared[k] = seen[k]
		seen[k] = true
	}
	return names
}

// NamesIn includes the activation state of each installed component.
// Entries sharing a folder must agree before the work list can suggest removal.
func NamesIn(inv *model.Inventory) ComponentNames {
	n := NamesOf(inv.Plugins)
	n.active = map[component]*bool{}
	for i := range inv.Plugins {
		p := &inv.Plugins[i]
		k := PluginKey(p)
		if a, ok := n.active[k]; ok && (a == nil || p.Active == nil || *a != *p.Active) {
			n.active[k] = nil
		} else {
			n.active[k] = p.Active
		}
	}
	for _, t := range inv.Themes {
		n.active[component{typ: model.ComponentTheme, slug: t.Slug}] = t.Active
	}
	return n
}

func activation(active *bool) string {
	if active == nil {
		return ""
	}
	return pick(*active, "active", "inactive")
}

func withActivation(name string, active *bool) string {
	if active == nil {
		return name
	}
	return name + " (" + activation(active) + ")"
}

func (n ComponentNames) plugin(p model.Plugin) string {
	return pluginName(p, n.shared[p.Kind+"/"+p.Slug])
}

// GroupLabel names just this installation, even when a finding also
// applies to a plugin in the other directory with the same entry ID.
func (n ComponentNames) GroupLabel(g FindingGroup, f model.Finding) string {
	if g.kind == "" {
		return n.Group(f)
	}
	return PluginLabel(model.Plugin{Kind: g.kind, Slug: g.slug, EntryID: g.file, Active: n.active[g.component]})
}

// PluginLabel names a plugin without its entry paths.
func PluginLabel(p model.Plugin) string {
	if p.Kind == model.PluginStandard && p.EntryID == p.Slug+".php" {
		return typedName(p.Slug, "single-file plugin", p.Active)
	}
	return pluginName(p, false)
}

func pluginName(p model.Plugin, entry bool) string {
	kind := pick(p.Kind == model.PluginMustUse, "must-use plugin", "plugin")
	if entry {
		kind += ", " + p.EntryID
	}
	return typedName(p.Slug, kind, p.Active)
}

func typedName(slug, kind string, active *bool) string {
	if active != nil {
		kind += ", " + activation(active)
	}
	return slug + " (" + kind + ")"
}

func (n ComponentNames) name(typ, slug string, entry *string, version, group string, grouped bool) string {
	if typ == model.ComponentCore {
		return "WordPress core"
	}
	if group == model.ComposerDevelopment {
		return developmentName(slug)
	}
	if entry != nil {
		var names []string
		for _, p := range n.plugins[*entry] {
			if deref(p.Version) != version {
				continue
			}
			if grouped && strings.Contains(p.EntryID, "/") {
				names = append(names, pluginName(*p, false))
			} else {
				names = append(names, n.plugin(*p))
			}
		}
		if len(names) > 0 {
			return strings.Join(names, " and ")
		}
	}
	return typedName(slug, typ, n.active[component{typ: typ, slug: slug}])
}

// Group names a component in a block about all its main files.
func (n ComponentNames) Group(f model.Finding) string {
	return n.name(f.ComponentType, f.Slug, f.EntryID, f.InstalledVersion, deref(f.ComposerGroup), true)
}

// Finding names a component in a row about one main file.
func (n ComponentNames) Finding(f model.Finding) string {
	if count := n.entries[entryVersion{deref(f.EntryID), f.InstalledVersion}]; count > 1 {
		return n.Group(f) + " (" + FormatInt(count) + " plugin files)"
	}
	return n.name(f.ComponentType, f.Slug, f.EntryID, f.InstalledVersion, deref(f.ComposerGroup), false)
}

func (n ComponentNames) update(u componentUpdate) string {
	return n.Finding(model.Finding{ComponentType: u.typ, Slug: u.slug, EntryID: u.entry, InstalledVersion: u.installed, ComposerGroup: &u.group})
}

func duplicateSlugs(ps []model.Plugin) map[string]bool {
	n := map[string]int{}
	for _, p := range ps {
		n[p.Slug]++
	}
	d := map[string]bool{}
	for s, c := range n {
		if c > 1 {
			d[s] = true
		}
	}
	return d
}

func lowConfidenceNote(fs []model.Finding) string {
	var note string
	for _, f := range fs {
		if f.Confidence == model.ConfidenceLow {
			if f.Source != "local" {
				return textLowConfidence
			}
			note = "Low confidence: the plugin declares its own update source (Update URI). A slug alone cannot identify the plugin. Check the installed plugin against your local advisory."
		}
	}
	return note
}

// ParseTime parses a validated RFC 3339 timestamp.
func ParseTime(s string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, s)
	return t.UTC(), err == nil
}

// FormatTime renders a timestamp as "2026-12-15 10:00 UTC".
func FormatTime(s string) string {
	t, ok := ParseTime(s)
	if !ok {
		return "unknown time"
	}
	return t.Format("2006-01-02 15:04") + " UTC"
}

// FormatDate renders a timestamp as "2026-12-15".
func FormatDate(s string) string {
	t, ok := ParseTime(s)
	if !ok {
		return "unknown date"
	}
	return t.Format("2006-01-02")
}

// Age renders the duration between two times coarsely: "3 hours", "2 days".
func Age(from, to time.Time) string {
	d := to.Sub(from)
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Hour:
		return "less than an hour"
	case d < 24*time.Hour:
		return plural(int(d/time.Hour), "hour", "hours")
	}
	return plural(int(d/(24*time.Hour)), "day", "days")
}

// ShortAge renders an age for table cells: "5h", "3d".
func ShortAge(from, to time.Time) string {
	d := to.Sub(from)
	if d < 0 {
		d = 0
	}
	if d < 48*time.Hour {
		return strconv.Itoa(int(d/time.Hour)) + "h"
	}
	return strconv.Itoa(int(d/(24*time.Hour))) + "d"
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return FormatInt(n) + " " + many
}

// titlePrefix matches the "<Name> <= 1.2.3 - " (or "1.0 - 1.2 - ") prefix that
// advisory titles usually start with. Tables already show the component and
// version, so the text table drops it to make room for the description.
var titlePrefix = regexp.MustCompile(`^.{1,120}?\s(?:<=?\s*|>=?\s*|=\s*)?v?[0-9][A-Za-z0-9.+_~-]*(?:\s*-\s*v?[0-9][A-Za-z0-9.+_~-]*)?\s+[-:\x{2013}\x{2014}]\s+(\S.*)$`)

// ShortTitle returns an advisory title without its leading component and
// version prefix, or the whole title when there is no such prefix.
func ShortTitle(title string) string {
	if m := titlePrefix.FindStringSubmatch(title); m != nil {
		return m[1]
	}
	return title
}

// FormatInt renders n with thousands separators. Every count in text and
// Markdown goes through it; JSON and CSV hold plain digits.
func FormatInt(n int) string {
	s := strconv.Itoa(n)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	var b strings.Builder
	for i, r := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(r)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}

func requiresText(php, wp *string) string {
	var parts []string
	if php != nil {
		parts = append(parts, "PHP "+*php+"+")
	}
	if wp != nil {
		parts = append(parts, "WP "+*wp+"+")
	}
	return strings.Join(parts, ", ")
}

func vulnNote(fs []model.Finding) string {
	if open, accepted := SplitAccepted(fs); len(accepted) > 0 {
		s := FormatInt(len(accepted)) + " accepted"
		if len(open) > 0 {
			s = vulnNote(open) + ", " + s
		}
		return s
	}
	if len(fs) == 0 {
		return ""
	}
	// Short on purpose: it sits in a table column next to other notes. The
	// vulnerability section above spells out "possible known vulnerability".
	rated, info := SplitInformational(fs)
	exploited := pick(len(WithExploited(fs)) > 0, ", known to be exploited", "")
	if len(rated) == 0 {
		return plural(len(info), "informational notice", "informational notices") + exploited
	}
	return fmt.Sprintf("%s (%s%s)", plural(len(rated), "advisory", "advisories"), severityLabel(CountFindings(rated).Worst()), exploited)
}

// Headline summarises findings: "5 possible known vulnerabilities in 3
// components: 1 critical, 4 high (1 without a fix), plus 2 informational
// notices". The
// informational notices (no severity rating) are not counted as
// vulnerabilities. With only notices it reads "No known vulnerabilities
// matched, plus 2 informational notices". Accepted findings are left out of
// all these numbers and counted at the end: "; 2 accepted (1 high, 1 low)".
func (n ComponentNames) Headline(fs []model.Finding) string {
	fs = n.Distinct(fs)
	open, accepted := SplitAccepted(fs)
	rated, info := SplitInformational(open)
	acceptedRated, _ := SplitInformational(accepted)
	var s string
	if len(rated) == 0 && len(acceptedRated) > 0 {
		s = "No open known vulnerabilities"
	} else if len(rated) == 0 {
		s = "No known vulnerabilities matched"
	} else {
		s = fmt.Sprintf("%s in %s: %s",
			plural(len(rated), "possible known vulnerability", "possible known vulnerabilities"),
			plural(n.distinctComponents(rated), "component", "components"),
			CountFindings(rated).Breakdown())
		if n := WithoutFix(rated); n > 0 {
			s += fmt.Sprintf(" (%s without a fix)", FormatInt(n))
		}
	}
	if len(info) > 0 {
		s += ", plus " + plural(len(info), "informational notice", "informational notices") + " (no severity rating)"
	}
	if len(accepted) > 0 {
		s += "; " + acceptedPhrase(accepted)
	}
	return s
}

// Subject names what was scanned, including a repository without a site.
func Subject(inv *model.Inventory) string {
	if inv.WordPress.Component {
		return pick(len(inv.Plugins) == 1, "plugin", "theme")
	}
	return "site"
}

func composerOnlyText(inv *model.Inventory) string {
	if inv.WordPress.Component {
		return "No advisory dataset was given for the " + Subject(inv) + ". Only packages in composer.lock can be checked."
	}
	return textComposerOnly
}

// Wording shared by the text and markdown reports.
const (
	textNoDataset        = "Vulnerability check not run (no advisory dataset). See: fleetrune help advisories"
	textNoFindings       = "No known vulnerabilities matched. This is not proof the site is secure."
	textLowConfidence    = "Low confidence: the plugin declares its own update source (Update URI), so it may be a premium or forked plugin that only shares its slug with the one the advisory covers."
	textInformational    = "Informational notices carry no severity rating (CVSS 0 or rating None in the source). They are listed last, are not counted as vulnerabilities and never trigger --fail-on."
	textStale            = "The advisory data was older than the allowed age when this scan ran. Advisories published since it was fetched are missing. Refresh it with: "
	textComposerOnly     = "No advisory dataset for WordPress core, plugins and themes was given, so only Composer packages were checked."
	textDevelopment      = "Development packages (composer, development) count like any other: they reach a server unless Composer installs with --no-dev."
	textComposerUpdate   = "Update Composer packages with Composer, so that composer.lock changes too."
	textComposerCoverage = "Composer packages: only those in composer.lock are checked, at the version locked there. WordPress core is never checked as a package, only by its installed version, and code bundled inside plugins is not checked."
	textStaleFuture      = "The advisory data is dated more than 24 hours after this scan's time, so its age is unknown and it counts as stale. Check the clock of this computer and of the one that fetched it, or recreate the dataset with: "
)

var textLimits = []string{
	"Activation: whether each plugin or theme is active is not known. Inactive code can still be reachable.",
	"Versions come from each component's own file headers and are not verified.",
	"Renamed plugin folders: advisories are matched by folder name, so a plugin installed under another folder name is not matched.",
	"No finding is not proof of security: custom code, premium plugins and recently disclosed issues may be missing from the advisory data.",
}
