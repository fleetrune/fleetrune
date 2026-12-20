package report

import (
	"fmt"
	"strings"
	"time"

	"github.com/fleetrune/fleetrune/internal/model"
)

// SlugGuess explains the coverage gap in a component scan.
const SlugGuess = "the component slug is a guess from the folder name. Pass --slug=NAME"

// Count the entries the inventory actually lists, including each plugin
// header. Two headers in one folder can disagree or one can lack a version.
type coverage struct {
	total, unknown, mustUse int
	names                   []string
	inventory, gaps         []string
	used, stale             bool
}

func coverageOf(inv *model.Inventory) coverage {
	c := coverage{total: 1 + len(inv.Plugins) + len(inv.Themes) + len(inv.Composer)}
	add := func(name string, mustUse bool) {
		if mustUse {
			c.mustUse++
		} else {
			c.gaps = append(c.gaps, name+": unknown version")
		}
		c.unknown++
		if len(c.names) < 3 {
			c.names = append(c.names, name)
		}
	}
	if inv.WordPress.Component {
		c.total--
		if inv.WordPress.SlugSource == model.SlugFolder {
			c.gaps = append(c.gaps, SlugGuess)
		}
	} else if inv.WordPress.Version == nil {
		add("WordPress core", false)
	}
	names := NamesOf(inv.Plugins)
	for _, p := range inv.Plugins {
		if p.Version == nil {
			add(names.plugin(p), p.Kind == model.PluginMustUse)
		}
	}
	for _, t := range inv.Themes {
		if t.Version == nil {
			add(t.Slug+" (theme)", false)
		}
	}
	// Composer versions are required strings. A branch name is known
	// even when matching cannot compare it with a release.
	const missing = " named in composer.lock but not found on disk: not checked as a plugin or theme"
	if inv.Composer == nil && inv.MissingSoftware != nil && *inv.MissingSoftware > 0 {
		c.inventory = append(c.inventory, plural(*inv.MissingSoftware, "plugin or theme", "plugins or themes")+missing)
	} else if len(inv.Composer) > 0 {
		for _, p := range model.MissingSoftware(inv) {
			c.inventory = append(c.inventory, p.Name+missing)
		}
	}
	c.gaps = append(c.gaps, c.inventory...)
	c.used = inv.Findings != nil
	for _, check := range inv.Checks {
		switch check.Status {
		case model.CheckOK, model.CheckStale:
			continue
		case model.CheckSkipped:
			if deref(check.Reason) == model.ReasonOptionalNotFound || check.ID != model.CheckAdvisories && deref(check.Reason) == model.ReasonNotEnabled {
				continue
			}
		}
		if check.ID == model.CheckAdvisories && check.Status != model.CheckPartial {
			c.used = false
			continue
		}
		name := strings.ReplaceAll(check.ID, "_", " ")
		if check.ID == model.CheckComposer {
			name = "Composer"
		}
		reason := name + " " + check.Status + " (" + strings.ReplaceAll(deref(check.Reason), "_", " ") + ")"
		if check.ReasonDetail != nil {
			reason += ": " + *check.ReasonDetail
		}
		if check.ID == model.CheckAdvisories {
			refs := checkRefs(inv, check)
			for _, ref := range refs {
				c.gaps = append(c.gaps, names.undeterminedLabel(ref)+": version could not be compared")
			}
			if len(refs) > 0 && deref(check.Reason) == model.ReasonUndetermined {
				continue
			}
		}
		if len(check.Skipped) > 0 {
			var parts []string
			for _, sk := range check.Skipped {
				parts = append(parts, skippedPhrase(sk.Reason, sk.Count))
			}
			c.gaps = append(c.gaps, reason+": "+strings.Join(parts, ", "))
		} else {
			c.gaps = append(c.gaps, reason)
		}
		if check.ID != model.CheckAdvisories && check.ID != model.CheckCoreChecksums {
			c.inventory = append(c.inventory, reason)
		}
	}
	if !c.used || inv.Advisories == nil {
		c.gaps = append(c.gaps, pick(inv.WordPress.Component, "component not checked", "core/plugins/themes not checked"))
	}
	if len(inv.Composer) > 0 && (!c.used || inv.ComposerAdvisories == nil) {
		for _, p := range inv.Composer {
			c.gaps = append(c.gaps, p.Name+": Composer package not checked")
		}
	}
	for _, d := range StaleDatasets(inv) {
		c.stale = true
		c.gaps = append(c.gaps, d.Name()+" is stale")
	}
	if inv.KnownExploited != nil && inv.KnownExploited.Stale {
		c.stale = true
		c.gaps = append(c.gaps, "list of known exploited vulnerabilities is stale")
	}
	return c
}

// CoverageGaps gives one reason per gap for --fail-on=incomplete.
// The nightly job compares these across runs, including the component names.
func CoverageGaps(inv *model.Inventory) []string {
	return coverageOf(inv).gaps
}

func (o Options) coverageLines(inv *model.Inventory) []string {
	c := coverageOf(inv)
	if len(c.gaps) == 0 && c.mustUse == 0 && inv.PluginCoverage == nil && inv.WPCLI == nil {
		return nil
	}
	inventory := "complete"
	if len(c.inventory) > 0 {
		inventory = "partial, " + joinCauses(c.inventory)
	}
	versions := fmt.Sprintf("%s of %s known", FormatInt(c.total-c.unknown), FormatInt(c.total))
	if c.unknown > 0 {
		if more := c.unknown - len(c.names); more > 0 {
			c.names = append(c.names, FormatInt(more)+" more")
		}
		versions += ", unknown: " + strings.Join(c.names, ", ")
	}
	if c.mustUse > 0 {
		versions += ". " + plural(c.mustUse, "must-use plugin has", "must-use plugins have") + " no version header."
	}
	// Data ages count from the comparison: for a rematch that is matched_at,
	// as for a new scan of the same collection.
	scanned, _ := ParseTime(inv.CollectedAt)
	after := " after scan"
	if inv.Rematched {
		scanned, _ = ParseTime(inv.MatchedAt)
		after = " after comparison"
	}
	age := func(date string) string {
		t, _ := ParseTime(date)
		if t.After(scanned) {
			return Age(scanned, t) + after
		}
		return Age(t, scanned) + " old"
	}
	source := func(name, fetched, updated string, stale bool) string {
		s := pick(c.used, "used (", "not used (") + name + ", download " + age(fetched)
		if updated != "" {
			s += ", feed " + age(updated)
		}
		return s + pick(stale, ", stale)", ", current)")
	}
	data := "not used"
	if c.used {
		data = "used"
		if check := findCheck(inv, model.CheckAdvisories); check != nil && check.Status == model.CheckPartial {
			data += " (partial check)"
		}
	}
	wp, composer := "not used", "not used"
	datasets := Datasets(inv)
	for _, d := range datasets {
		s := source(d.Source, d.FetchedAt, deref(d.FeedUpdatedAt), d.Stale || len(datasets) == 1 && IsStale(inv))
		if d.Composer {
			composer = s
		} else {
			wp = s
		}
	}
	if len(datasets) > 0 {
		data += " — " + pick(inv.WordPress.Component, "component", "core/plugins/themes") + ": " + wp + ", Composer: " + composer
	}
	if check := findCheck(inv, model.CheckAdvisories); check != nil && check.Status == model.CheckFailed {
		data += " (check failed)"
	}
	if l := inv.KnownExploited; l != nil {
		data += ", exploited list: " + source(l.Source, l.FetchedAt, l.ReleasedAt, l.Stale)
	}
	lines := []string{"Inventory: " + inventory, "Versions: " + versions,
		"Vulnerability data: " + data + "."}
	if inv.WordPress.SlugSource == model.SlugFolder {
		lines = append(lines, "Warning: "+SlugGuess+".")
	}
	if note := ActivationList(inv); note != "" {
		lines = append(lines, note)
	}
	return append(lines, PluginCoverage(inv)...)
}

// ActivationList uses the collection time even after a rematch.
func ActivationList(inv *model.Inventory) string {
	m := inv.WPCLI
	if m == nil {
		return ""
	}
	line := activationDetails(inv)
	if m.Stale {
		line += " (stale)"
	}
	if deref(m.Warning) == model.WPCLIDropPHP {
		line += ". For a single-file plugin, drop .php from the name"
	}
	return line + "."
}

// ClientActivationList keeps the date and warnings without instructions
// for the person who prepared the list.
func ClientActivationList(inv *model.Inventory) string {
	if inv.WPCLI == nil {
		return ""
	}
	line := "Plugin and theme " + activationDetails(inv) + "."
	if inv.WPCLI.Stale {
		line += " The list may be out of date."
	}
	return line
}

func activationDetails(inv *model.Inventory) string {
	m := inv.WPCLI
	collected, _ := ParseTime(inv.CollectedAt)
	exported, _ := ParseTime(m.ExportedAt)
	days := (collected.Unix() - exported.Unix()) / 86400
	if collected.Before(exported.AddDate(0, 0, int(days))) {
		days--
	}
	age := plural(int(days), "day", "days") + " old"
	if exported.After(collected) {
		age = "after the scan"
	}
	return "activation list from " + exported.Format(time.DateOnly) + " (" + age + "); " + plural(m.Unmatched, "name", "names") + " did not match"
}

// PluginCoverage is shared by scan and scan-all. The absence of a
// finding does not establish that the dataset had no record for a slug.
func PluginCoverage(inv *model.Inventory) []string {
	missing := inv.PluginCoverage
	if missing == nil {
		return nil
	}
	var lines []string
	list := func(title string, names []string) {
		s := title + " (" + FormatInt(len(names)) + ")"
		if len(names) > 0 {
			shown := min(10, len(names))
			s += ": " + strings.Join(names[:shown], ", ")
			if shown < len(names) {
				s += ", " + FormatInt(len(names)-shown) + " more"
			}
		}
		lines = append(lines, s+".")
	}
	if missing.Plugins != nil {
		list("Plugin slugs with no advisory record", missing.Plugins)
	}
	if missing.Themes != nil {
		list("Theme slugs with no advisory record", missing.Themes)
	}
	if inv.WordPress.Component {
		return append(lines, "A slug alone cannot identify the software. Check the installed slug against the repository.")
	}
	if missing.NotListed == nil {
		return append(lines, "Public directories were not checked. Add --releases to narrow the list. A slug alone cannot identify the software.")
	}

	// An extra file in a listed folder says nothing about the publisher.
	// Keep an explicit custom source separate from a missing directory row.
	customSource := map[string]bool{}
	for x := range inv.Installations() {
		if x.Release != nil && deref(x.Release.Reason) == model.ReleaseCustom {
			customSource[x.Type+" "+x.Slug] = true
		}
	}
	var absent, custom []string
	add := func(typ string, slugs, notListed []string) {
		for _, slug := range notListed {
			absent = append(absent, typ+" "+slug)
		}
		for _, slug := range slugs {
			if name := typ + " " + slug; customSource[name] {
				custom = append(custom, name)
			}
		}
	}
	add(model.ComponentPlugin, missing.Plugins, missing.NotListed.Plugins)
	add(model.ComponentTheme, missing.Themes, missing.NotListed.Themes)
	list("Missing from the public directory and advisory data", absent)
	if len(custom) > 0 {
		list("Custom update source and no advisory record", custom)
	}
	if len(absent)+len(custom) > 0 {
		lines = append(lines, "These may be premium or custom components. Check with their publishers. The directory snapshot can miss entries.")
	}
	return lines
}

// CoverageTotals keeps only counts. The same line can go in a brief without
// identifying sites or naming components that have no finding.
type CoverageTotals struct {
	sites, complete, used, stale, total, known, gaps int
}

func (t *CoverageTotals) Add(inv *model.Inventory) {
	c := coverageOf(inv)
	t.sites++
	if len(c.gaps) > 0 {
		t.gaps++
	}
	if inv.Status == model.StatusComplete {
		t.complete++
	}
	if c.used {
		t.used++
	}
	if c.stale {
		t.stale++
	}
	t.total += c.total
	t.known += c.total - c.unknown
}

func (t CoverageTotals) String() string {
	if t.gaps == 0 {
		return ""
	}
	return fmt.Sprintf("Coverage: %s of %s scans complete, %s of %s versions known, vulnerability data used on %s, stale on %s, %s with gaps.",
		FormatInt(t.complete), FormatInt(t.sites), FormatInt(t.known), FormatInt(t.total), plural(t.used, "site", "sites"), FormatInt(t.stale), plural(t.gaps, "site", "sites"))
}
