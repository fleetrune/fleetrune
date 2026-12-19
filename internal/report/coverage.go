package report

import (
	"fmt"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
)

// Count the entries the inventory actually lists, including each plugin
// header. Two headers in one folder can disagree or one can lack a version.
type coverage struct {
	total, unknown  int
	names           []string
	inventory, gaps []string
	used, stale     bool
}

func coverageOf(inv *model.Inventory) coverage {
	c := coverage{total: 1 + len(inv.Plugins) + len(inv.Themes) + len(inv.Composer)}
	add := func(name string) {
		c.unknown++
		if len(c.names) < 3 {
			c.names = append(c.names, name)
		}
	}
	if inv.WordPress.Version == nil {
		add("WordPress core")
	}
	for _, p := range inv.Plugins {
		if p.Version == nil {
			add(p.Slug + " (plugin)")
		}
	}
	for _, t := range inv.Themes {
		if t.Version == nil {
			add(t.Slug + " (theme)")
		}
	}
	// Composer versions are required strings. A branch name is known
	// even when matching cannot compare it with a release.
	if c.unknown > 0 {
		c.gaps = append(c.gaps, plural(c.unknown, "unknown version", "unknown versions"))
	}
	c.used = inv.Findings != nil
	for _, check := range inv.Checks {
		switch check.Status {
		case model.CheckOK, model.CheckStale:
			continue
		case model.CheckSkipped:
			if check.ID != model.CheckAdvisories && deref(check.Reason) == model.ReasonNotEnabled {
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
		c.gaps = append(c.gaps, reason)
		if check.ID != model.CheckAdvisories && check.ID != model.CheckCoreChecksums {
			c.inventory = append(c.inventory, reason)
		}
	}
	if !c.used || inv.Advisories == nil {
		c.gaps = append(c.gaps, "core/plugins/themes not checked")
	}
	if len(inv.Composer) > 0 && (!c.used || inv.ComposerAdvisories == nil) {
		c.gaps = append(c.gaps, "Composer packages not checked")
	}
	c.stale = IsStale(inv) || inv.KnownExploited != nil && inv.KnownExploited.Stale
	if c.stale {
		c.gaps = append(c.gaps, "stale vulnerability data")
	}
	return c
}

// IncompleteReason is what --fail-on=incomplete found, without site data.
func IncompleteReason(inv *model.Inventory) string {
	return strings.Join(coverageOf(inv).gaps, ", ")
}

func coverageLines(inv *model.Inventory) []string {
	c := coverageOf(inv)
	if len(c.gaps) == 0 {
		return nil
	}
	inventory := "complete"
	if len(c.inventory) > 0 {
		inventory = "partial, " + strings.Join(c.inventory, ", ")
	}
	versions := fmt.Sprintf("%s of %s known", FormatInt(c.total-c.unknown), FormatInt(c.total))
	if c.unknown > 0 {
		if more := c.unknown - len(c.names); more > 0 {
			c.names = append(c.names, FormatInt(more)+" more")
		}
		versions += ", unknown: " + strings.Join(c.names, ", ")
	}
	scanned, _ := ParseTime(inv.CollectedAt)
	age := func(date string) string {
		t, _ := ParseTime(date)
		if t.After(scanned) {
			return Age(scanned, t) + " after scan"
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
	data += " — core/plugins/themes: " + wp + ", Composer: " + composer
	if l := inv.KnownExploited; l != nil {
		data += ", exploited list: " + source(l.Source, l.FetchedAt, l.ReleasedAt, l.Stale)
	}
	return []string{"Inventory: " + inventory, "Versions: " + versions,
		"Vulnerability data: " + data + "."}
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
	if len(c.inventory) == 0 {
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
	return fmt.Sprintf("Coverage: %s of %s inventories complete, %s of %s versions known, vulnerability data used on %s, stale on %s, %s with gaps.",
		FormatInt(t.complete), FormatInt(t.sites), FormatInt(t.known), FormatInt(t.total), plural(t.used, "site", "sites"), FormatInt(t.stale), plural(t.gaps, "site", "sites"))
}
