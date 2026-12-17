package fleet

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report"
	tf "github.com/fleetrune/fleetrune/internal/report/textfmt"
)

// What a fleet diff could do with a site (SiteDiff.State).
const (
	StateCompared      = "compared"
	StateNotCompared   = "not_compared"
	StateNewSite       = "new_site"
	StateNotScannedNow = "not_scanned_now"
)

// Why a site was not, or only partly, compared or checked (SiteDiff.Problems).
// With the first four, nothing is said about its findings.
const (
	ProblemDuplicateLabel       = "duplicate_label"
	ProblemOldScanNewer         = "old_scan_newer"
	ProblemNotChecked           = "not_checked"
	ProblemOldNotChecked        = "old_not_checked"
	ProblemPartial              = "partial_scan"
	ProblemOnlyComposer         = "only_composer_checked"
	ProblemComposerUnchecked    = "composer_listed_not_checked"
	ProblemComposerDropped      = "composer_no_longer_checked"
	ProblemComposerNotCompared  = "composer_not_compared"
	ProblemWordPressNotCompared = "wordpress_not_compared"
	ProblemNoExploitedList      = "no_exploited_list"
)

// problemTexts says for people what each problem means, in the order in which
// they are shown.
var problemTexts = []struct{ code, text string }{
	{ProblemNotChecked, "Not checked for vulnerabilities now"},
	{ProblemOldNotChecked, "Not compared, because the old scan did not check for vulnerabilities"},
	{ProblemDuplicateLabel, "Not compared, because several inventories in one folder have this label"},
	{ProblemOldScanNewer, "Not compared, because the old scan is newer than the new one (check the order)"},
	{ProblemPartial, "Only partly checked now"},
	{ProblemOnlyComposer, "Only Composer packages checked now, not core, plugins and themes"},
	{ProblemComposerUnchecked, "Composer packages listed but not checked now"},
	{ProblemComposerDropped, "Composer packages no longer checked"},
	{ProblemWordPressNotCompared, "Core, plugins and themes not compared, because the old scan did not check them"},
	{ProblemComposerNotCompared, "Composer packages not compared, because the old scan did not check them"},
	{ProblemNoExploitedList, "Scanned now without --exploited, so nothing is known about exploited findings"},
}

// ProblemText explains a problem code in a sentence that the site names follow.
func ProblemText(code string) string {
	for _, p := range problemTexts {
		if p.code == code {
			return p.text
		}
	}
	return "Not compared"
}

// RaisedFinding is a finding in both scans that got a higher severity.
type RaisedFinding struct {
	Previous string `json:"previous_severity"`
	model.Finding
}

// SiteDiff is what changed on one site. The lists mean the same as in
// DiffResult.
type SiteDiff struct {
	Site     string   `json:"site"`
	State    string   `json:"state"`
	Problems []string `json:"problems"`
	// ProblemsNew are the Problems that the old scan did not have: something is
	// checked less than before. The others are as they were.
	ProblemsNew []string `json:"problems_new"`
	// PartialCause names what could not be checked in a partial new scan, and
	// PartialCauseNew only what the old scan could check.
	PartialCause    string  `json:"partial_cause"`
	PartialCauseNew string  `json:"partial_cause_new"`
	BeforeAt        *string `json:"before_collected_at"`
	AfterAt         *string `json:"after_collected_at"`
	// DatasetStale: the advisory data or the list of known exploited
	// vulnerabilities was older than allowed in the new scan.
	DatasetStale bool     `json:"dataset_stale"`
	Core         *Change  `json:"core"`
	Added        []Change `json:"added"`
	Removed      []Change `json:"removed"`
	Updated      []Change `json:"updated"`

	New       []model.Finding `json:"findings_new"`
	Exploited []model.Finding `json:"findings_now_exploited"`
	Suspended []model.Finding `json:"acceptances_suspended"`
	Raised    []RaisedFinding `json:"severity_raised"`
	Expired   []model.Finding `json:"acceptances_expired"`
	Withdrawn []model.Finding `json:"acceptances_withdrawn"`
	Accepted  []model.Finding `json:"findings_accepted"`
	Resolved  []model.Finding `json:"findings_resolved"`
	// NotCompared is how many open findings of the new scan could not be
	// compared, so that they may be new.
	NotCompared int `json:"findings_not_compared"`
	// Unsure is how many findings of the old scan are gone only because the
	// new scan could not check the component. They are not resolved.
	Unsure int `json:"findings_not_checked_now"`
	// ExploitedUnsure: the old scan had no list of exploited vulnerabilities,
	// so that Exploited may hold what was exploited before.
	ExploitedUnsure bool `json:"exploited_not_compared"`

	unsure        []model.Finding // those that Unsure counts
	before, after *model.Inventory
}

// FleetDiffTotals counts every change, also those that the filters leave out.
type FleetDiffTotals struct {
	Compared         int `json:"compared"`
	NotCompared      int `json:"not_compared"`
	NotScannedNow    int `json:"not_scanned_now"`
	NewSites         int `json:"new_sites"`
	WithProblems     int `json:"sites_with_problems"`
	CheckedLess      int `json:"sites_checked_less"`    // than in the old scan, or not at all
	New              int `json:"findings_new"`          // open ones
	NewAccepted      int `json:"findings_new_accepted"` // accepted from the start
	Exploited        int `json:"findings_now_exploited"`
	Raised           int `json:"severity_raised"`
	NoLongerAccepted int `json:"no_longer_accepted"`
	Accepted         int `json:"findings_accepted"`
	Resolved         int `json:"findings_resolved"`
	ComponentChanges int `json:"component_changes"`
	NotComparedFound int `json:"findings_not_compared"`
	Unsure           int `json:"findings_not_checked_now"`
}

// FleetDiff compares two scans of many sites.
type FleetDiff struct {
	MinSeverity string          `json:"min_severity"` // as in FindingList
	NewOnly     bool            `json:"new_only"`
	Totals      FleetDiffTotals `json:"totals"`
	// LeftOut is how many new, raised, now exploited or no longer accepted
	// findings MinSeverity keeps out of Sites.
	LeftOut int        `json:"findings_left_out"`
	Sites   []SiteDiff `json:"sites"`
	// NotLoaded are the files that could not be used, so that a site may be
	// missing or look new.
	NotLoaded   []string `json:"files_not_loaded"`
	Attribution []string `json:"attribution"`
}

// key is the name a site is recognised by in another folder: Load adds a
// number to a name that is there twice, which says nothing about the other
// folder.
func (s Site) key() string {
	if s.Inv.Label != nil {
		return SafeName(*s.Inv.Label)
	}
	return SafeName(baseName(s.Path))
}

// DiffSites compares two scans of one site whatever their labels are.
// exploited says that the question is about known exploited vulnerabilities,
// so that a scan without that list cannot answer it.
func DiffSites(before, after Site, exploited bool) FleetDiff {
	return newFleetDiff([]SiteDiff{compareSite(after.key(), before, after, exploited)}, nil)
}

// DiffFleets compares two scans of many sites, which it pairs by label.
// notLoaded names the files that could not be read.
func DiffFleets(before, after []Site, exploited bool, notLoaded []string) FleetDiff {
	old, now := map[string][]Site{}, map[string][]Site{}
	var names []string
	for _, x := range []struct {
		sites []Site
		to    map[string][]Site
	}{{before, old}, {after, now}} {
		for _, s := range x.sites {
			k := s.key()
			if old[k] == nil && now[k] == nil {
				names = append(names, k)
			}
			x.to[k] = append(x.to[k], s)
		}
	}
	slices.Sort(names)
	var out []SiteDiff
	for _, k := range names {
		o, n := old[k], now[k]
		switch {
		case len(n) == 0:
			d := emptySite(k, StateNotScannedNow)
			if len(o) == 1 {
				d.BeforeAt = &o[0].Inv.CollectedAt
			}
			out = append(out, d)
		case len(o) > 1 || len(n) > 1:
			d := emptySite(k, StateNotCompared, ProblemDuplicateLabel)
			for _, s := range n {
				open, _ := report.SplitAccepted(s.Inv.Findings)
				d.NotCompared += len(open)
			}
			out = append(out, d)
		case len(o) == 0:
			out = append(out, newSite(k, n[0], exploited))
		default:
			out = append(out, compareSite(k, o[0], n[0], exploited))
		}
	}
	return newFleetDiff(out, notLoaded)
}

func emptySite(name, state string, problems ...string) SiteDiff {
	return SiteDiff{Site: name, State: state, Problems: append([]string{}, problems...), ProblemsNew: append([]string{}, problems...),
		Added: []Change{}, Removed: []Change{}, Updated: []Change{},
		New: []model.Finding{}, Exploited: []model.Finding{}, Suspended: []model.Finding{}, Raised: []RaisedFinding{},
		Expired: []model.Finding{}, Withdrawn: []model.Finding{}, Accepted: []model.Finding{}, Resolved: []model.Finding{}}
}

// checked reports whether a scan says anything about vulnerabilities. A check
// that failed leaves an empty list of findings, which is not a result.
func checked(inv *model.Inventory) bool {
	return inv.Findings != nil && !slices.ContainsFunc(inv.Checks, func(c model.Check) bool {
		return c.ID == model.CheckAdvisories && c.Status == model.CheckFailed
	})
}

// gaps returns what the new scan did not check.
func gaps(inv *model.Inventory, exploited bool) []string {
	if !checked(inv) {
		return []string{ProblemNotChecked}
	}
	var out []string
	if inv.Status == model.StatusPartial {
		out = append(out, ProblemPartial)
	}
	if inv.Advisories == nil {
		out = append(out, ProblemOnlyComposer)
	}
	if ComposerUnchecked(inv) {
		out = append(out, ProblemComposerUnchecked)
	}
	if exploited && inv.KnownExploited == nil {
		out = append(out, ProblemNoExploitedList)
	}
	return out
}

// stateOf fills what depends only on the new scan.
func (d *SiteDiff) stateOf(inv *model.Inventory, exploited bool) {
	d.AfterAt, d.after = &inv.CollectedAt, inv
	d.Problems = append(d.Problems, gaps(inv, exploited)...)
	if slices.Contains(d.Problems, ProblemPartial) {
		d.PartialCause = report.PartialCause(inv)
	}
	d.DatasetStale = report.IsStale(inv) || inv.KnownExploited != nil && inv.KnownExploited.Stale
}

// newSite is a site without an old scan. All its findings count as new.
func newSite(name string, s Site, exploited bool) SiteDiff {
	d := emptySite(name, StateNewSite)
	d.stateOf(s.Inv, exploited)
	d.ProblemsNew, d.PartialCauseNew = d.Problems, d.PartialCause
	if checked(s.Inv) {
		for _, f := range report.SortFindings(s.Inv.Findings) {
			d.New = append(d.New, complete(f))
		}
	}
	return d
}

func compareSite(name string, before, after Site, exploited bool) SiteDiff {
	d := compareScans(name, before, after, exploited)
	d.findNewProblems()
	return d
}

// findNewProblems fills ProblemsNew and PartialCauseNew.
func (d *SiteDiff) findNewProblems() {
	b, a := d.before, d.after
	if slices.Contains(d.Problems, ProblemPartial) {
		d.PartialCauseNew = report.GapCause(append(report.NewGaps(b, a), lostComponents(*d)...))
	}
	for _, p := range d.Problems {
		known := false
		switch p {
		case ProblemNotChecked:
			known = !checked(b)
		case ProblemPartial:
			known = d.PartialCauseNew == ""
		case ProblemOnlyComposer:
			known = b.Advisories == nil
		case ProblemComposerUnchecked:
			known = ComposerUnchecked(b)
		case ProblemNoExploitedList:
			known = b.KnownExploited == nil
		}
		if !known {
			d.ProblemsNew = append(d.ProblemsNew, p)
		}
	}
}

// lostComponents are those of the old scan that are gone from a list that
// ended early: they may still be there.
func lostComponents(d SiteDiff) []report.Gap {
	var out []report.Gap
	for _, c := range d.Removed {
		i := slices.IndexFunc(d.after.Checks, func(k model.Check) bool { return k.ID == checkOf[c.ComponentType] })
		if i < 0 {
			continue
		}
		switch k := d.after.Checks[i]; {
		case k.Status != model.CheckPartial && k.Status != model.CheckFailed,
			deref(k.Reason) == model.ReasonUnknownVersion,                        // everything was listed
			len(k.Skipped) > 0 && deref(k.Reason) != model.ReasonMultipleReasons: // counted
		default:
			out = append(out, report.Gap{Text: c.Slug + " (" + c.ComponentType + ") is not in the incomplete list"})
		}
	}
	return out
}

// checkOf names the check that lists a type of component.
var checkOf = map[string]string{TypeComposer: model.CheckComposer, model.ComponentTheme: model.CheckThemes, model.ComponentPlugin: model.CheckPlugins}

func compareScans(name string, before, after Site, exploited bool) SiteDiff {
	b, a := before.Inv, after.Inv
	d := emptySite(name, StateCompared)
	d.stateOf(a, exploited || b.KnownExploited != nil)
	d.BeforeAt, d.before = &b.CollectedAt, b
	open, _ := report.SplitAccepted(a.Findings)
	if bt, ok := report.ParseTime(b.CollectedAt); ok {
		if at, ok := report.ParseTime(a.CollectedAt); ok && bt.After(at) {
			d.State, d.Problems, d.NotCompared = StateNotCompared, append([]string{ProblemOldScanNewer}, d.Problems...), len(open)
			return d
		}
	}
	x := Diff(before, after)
	d.Core, d.Added, d.Removed, d.Updated = x.Core, x.Added, x.Removed, x.Updated
	switch {
	case !checked(a):
		d.State = StateNotCompared
		return d
	case !checked(b) || !x.FindingsCompared:
		d.State, d.Problems, d.NotCompared = StateNotCompared, append([]string{ProblemOldNotChecked}, d.Problems...), len(open)
		return d
	}
	// More is checked now than before: worth a word only when something open was
	// found that way.
	packages := 0
	for _, f := range open {
		if f.ComponentType == TypeComposer && b.ComposerAdvisories == nil {
			packages++
		} else if f.ComponentType != TypeComposer && b.Advisories == nil {
			d.NotCompared++
		}
	}
	if d.NotCompared > 0 {
		d.Problems = append(d.Problems, ProblemWordPressNotCompared)
	}
	switch {
	case packages > 0:
		d.NotCompared += packages
		d.Problems = append(d.Problems, ProblemComposerNotCompared)
	case b.ComposerAdvisories != nil && a.ComposerAdvisories == nil && !slices.Contains(d.Problems, ProblemComposerUnchecked),
		b.ComposerAdvisories != nil && b.Composer != nil && a.Composer == nil && !slices.Contains(d.Problems, ProblemPartial):
		// Without a composer.lock the second scan is complete and says nothing
		// about the packages.
		d.Problems = append(d.Problems, ProblemComposerDropped)
	}
	d.New, d.Exploited, d.Suspended, d.Raised = x.New, x.Exploited, x.Suspended, x.raised
	d.Expired, d.Withdrawn, d.Accepted = x.Expired, x.Withdrawn, x.Accepted
	d.Resolved, d.Unsure = x.Resolved, len(x.Unconfirmed)
	d.unsure = x.Unconfirmed
	d.ExploitedUnsure = b.KnownExploited == nil && len(d.Exploited)+len(d.Suspended) > 0
	return d
}

// checkedNow reports whether a scan without the finding f can be taken as an
// answer: the component has a version that was compared, or a complete list
// does not have the component any more.
func checkedNow(inv *model.Inventory, f model.Finding) bool {
	meta := inv.Advisories
	if f.ComponentType == TypeComposer {
		meta = inv.ComposerAdvisories
	}
	switch {
	case meta == nil || !checked(inv):
		return false
	case len(inv.Findings) >= policy.MaxFindings: // the rest was cut off
		return false
	case slices.ContainsFunc(meta.Undetermined, func(u model.ComponentRef) bool {
		return u.ComponentType == f.ComponentType && strings.EqualFold(u.Slug, f.Slug)
	}):
		return false
	}
	// usable says that the component is there with a version, gone that the
	// list is there without it.
	usable, gone, check := false, false, ""
	switch f.ComponentType {
	case model.ComponentCore:
		return inv.WordPress.Version != nil
	case model.ComponentPlugin:
		check = model.CheckPlugins
		i := slices.IndexFunc(inv.Plugins, func(p model.Plugin) bool {
			return p.Slug == f.Slug && (f.EntryID == nil || p.EntryID == *f.EntryID)
		})
		usable, gone = i >= 0 && inv.Plugins[i].Version != nil, i < 0 && inv.Plugins != nil
	case model.ComponentTheme:
		check = model.CheckThemes
		i := slices.IndexFunc(inv.Themes, func(t model.Theme) bool { return t.Slug == f.Slug })
		usable, gone = i >= 0 && inv.Themes[i].Version != nil, i < 0 && inv.Themes != nil
	case TypeComposer:
		check = model.CheckComposer
		usable = slices.ContainsFunc(inv.Composer, func(p model.ComposerPackage) bool { return strings.EqualFold(p.Name, f.Slug) })
		gone = !usable && inv.Composer != nil
	}
	return usable || gone && !slices.ContainsFunc(inv.Checks, func(c model.Check) bool {
		return c.ID == check && (c.Status == model.CheckFailed ||
			c.Status == model.CheckPartial && deref(c.Reason) != model.ReasonUnknownVersion) // which leaves nothing out of the list
	})
}

func newFleetDiff(sites []SiteDiff, notLoaded []string) FleetDiff {
	d := FleetDiff{MinSeverity: model.SeverityUnknown, Sites: sites, NotLoaded: append([]string{}, notLoaded...)}
	if d.Sites == nil {
		d.Sites = []SiteDiff{}
	}
	t := &d.Totals
	for i := range d.Sites {
		s := &d.Sites[i]
		if s.Raised == nil {
			s.Raised = []RaisedFinding{}
		}
		*map[string]*int{StateCompared: &t.Compared, StateNotCompared: &t.NotCompared, StateNewSite: &t.NewSites, StateNotScannedNow: &t.NotScannedNow}[s.State]++
		if len(s.Problems) > 0 {
			t.WithProblems++
		}
		if len(s.ProblemsNew) > 0 || s.Unsure > 0 || s.State == StateNotScannedNow {
			t.CheckedLess++
		}
		open, accepted := report.SplitAccepted(s.New)
		t.New += len(open)
		t.NewAccepted += len(accepted)
		t.Exploited += len(s.Exploited) + len(s.Suspended)
		t.Raised += len(s.Raised)
		t.NoLongerAccepted += len(s.Expired) + len(s.Withdrawn)
		t.Accepted += len(s.Accepted)
		t.Resolved += len(s.Resolved)
		t.ComponentChanges += len(s.Added) + len(s.Removed) + len(s.Updated)
		if s.Core != nil {
			t.ComponentChanges++
		}
		t.NotComparedFound += s.NotCompared
		t.Unsure += s.Unsure
	}
	d.setAttribution()
	return d
}

// Filter returns d with only the findings that min ("" means all) lets
// through, and with newOnly only what needs attention: without what got better
// and without the changes of components. Sites and their problems stay.
func (d FleetDiff) Filter(min string, newOnly bool) FleetDiff {
	if min == "" {
		min = model.SeverityUnknown
	}
	d.MinSeverity, d.NewOnly = min, newOnly
	d.Sites = slices.Clone(d.Sites)
	for i := range d.Sites {
		s := &d.Sites[i]
		keep := func(l *[]model.Finding, attention bool) {
			out := []model.Finding{}
			for _, f := range *l {
				switch {
				case newOnly && (!attention || f.Accepted != nil):
				case showsSeverity(min, f):
					out = append(out, f)
				case attention && f.Accepted == nil:
					d.LeftOut++
				}
			}
			*l = out
		}
		for _, l := range []*[]model.Finding{&s.New, &s.Exploited, &s.Suspended, &s.Expired, &s.Withdrawn} {
			keep(l, true)
		}
		keep(&s.Accepted, false)
		keep(&s.Resolved, false)
		raised := []RaisedFinding{}
		for _, r := range s.Raised {
			if showsSeverity(min, r.Finding) {
				raised = append(raised, r)
			} else {
				d.LeftOut++
			}
		}
		s.Raised = raised
		if newOnly {
			s.Core, s.Added, s.Removed, s.Updated = nil, []Change{}, []Change{}, []Change{}
		}
	}
	d.setAttribution()
	return d
}

func (d *FleetDiff) setAttribution() {
	d.Attribution = []string{}
	for _, c := range d.changes() {
		d.Attribution = addTexts(d.Attribution, c.attributions())
	}
}

// siteChange is one change of a finding on one site.
type siteChange struct {
	what, kind string // for people, and for the CSV
	was        string // previous severity, when it was raised
	inv        *model.Inventory
	FleetFinding
}

func (c siteChange) attributions() []string { return attributions(c.inv, c.Finding) }

// changes lists the changes of findings, those that need attention first.
func (d FleetDiff) changes() []siteChange {
	var out []siteChange
	for _, s := range d.Sites {
		add := func(what, kind string, inv *model.Inventory, fs []model.Finding) {
			for _, f := range fs {
				c := siteChange{what: what, kind: kind, inv: inv, FleetFinding: FleetFinding{Site: s.Site, Finding: f}}
				if kind == "finding_new" && f.Accepted != nil {
					c.what = "new, accepted"
				}
				out = append(out, c)
			}
		}
		add("new", "finding_new", s.after, s.New)
		add("now exploited", "finding_now_exploited", s.after, s.Exploited)
		add("suspended", "acceptance_suspended", s.after, s.Suspended)
		for _, r := range s.Raised {
			out = append(out, siteChange{what: "raised", kind: "severity_raised", was: r.Previous, inv: s.after, FleetFinding: FleetFinding{Site: s.Site, Finding: r.Finding}})
		}
		add("expired", "acceptance_expired", s.after, s.Expired)
		add("withdrawn", "acceptance_withdrawn", s.after, s.Withdrawn)
		add("accepted", "finding_accepted", s.after, s.Accepted)
		add("resolved", "finding_resolved", s.before, s.Resolved)
	}
	rank := map[string]int{}
	for i, k := range []string{"new", "now exploited", "suspended", "raised", "expired", "withdrawn", "new, accepted", "accepted", "resolved"} {
		rank[k] = i
	}
	slices.SortStableFunc(out, func(a, b siteChange) int { return cmp.Compare(rank[a.what], rank[b.what]) })
	return out
}

// Count returns how many changes meet what a job fails on, and how many of
// those are accepted. met judges one finding. A finding that was there before
// counts when it was accepted and is not any more, and when its severity was
// raised and it did not meet met with the old one; with exploited also when it
// became known to be exploited.
func (d FleetDiff) Count(met func(model.Finding) bool, exploited bool) (open, accepted int) {
	seen := map[string]bool{}
	for _, c := range d.changes() {
		before := c.Finding
		before.Severity = c.was
		switch {
		case c.kind == "finding_new" && met(c.Finding) && c.Accepted != nil:
			accepted++
		case c.kind == "finding_new" && met(c.Finding),
			c.kind == "severity_raised" && met(c.Finding) && !met(before),
			(c.kind == "acceptance_expired" || c.kind == "acceptance_withdrawn" || c.kind == "acceptance_suspended") && met(c.Finding),
			exploited && c.kind == "finding_now_exploited" && c.Accepted == nil:
			k := c.Site + "\x00" + strings.Join(findingKeys(c.Finding, func(string) bool { return true }), "\x00")
			if !seen[k] { // a finding can have changed in two ways
				seen[k] = true
				open++
			}
		}
	}
	return open, accepted
}

// Unanswered lists, problem by problem, the sites the diff cannot fully answer
// for. Each text is followed by the names of the sites. What the old scan could
// not answer either comes last and is marked Known.
func (d FleetDiff) Unanswered() []SitesWithProblem {
	var out []SitesWithProblem
	var gone, unsure []string
	for _, s := range d.Sites {
		if s.State == StateNotScannedNow {
			gone = append(gone, s.Site)
		}
		if s.Unsure > 0 {
			unsure = append(unsure, s.Site)
		}
	}
	if len(gone) > 0 {
		out = append(out, SitesWithProblem{"Not scanned now", gone, false})
	}
	if len(unsure) > 0 {
		out = append(out, SitesWithProblem{textUnsure, unsure, false})
	}
	for _, known := range []bool{false, true} {
		for _, p := range problemTexts {
			text := p.text
			if known {
				text += ", as in the old scan"
			}
			var names, causes []string
			for _, s := range d.Sites {
				if slices.Contains(s.Problems, p.code) && slices.Contains(s.ProblemsNew, p.code) != known {
					names, causes = append(names, s.Site), append(causes, map[bool]string{false: s.PartialCauseNew, true: s.PartialCause}[known])
				}
			}
			if len(names) == 0 {
				continue
			}
			lines := []SitesWithProblem{{text, names, known}}
			if p.code == ProblemPartial {
				lines = ByCause(text, names, causes)
			}
			for _, l := range lines {
				out = append(out, SitesWithProblem{l.Text, l.Sites, known})
			}
		}
		if len(d.NotLoaded) > 0 && !known {
			out = append(out, SitesWithProblem{"Files that could not be used, so their sites may be missing or look new", d.NotLoaded, false})
		}
	}
	return out
}

// stillIncomplete returns the sites with a problem that the old scan had too.
func (d FleetDiff) stillIncomplete() []string {
	var out []string
	for _, s := range d.Sites {
		if len(s.Problems) > len(s.ProblemsNew) {
			out = append(out, s.Site)
		}
	}
	return out
}

// maxCauses bounds the lines of ByCause.
const maxCauses = 5

// ByCause groups sites by why their scan is partial, so that a plugin without
// a version that every site has is named once. Sites with a rare cause share
// the last line.
func ByCause(text string, names, causes []string) []SitesWithProblem {
	var order []string
	by := map[string][]string{}
	for i, n := range names {
		if by[causes[i]] == nil {
			order = append(order, causes[i])
		}
		by[causes[i]] = append(by[causes[i]], n)
	}
	slices.SortStableFunc(order, func(a, b string) int { return cmp.Compare(len(by[b]), len(by[a])) })
	var out []SitesWithProblem
	for i, c := range order {
		switch {
		case i >= maxCauses && len(order) > maxCauses+1:
			if i == maxCauses {
				out = append(out, SitesWithProblem{Text: text + " (several causes)"})
			}
			out[maxCauses].Sites = append(out[maxCauses].Sites, by[c]...)
		case c == "":
			out = append(out, SitesWithProblem{Text: text, Sites: by[c]})
		default:
			out = append(out, SitesWithProblem{Text: text + " (" + c + ")", Sites: by[c]})
		}
	}
	return out
}

const textUnsure = "Findings of the old scan could not be checked now"

// SitesWithProblem is one line of FleetDiff.Unanswered.
type SitesWithProblem struct {
	Text  string
	Sites []string
	Known bool // the old scan had the same problem
}

// ---------------------------------------------------------------- rendering

// empty reports whether there is nothing to tell but that nothing happened.
func (d FleetDiff) empty() bool {
	return len(d.allNotices()) == 0 && (d.NewOnly || len(d.stillIncomplete()) == 0) && len(d.changes()) == 0 && len(d.componentChanges()) == 0
}

// knownNotices are the sentences about what the old scan could not check
// either. --new-only has one for all of it.
func (d FleetDiff) knownNotices() []string {
	if names := d.stillIncomplete(); d.NewOnly && len(names) > 0 {
		return []string{"Not fully checked, as in the old scan: " + someNames(names) + "."}
	}
	var out []string
	for _, u := range d.Unanswered() {
		if u.Known {
			out = append(out, u.Text+": "+someNames(u.Sites)+".")
		}
	}
	return out
}

// notices are the sentences about what was not compared or is checked less
// than before, and those about what that means and about new sites.
func (d FleetDiff) notices() (unanswered, out []string) {
	var lost report.SeverityCounts
	for _, s := range d.Sites {
		for _, f := range s.unsure {
			lost.Add(f.Severity)
		}
	}
	for _, u := range d.Unanswered() {
		switch {
		case u.Known:
		case u.Text == textUnsure:
			n := d.Totals.Unsure
			unanswered = append(unanswered, plural(n, "finding", "findings")+" of the old scan could not be checked now, so not shown as resolved. Severity then: "+lost.FullBreakdown()+". On: "+someNames(u.Sites)+".")
		default:
			unanswered = append(unanswered, u.Text+": "+someNames(u.Sites)+".")
		}
	}
	if n := d.Totals.NotComparedFound; n > 0 {
		out = append(out, plural(n, "open finding", "open findings")+" could not be compared and may be new. List them with: fleetrune fleet findings")
	}
	var stale, unsure []string
	for _, s := range d.Sites {
		if s.DatasetStale {
			stale = append(stale, s.Site)
		}
		if s.ExploitedUnsure {
			unsure = append(unsure, s.Site)
		}
	}
	if len(unsure) > 0 {
		out = append(out, "Scanned before without --exploited, so what is shown as now exploited may have been so then: "+someNames(unsure)+".")
	}
	if len(stale) > 0 {
		out = append(out, "Checked now with data older than allowed, so recent vulnerabilities are missing: "+someNames(stale)+".")
	}
	if names := d.newSites(); len(names) > 0 {
		out = append(out, "New, with nothing to compare with, so every finding there counts as new: "+someNames(names)+".")
	}
	return unanswered, out
}

func (d FleetDiff) allNotices() []string {
	unanswered, other := d.notices()
	return append(unanswered, other...)
}

// filterText says what the flags leave out; "" without a filter.
func (d FleetDiff) filterText() string {
	var out []string
	if d.scope() != "" {
		n := plural(d.LeftOut, "other finding that needs attention is", "other findings that need attention are")
		if d.LeftOut == 0 {
			n = "no finding that needs attention is"
		}
		out = append(out, n+" left out because of --min-severity="+d.MinSeverity)
	}
	if d.NewOnly {
		out = append(out, "what got better, what was accepted and changes of components are left out because of --new-only")
	}
	if len(out) == 0 {
		return ""
	}
	return tf.Capitalize(strings.Join(out, "; ")) + "."
}

func (d FleetDiff) newSites() []string {
	var out []string
	for _, s := range d.Sites {
		if s.State == StateNewSite {
			out = append(out, s.Site)
		}
	}
	return out
}

// scope is the part of a sentence that says what --min-severity lets through.
func (d FleetDiff) scope() string {
	switch d.MinSeverity {
	case "", model.SeverityUnknown, "informational":
		return ""
	case MinExploited:
		return " that is known to be exploited"
	}
	return " at " + d.MinSeverity + " or above"
}

// nothing is the one line of a diff without anything to report.
func (d FleetDiff) nothing() string {
	what := "No changes"
	if d.NewOnly {
		what = "Nothing new"
	}
	s := what + d.scope() + " (" + plural(d.Totals.Compared, "site", "sites") + " compared"
	if d.LeftOut > 0 {
		s += "; " + plural(d.LeftOut, "other finding", "other findings") + " left out by --min-severity"
	}
	if n := d.Totals.NewAccepted; n > 0 {
		s += "; " + plural(n, "new finding is", "new findings are") + " accepted"
	}
	if n := len(d.stillIncomplete()); n > 0 {
		s += "; " + report.FormatInt(n) + " not fully checked, as in the old scan"
	}
	return s + ")."
}

// headline counts the sites compared and what is shown of their findings.
func (d FleetDiff) headline() string {
	var parts []string
	var c report.SeverityCounts
	n := map[string]int{}
	for _, x := range d.changes() {
		n[x.what]++
		if x.what == "new" {
			c.Add(x.Severity)
		}
	}
	s := plural(n["new"], "new finding", "new findings")
	if n["new"] > 0 {
		s += " (" + c.FullBreakdown() + ")"
	}
	for _, x := range []struct {
		n    int
		text string
	}{{n["now exploited"] + n["suspended"], "now known to be exploited"}, {n["raised"], "with a higher severity"},
		{n["expired"] + n["withdrawn"], "no longer accepted"}, {n["accepted"] + n["new, accepted"], "now accepted"}, {n["resolved"], "resolved"}} {
		if x.n > 0 {
			parts = append(parts, report.FormatInt(x.n)+" "+x.text)
		}
	}
	s = plural(d.Totals.Compared, "site", "sites") + " compared. " + strings.Join(append([]string{s}, parts...), ", ")
	if sc := d.scope(); sc != "" {
		s += "; shown is only what is" + strings.TrimPrefix(strings.TrimPrefix(sc, " that is"), " that are")
		if d.MinSeverity != MinExploited {
			s += ", or known to be exploited"
		}
		if d.LeftOut > 0 {
			s += ", " + plural(d.LeftOut, "other finding is", "other findings are") + " left out"
		}
	}
	s += "."
	if n := d.Totals.NewAccepted; n > 0 && d.NewOnly {
		s += " " + plural(n, "new finding is", "new findings are") + " accepted and not shown."
	}
	return s
}

// period says when the two scans were made: "2026-12-15 -> 2026-12-16".
func (d FleetDiff) period() string {
	var old, now []string
	for _, s := range d.Sites {
		if s.BeforeAt != nil {
			old = append(old, report.FormatDate(*s.BeforeAt))
		}
		if s.AfterAt != nil {
			now = append(now, report.FormatDate(*s.AfterAt))
		}
	}
	span := func(days []string) string {
		if len(days) == 0 {
			return "nothing"
		}
		a, b := slices.Min(days), slices.Max(days)
		if a == b {
			return a
		}
		return a + " to " + b
	}
	return span(old) + " -> " + span(now)
}

// groupedChange is a change with the sites that have it.
type groupedChange struct {
	siteChange
	sites []string
}

// grouped joins the same change on several sites. Only changes that want
// accepts are included.
func (d FleetDiff) grouped(want func(what string) bool) []groupedChange {
	var out []groupedChange
	index := map[string]int{}
	cs := d.changes()
	rank := map[string]int{}
	for _, c := range cs {
		if _, ok := rank[c.what]; !ok {
			rank[c.what] = len(rank)
		}
	}
	slices.SortStableFunc(cs, func(a, b siteChange) int {
		return cmp.Or(cmp.Compare(rank[a.what], rank[b.what]), compareFleetFinding(a.FleetFinding, b.FleetFinding, tf.NaturalCompare))
	})
	for _, c := range cs {
		if !want(c.what) {
			continue
		}
		k := strings.Join([]string{c.what, c.was, c.Severity, c.ComponentType, c.Slug, c.AdvisoryID, acceptanceText(c.Finding), exploitedShort(c.Finding)}, "\x00")
		i, ok := index[k]
		if !ok {
			i = len(out)
			index[k] = i
			out = append(out, groupedChange{siteChange: c})
		}
		if !slices.Contains(out[i].sites, c.Site) {
			out[i].sites = append(out[i].sites, c.Site)
		}
	}
	return out
}

func (c groupedChange) severity() string {
	if c.was != "" {
		return report.SeverityLabel(c.was) + " -> " + report.SeverityLabel(c.Severity)
	}
	return report.SeverityLabel(c.Severity)
}

func (c groupedChange) whatText() string {
	if a := acceptanceText(c.Finding); a != "" && c.what != "resolved" && a != c.what {
		return c.what + " (" + a + ")"
	}
	return c.what
}

// componentChange is the same change of a component on one or more sites.
type componentChange struct {
	what  string
	c     Change
	sites []string
}

func (d FleetDiff) componentChanges() []componentChange {
	var out []componentChange
	index := map[string]int{}
	for _, what := range []string{"updated", "added", "removed"} {
		var cs []Change
		sites := map[string][]string{}
		for _, s := range d.Sites {
			l := map[string][]Change{"updated": s.Updated, "added": s.Added, "removed": s.Removed}[what]
			if what == "updated" && s.Core != nil {
				l = append([]Change{*s.Core}, l...)
			}
			for _, c := range l {
				k := strings.Join([]string{what, c.ComponentType, c.Slug, deref(c.EntryID), verText(c.Old), verText(c.New)}, "\x00")
				if sites[k] == nil {
					cs = append(cs, c)
				}
				sites[k] = append(sites[k], s.Site)
			}
		}
		slices.SortStableFunc(cs, func(x, y Change) int {
			return cmp.Or(cmp.Compare(changeRank(x.ComponentType), changeRank(y.ComponentType)), tf.NaturalCompare(x.Slug, y.Slug),
				tf.NaturalCompare(deref(x.EntryID), deref(y.EntryID)), strings.Compare(verText(x.Old), verText(y.Old)), strings.Compare(verText(x.New), verText(y.New)))
		})
		for _, c := range cs {
			k := strings.Join([]string{what, c.ComponentType, c.Slug, deref(c.EntryID), verText(c.Old), verText(c.New)}, "\x00")
			if _, seen := index[k]; !seen {
				index[k] = len(out)
				out = append(out, componentChange{what: what, c: c, sites: sites[k]})
			}
		}
	}
	return out
}

func (c componentChange) versions() (from, to string) {
	if c.what != "added" {
		from = verText(c.c.Old)
	}
	if c.what != "removed" {
		to = verText(c.c.New)
	}
	if c.c.Direction == "downgrade" {
		to += " (downgrade)"
	}
	return from, to
}

// siteList is a table cell: "12 sites: a, b, c and 9 more".
func siteList(names []string) string {
	if len(names) == 1 {
		return names[0]
	}
	return plural(len(names), "site", "sites") + ": " + someNames(names)
}

const newMeansNote = "New means new since the old scan: the site has changed, or the advisory data has."

func (o *textOut) fleetDiff(d FleetDiff) {
	if d.empty() {
		o.para(d.nothing(), "", "", plain)
		return
	}
	o.heading("FLEET CHANGES: " + d.period())
	o.para(d.headline(), "  ", "  ", plain)
	for _, n := range d.allNotices() {
		o.para(n, "  ! ", "    ", tf.Yellow)
	}
	for _, n := range d.knownNotices() {
		o.para(n, "  - ", "    ", plain)
	}
	blocks := func(title string, what ...string) {
		var fs []FleetFinding
		for _, c := range d.changes() {
			if slices.Contains(what, c.what) {
				fs = append(fs, c.FleetFinding)
			}
		}
		if len(fs) == 0 {
			return
		}
		sortFleetFindings(fs, tf.NaturalCompare)
		o.heading(fmt.Sprintf("%s (%s)", title, report.FormatInt(len(fs))))
		o.findingBlocks(fs)
	}
	blocks("NEW FINDINGS", "new")
	blocks("NOW KNOWN TO BE EXPLOITED", "now exploited", "suspended")
	other := d.grouped(func(what string) bool { return what != "new" && what != "now exploited" && what != "suspended" })
	if len(other) > 0 {
		o.heading("OTHER CHANGES OF FINDINGS")
		t := tfTable(2, col("CHANGE", 0, 0, false), col("SEVERITY", 0, 0, false), colK("COMPONENT", 36, 12), colK("ADVISORY", 36, 14), col("SITES", 0, 20, true))
		styles := map[string]tf.Style{"resolved": tf.Green, "accepted": tf.Cyan, "new, accepted": tf.Cyan}
		for _, c := range other {
			st, ok := styles[c.what]
			if !ok {
				st = tf.BoldYellow
			}
			t.Add(tf.S(c.whatText(), st), tf.S(c.severity(), report.SeverityStyle(c.Severity)), tf2(report.FindingLabel(c.Finding)), tf2(report.AdvisoryLabel(c.Finding)), tf2(siteList(c.sites)))
		}
		t.Render(&o.b, o.width, o.color)
	}
	if cs := d.componentChanges(); len(cs) > 0 {
		o.heading("COMPONENTS")
		t := tfTable(2, col("CHANGE", 0, 0, false), colK("COMPONENT", 50, 14), col("ENTRY", 50, 10, true), colK("FROM", 24, 7), colK("TO", 34, 7), col("SITES", 0, 20, true))
		t.Columns[2].OmitEmpty, t.Columns[3].OmitEmpty, t.Columns[4].OmitEmpty = true, true, true
		for _, c := range cs {
			from, to := c.versions()
			t.Add(tf.S(c.what, map[string]tf.Style{"updated": tf.Cyan, "added": tf.Green, "removed": tf.Magenta}[c.what]), tf2(changeLabel(c.c)), tf2(oddEntry(c.c)), tf2(from), tf2(to), tf2(siteList(c.sites)))
		}
		t.Render(&o.b, o.width, o.color)
	}
	if d.Totals.New > 0 {
		o.b.WriteString("\n")
		o.para(newMeansNote, "  ", "  ", dim)
	}
	o.attribution(d.Attribution)
}

func mdFleetDiff(b *strings.Builder, d FleetDiff) {
	p := func(f string, a ...any) { fmt.Fprintf(b, f, a...) }
	if d.empty() {
		p("%s\n", md(d.nothing()))
		return
	}
	p("## Changes across the fleet\n\nCompared scans from %s.\n\n%s\n\n", strings.Replace(d.period(), "->", "and", 1), md(d.headline()))
	notices := append(d.allNotices(), d.knownNotices()...)
	for _, n := range notices {
		p("- %s\n", md(n))
	}
	if len(notices) > 0 {
		p("\n")
	}
	section := func(title string, what ...string) {
		var fs []FleetFinding
		for _, c := range d.changes() {
			if slices.Contains(what, c.what) {
				fs = append(fs, c.FleetFinding)
			}
		}
		if len(fs) == 0 {
			return
		}
		sortFleetFindings(fs, tf.NaturalCompare)
		p("### %s\n\n", title)
		mdFindings(b, fs, []string{"Severity", "Known to be exploited", "Site", "Component", "Installed", "Fixed in", "Advisory", "Confidence", "Related", "Acceptance", "Title"},
			func(f FleetFinding) []string { return []string{md(acceptanceText(f.Finding))} })
	}
	section("New findings", "new")
	section("Now known to be exploited", "now exploited", "suspended")
	if other := d.grouped(func(what string) bool { return what != "new" && what != "now exploited" && what != "suspended" }); len(other) > 0 {
		p("### Other changes of findings\n\n")
		t := tf.MarkdownTable{Headers: []string{"Change", "Severity", "Component", "Advisory", "Sites"}}
		for _, c := range other {
			t.Add(tf.Capitalize(md(c.whatText())), tf.Capitalize(md(c.severity())), md(report.FindingLabel(c.Finding)), tf.MarkdownLink(report.AdvisoryLabel(c.Finding), c.Reference), md(siteList(c.sites)))
		}
		t.Render(b)
		p("\n")
	}
	if cs := d.componentChanges(); len(cs) > 0 {
		p("### Components\n\n")
		t := tf.MarkdownTable{Headers: []string{"Change", "Component", "Entry", "From", "To", "Sites"}, OmitEmpty: []bool{false, false, true, true, true}}
		for _, c := range cs {
			from, to := c.versions()
			t.Add(tf.Capitalize(c.what), md(changeLabel(c.c)), md(oddEntry(c.c)), md(from), md(to), md(siteList(c.sites)))
		}
		t.Render(b)
		p("\n")
	}
	if d.Totals.New > 0 {
		p("%s\n", newMeansNote)
	}
	mdAttribution(b, d.Attribution)
}

// fleetDiffCSV writes one row per change. A site without an answer has rows
// too, one per problem, so that the file never looks clear.
func fleetDiffCSV(d FleetDiff, row func(...string), once func([]string) string) {
	row("site", "change", "component_type", "slug", "entry_id", "old_version", "new_version", "direction", "severity", "previous_severity", "advisory_id", "cve", "title",
		"acceptance_expires", "acceptance_reason", "known_exploited", "exploited_cve", "exploited_date_added", "exploited_ransomware", "problem", "findings_not_compared", "attribution")
	state := func(site, change, problem string, n int) {
		cells := make([]string, 22)
		cells[0], cells[1], cells[19] = site, change, problem
		if n > 0 {
			cells[20] = strconv.Itoa(n)
		}
		row(cells...)
	}
	for _, s := range d.Sites {
		change := map[string]string{StateNotCompared: "site_not_compared", StateCompared: "site_partly_compared", StateNewSite: "site_new", StateNotScannedNow: "site_not_scanned_now"}[s.State]
		if len(s.Problems) == 0 && s.State != StateCompared {
			state(s.Site, change, "", 0)
		}
		for i, p := range s.Problems {
			state(s.Site, change, p, map[bool]int{true: s.NotCompared}[i == 0])
		}
	}
	for _, f := range d.NotLoaded {
		state("", "file_not_loaded", f, 0)
	}
	for _, s := range d.Sites {
		comp := func(kind string, cs []Change) {
			for _, c := range cs {
				cells := make([]string, 22)
				copy(cells, []string{s.Site, kind, c.ComponentType, c.Slug, optStr(c.EntryID), optStr(c.Old), optStr(c.New), c.Direction})
				row(cells...)
			}
		}
		if s.Core != nil {
			comp("updated", []Change{*s.Core})
		}
		comp("updated", s.Updated)
		comp("added", s.Added)
		comp("removed", s.Removed)
	}
	for _, c := range d.changes() {
		f := c.Finding
		_, expires, reason := acceptanceCells(f)
		cells := []string{c.Site, c.kind, f.ComponentType, f.Slug, optStr(f.EntryID), f.InstalledVersion, "", "", f.Severity, c.was, f.AdvisoryID, optStr(f.CVE), f.Title, expires, reason}
		row(append(append(cells, exploitedCells(c.inv, f)...), "", "", once(c.attributions()))...)
	}
}
