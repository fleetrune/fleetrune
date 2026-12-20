package fleet

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/fleetrune/fleetrune/internal/advisory"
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
	ProblemMissingSoftware      = "software_not_found"
	ProblemMissingAdvisories    = "findings_no_longer_in_data"
	ProblemMissedCore           = "core_findings_missing"
)

// problemTexts says for people what each problem means, in the order in which
// they are shown.
var problemTexts = []struct{ code, text string }{
	{ProblemMissingAdvisories, "Findings for unchanged versions are no longer in the advisory data"},
	{ProblemNotChecked, "Not checked for vulnerabilities now"},
	{ProblemOldNotChecked, "Not compared, because the old scan did not check for vulnerabilities"},
	{ProblemDuplicateLabel, "Not compared, because several inventories in one folder have this label"},
	{ProblemOldScanNewer, "Not compared, because the old scan is newer than the new one (check the order)"},
	{ProblemPartial, "Only partly checked now"},
	{ProblemMissedCore, "Scanned now with FleetRune 0.2.0 or earlier, or a build that does not say its version, which can miss vulnerabilities of a WordPress version such as 6.9 (scan again with a later one)"},
	{ProblemOnlyComposer, "Only Composer packages checked now, not core, plugins and themes"},
	{ProblemComposerUnchecked, "Composer packages listed but not checked now"},
	{ProblemComposerDropped, "Composer packages no longer checked"},
	{ProblemMissingSoftware, "composer.lock names plugins or themes that were not found, so not checked"},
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
	CoreFiles []CoreChange `json:"core_files"`
	Site      string       `json:"site"`
	State     string       `json:"state"`
	Problems  []string     `json:"problems"`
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
	DatasetStale  bool     `json:"dataset_stale"`
	DifferentData bool     `json:"different_advisory_data"`
	Core          *Change  `json:"core"`
	Added         []Change `json:"added"`
	Removed       []Change `json:"removed"`
	Updated       []Change `json:"updated"`
	Spellings     []Change `json:"spellings"`
	NotSeen       []Change `json:"not_seen_now"`
	NotKnown      []Change `json:"not_known_before"`

	New            []model.Finding `json:"findings_new"`
	Exploited      []model.Finding `json:"findings_now_exploited"`
	Suspended      []model.Finding `json:"acceptances_suspended"`
	Raised         []RaisedFinding `json:"severity_raised"`
	Expired        []model.Finding `json:"acceptances_expired"`
	Withdrawn      []model.Finding `json:"acceptances_withdrawn"`
	Accepted       []model.Finding `json:"findings_accepted"`
	SameCollection bool            `json:"same_collection"`
	NoLongerInData []model.Finding `json:"findings_no_longer_in_data"`
	Resolved       []model.Finding `json:"findings_resolved"`
	// Unconfirmed are the findings of the old scan that are gone only because
	// the new scan could not check the component, as in DiffResult. Unsure
	// counts them all; this list keeps only those that the filters let
	// through.
	Unconfirmed []model.Finding `json:"findings_unconfirmed"`
	// NotCompared is how many open findings of the new scan could not be
	// compared, so that they may be new.
	NotCompared int `json:"findings_not_compared"`
	// Unsure is how many findings of the old scan are gone only because the
	// new scan could not check the component. They are not resolved.
	Unsure int `json:"findings_not_checked_now"`
	// ExploitedUnsure: the old scan had no list of exploited vulnerabilities,
	// so that Exploited may hold what was exploited before.
	ExploitedUnsure bool `json:"exploited_not_compared"`

	unsure []model.Finding // those that Unsure counts
	// missing and missingNew are the same as PartialCause and PartialCauseNew
	// for ProblemMissingSoftware.
	missing, missingNew string
	before, after       *model.Inventory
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
	NoLongerInData   int `json:"findings_no_longer_in_data"`
	Resolved         int `json:"findings_resolved"`
	ComponentChanges int `json:"component_changes"`           // proven ones
	NotSeen          int `json:"components_not_seen_now"`     // may have been removed, or not
	NotKnown         int `json:"components_not_known_before"` // may have been added, or not
	NotComparedFound int `json:"findings_not_compared"`
	Unsure           int `json:"findings_not_checked_now"`
}

// FleetDiff compares two scans of many sites.
type FleetDiff struct {
	ActivationLists
	MinSeverity string          `json:"min_severity"` // as in FindingList
	NewOnly     bool            `json:"new_only"`
	Totals      FleetDiffTotals `json:"totals"`
	// LeftOut is how many new, raised, now exploited or no longer accepted
	// findings MinSeverity keeps out of Sites.
	LeftOut        int `json:"findings_left_out"`
	noticesLeftOut int
	// Given: see FindingList.
	Given string     `json:"-"`
	Sites []SiteDiff `json:"sites"`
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
		Added: []Change{}, Removed: []Change{}, Updated: []Change{}, Spellings: []Change{}, NotSeen: []Change{}, NotKnown: []Change{},
		New: []model.Finding{}, Exploited: []model.Finding{}, Suspended: []model.Finding{}, Raised: []RaisedFinding{},
		Expired: []model.Finding{}, Withdrawn: []model.Finding{}, Accepted: []model.Finding{}, NoLongerInData: []model.Finding{}, Resolved: []model.Finding{}, Unconfirmed: []model.Finding{}}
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
		if incompleteCore(inv) {
			return []string{ProblemNotChecked, ProblemPartial}
		}
		return []string{ProblemNotChecked}
	}
	var out []string
	if inv.Status == model.StatusPartial {
		out = append(out, ProblemPartial)
	}
	if inv.Advisories == nil {
		out = append(out, ProblemOnlyComposer)
	}
	if report.MissedCore(inv) != "" {
		out = append(out, ProblemMissedCore)
	}
	if ComposerUnchecked(inv) {
		out = append(out, ProblemComposerUnchecked)
	}
	if hasMissing(inv) {
		out = append(out, ProblemMissingSoftware)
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
	if hasMissing(inv) {
		d.missing = missingCause(inv, missingNames(inv))
	}
	d.DatasetStale = report.IsStale(inv) || inv.KnownExploited != nil && inv.KnownExploited.Stale
}

// newSite is a site without an old scan. All its findings count as new.
func newSite(name string, s Site, exploited bool) SiteDiff {
	d := emptySite(name, StateNewSite)
	d.stateOf(s.Inv, exploited)
	d.CoreFiles = coreChanges(name, nil, s.Inv.CoreChecksums)
	d.ProblemsNew, d.PartialCauseNew, d.missingNew = d.Problems, d.PartialCause, d.missing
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
		d.PartialCauseNew = report.GapCause(append(report.NewGaps(b, a), lostComponents(d)...))
	}
	for _, p := range d.Problems {
		known := false
		if !checked(b) && p != ProblemNotChecked && !(p == ProblemPartial && incompleteCore(b)) {
			// The old scan was named for having no result, and for nothing else.
			d.ProblemsNew = append(d.ProblemsNew, p)
			d.PartialCauseNew, d.missingNew = d.PartialCause, d.missing
			continue
		}
		switch p {
		case ProblemNotChecked:
			known = !checked(b)
		case ProblemPartial:
			known = d.PartialCauseNew == ""
		case ProblemOnlyComposer:
			known = b.Advisories == nil
		case ProblemMissedCore:
			known = report.MissedCore(b) != ""
		case ProblemComposerUnchecked:
			known = ComposerUnchecked(b)
		case ProblemMissingSoftware:
			known, d.missingNew = newMissing(b, a)
			known = !known
		case ProblemNoExploitedList:
			known = b.KnownExploited == nil
		}
		if !known {
			d.ProblemsNew = append(d.ProblemsNew, p)
		}
	}
}

func compareScans(name string, before, after Site, exploited bool) SiteDiff {
	b, a := before.Inv, after.Inv
	d := emptySite(name, StateCompared)
	d.stateOf(a, exploited || b.KnownExploited != nil)
	d.BeforeAt, d.before = &b.CollectedAt, b
	if composerDropped(b, a) {
		d.Problems = append(d.Problems, ProblemComposerDropped)
	}
	open, _ := report.SplitAccepted(a.Findings)
	if bt, ok := report.ParseTime(b.CollectedAt); ok {
		if at, ok := report.ParseTime(a.CollectedAt); ok && bt.After(at) {
			d.State, d.Problems, d.NotCompared = StateNotCompared, append([]string{ProblemOldScanNewer}, d.Problems...), len(open)
			return d
		}
	}
	x := Diff(before, after)
	d.CoreFiles = x.CoreFiles
	d.Spellings = x.Spellings
	d.Core, d.Added, d.Removed, d.Updated, d.NotSeen, d.NotKnown = x.Core, x.Added, x.Removed, x.Updated, x.NotSeen, x.NotKnown
	d.SameCollection = x.SameCollection
	switch {
	case !checked(a):
		d.State = StateNotCompared
		return d
	case !x.FindingsCompared || !checked(b) && !d.SameCollection:
		d.State, d.Problems, d.NotCompared = StateNotCompared, append([]string{ProblemOldNotChecked}, d.Problems...), len(open)
		return d
	}
	// More is checked now than before: worth a word only when something open was
	// found that way.
	packages := 0
	if !d.SameCollection {
		for _, f := range open {
			if f.ComponentType == TypeComposer && b.ComposerAdvisories == nil {
				packages++
			} else if f.ComponentType != TypeComposer && b.Advisories == nil {
				d.NotCompared++
			}
		}
	}
	if d.NotCompared > 0 {
		d.Problems = append(d.Problems, ProblemWordPressNotCompared)
	}
	if packages > 0 {
		d.NotCompared += packages
		d.Problems = append(d.Problems, ProblemComposerNotCompared)
	}
	d.DifferentData = differentData(b.Advisories, a.Advisories) || differentData(b.ComposerAdvisories, a.ComposerAdvisories)
	if !d.SameCollection && len(x.NoLongerInData) > 0 {
		d.Problems = append(d.Problems, ProblemMissingAdvisories)
	}
	d.New, d.Exploited, d.Suspended, d.Raised = x.New, x.Exploited, x.Suspended, x.raised
	d.Expired, d.Withdrawn, d.Accepted = x.Expired, x.Withdrawn, x.Accepted
	d.Resolved, d.NoLongerInData = x.Resolved, x.NoLongerInData
	d.Unsure = len(x.Unconfirmed)
	d.unsure = x.Unconfirmed
	d.Unconfirmed = append([]model.Finding{}, x.Unconfirmed...)
	d.ExploitedUnsure = b.KnownExploited == nil && len(d.Exploited)+len(d.Suspended) > 0
	return d
}

// composerDropped reports whether the old scan checked the Composer packages and
// the new one did not try to. That makes no scan partial, and nothing else says
// it: not that packages are listed but not checked, and not that composer.lock is
// there but could not be read.
func composerDropped(b, a *model.Inventory) bool {
	if b.ComposerAdvisories == nil || ComposerUnchecked(a) || noLockfile(b) && noLockfile(a) {
		return false
	}
	unread := a.Composer == nil && listGap(a, model.CheckComposer) == ""
	return unread && b.Composer != nil || checked(a) && a.ComposerAdvisories == nil
}

// checkedNow reports whether a scan without the finding f can be taken as an
// answer: the component has a version that was compared, or a complete list
// does not have the component any more. The second result says whether the
// version that had the finding is still installed.
func checkedNow(before, inv *model.Inventory, f model.Finding, kind string) (known, unchanged bool) {
	meta := inv.Advisories
	if f.ComponentType == TypeComposer {
		meta = inv.ComposerAdvisories
	}
	switch {
	case meta == nil || !checked(inv):
		return false, false
	case len(inv.Findings) >= policy.MaxFindings: // the rest was cut off
		return false, false
	case slices.ContainsFunc(meta.Undetermined, func(u model.ComponentRef) bool {
		return u.ComponentType == f.ComponentType && strings.EqualFold(u.Slug, f.Slug) &&
			(f.EntryID == nil || !meansTwin(inv, f.Slug, *f.EntryID, kind)) && !wasUnsure(before, inv, u, f)
	}):
		return false, false
	}
	switch f.ComponentType {
	case model.ComponentCore:
		v := inv.WordPress.Version
		return v != nil, v != nil && sameRelease(model.ComponentCore, *v, f.InstalledVersion)
	case model.ComponentPlugin:
		for _, p := range inv.Plugins {
			if p.Slug == f.Slug && (f.EntryID == nil || p.EntryID == *f.EntryID) && (kind == "" || p.Kind == kind) {
				return p.Version != nil, p.Version != nil && sameRelease(f.ComponentType, *p.Version, f.InstalledVersion)
			}
		}
	case model.ComponentTheme:
		for _, t := range inv.Themes {
			if t.Slug == f.Slug {
				return t.Version != nil, t.Version != nil && sameRelease(f.ComponentType, *t.Version, f.InstalledVersion)
			}
		}
	case TypeComposer:
		for _, p := range inv.Composer {
			if strings.EqualFold(p.Name, f.Slug) {
				known = true
				if sameRelease(TypeComposer, p.Version, f.InstalledVersion) {
					return true, true
				}
			}
		}
	}
	return known || listComplete(inv, f.ComponentType), false
}

// sameRelease is true for one release, however it is written: a site whose
// version changed only in spelling still has the version with the finding.
// Identical strings are one release even outside the grammar.
func sameRelease(typ, a, b string) bool {
	return a == b || advisory.SameRelease(typ, a, b)
}

// wasUnsure reports whether u, a package that could not be compared, was there
// before just as it is now, in another version than that of f. Then it is not
// what became of the version that had f. The proof needs both lists: the old one
// has each entry of that version, in the same group.
func wasUnsure(before, now *model.Inventory, u model.ComponentRef, f model.Finding) bool {
	if u.InstalledVersion == nil || *u.InstalledVersion == f.InstalledVersion ||
		!checked(before) || before.ComposerAdvisories == nil || !listComplete(before, TypeComposer) || !listComplete(now, TypeComposer) ||
		!slices.ContainsFunc(before.ComposerAdvisories.Undetermined, func(o model.ComponentRef) bool {
			return strings.EqualFold(o.Slug, u.Slug) && deref(o.InstalledVersion) == *u.InstalledVersion
		}) {
		return false
	}
	found := false
	for _, p := range now.Composer {
		if !strings.EqualFold(p.Name, u.Slug) || p.Version != *u.InstalledVersion {
			continue
		}
		if !slices.ContainsFunc(before.Composer, func(o model.ComposerPackage) bool {
			return strings.EqualFold(o.Name, p.Name) && o.Version == p.Version && o.Group == p.Group
		}) {
			return false
		}
		found = true
	}
	return found
}

func newFleetDiff(sites []SiteDiff, notLoaded []string) FleetDiff {
	d := FleetDiff{MinSeverity: model.SeverityUnknown, Sites: sites, NotLoaded: append([]string{}, notLoaded...)}
	if d.Sites == nil {
		d.Sites = []SiteDiff{}
	}
	t := &d.Totals
	for i := range d.Sites {
		s := &d.Sites[i]
		d.ActivationLists.add(s.Site, s.after)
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
		t.NoLongerInData += len(s.NoLongerInData)
		t.ComponentChanges += len(s.Added) + len(s.Removed) + len(s.Updated)
		t.NotSeen += len(s.NotSeen)
		t.NotKnown += len(s.NotKnown)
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
				case attention && f.Accepted == nil && report.IsInformational(f):
					d.noticesLeftOut++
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
		keep(&s.NoLongerInData, false)
		keep(&s.Unconfirmed, false)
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
			s.CoreFiles = slices.DeleteFunc(slices.Clone(s.CoreFiles), func(c CoreChange) bool { return c.Change == "resolved" })
			s.Core = nil
			for _, k := range componentKinds {
				*k.of(s) = []Change{}
			}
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
	entry      string // the main file, when other main files share the slug
	inv        *model.Inventory
	FleetFinding
}

func (c siteChange) attributions() []string { return attributions(c.inv, c.Finding) }

// changes lists the changes of findings, those that need attention first.
func (d FleetDiff) changes() []siteChange {
	var out []siteChange
	for _, s := range d.Sites {
		shared := sharedSlugs(s.before, s.after)
		var to func(model.Finding) target // of the new scan; resolved findings need none
		updateOf := func(f model.Finding) target {
			if to == nil {
				to = updatesOf(s.after)
			}
			return to(f)
		}
		add := func(what, kind string, inv *model.Inventory, fs []model.Finding) {
			for _, f := range fs {
				c := siteChange{what: what, kind: kind, inv: inv, entry: sharedEntry(f.ComponentType, f.Slug, f.EntryID, shared), FleetFinding: FleetFinding{Site: s.Site, Finding: f}}
				if inv == s.after {
					c.target = updateOf(f)
				}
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
			out = append(out, siteChange{what: "raised", kind: "severity_raised", was: r.Previous, inv: s.after,
				entry: sharedEntry(r.ComponentType, r.Slug, r.EntryID, shared), FleetFinding: FleetFinding{Site: s.Site, Finding: r.Finding, target: updateOf(r.Finding)}})
		}
		add("expired", "acceptance_expired", s.after, s.Expired)
		add("withdrawn", "acceptance_withdrawn", s.after, s.Withdrawn)
		add("accepted", "finding_accepted", s.after, s.Accepted)
		add("resolved", "finding_resolved", s.before, s.Resolved)
		add(noLongerInData, findingNoLongerInData, s.before, s.NoLongerInData)
		add("not checked now", "finding_unconfirmed", s.before, s.Unconfirmed)
	}
	rank := map[string]int{}
	for i, k := range []string{"new", "now exploited", "suspended", "raised", "expired", "withdrawn", "new, accepted", "accepted", "resolved", noLongerInData, "not checked now"} {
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
					names, causes = append(names, s.Site), append(causes, s.cause(p.code, known))
				}
			}
			if len(names) == 0 {
				continue
			}
			lines := []SitesWithProblem{{text, names, known}}
			if p.code == ProblemPartial || p.code == ProblemMissingSoftware {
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

// cause says what a problem is about: all of it, or only what is new.
func (d *SiteDiff) cause(problem string, all bool) string {
	switch {
	case problem == ProblemMissingSoftware && all:
		return d.missing
	case problem == ProblemMissingSoftware:
		return d.missingNew
	case all:
		return d.PartialCause
	}
	return d.PartialCauseNew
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

// collectionNote names just the sites compared without a new scan.
func (d FleetDiff) collectionNote() string {
	var names []string
	for _, s := range d.Sites {
		if s.SameCollection {
			names = append(names, s.Site)
		}
	}
	if len(names) == 0 {
		return ""
	}
	if len(names) == len(d.Sites) {
		return "Both reports for each site use the same collection. Nothing changed on the sites in this comparison. No site was read again."
	}
	return "Both reports use the same collection for " + someNames(names) + ". The comparison shows no site changes for these sites."
}

// datasetNote also belongs on a comparison without any changes.
func (d FleetDiff) datasetNote() string {
	var names []string
	for _, s := range d.Sites {
		if s.DifferentData {
			names = append(names, s.Site)
		}
	}
	if len(names) == 0 {
		return ""
	}
	return "The two reports used different advisory data on " + someNames(names) + ". Some changes in findings may come from the data."
}

// empty reports whether there is nothing to tell but that nothing happened.
func (d FleetDiff) empty() bool {
	return len(d.coreFiles()) == 0 && len(d.allNotices()) == 0 && (d.NewOnly || len(d.stillIncomplete()) == 0) && len(d.changes()) == 0 && len(d.componentChanges()) == 0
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
	out = append(out, d.unreadNotices()...)
	var stale, unsure []string
	for _, s := range d.Sites {
		if s.DatasetStale {
			stale = append(stale, s.Site)
		}
		if s.ExploitedUnsure {
			unsure = append(unsure, s.Site)
		}
	}
	out = append(out, d.oldProgramNotices()...)
	if len(unsure) > 0 {
		out = append(out, "Scanned before without --exploited, so what is shown as now exploited may have been so then: "+someNames(unsure)+".")
	}
	if len(stale) > 0 {
		out = append(out, "Checked now with data that is too old or has a date in the future, so recent vulnerabilities can be missing: "+someNames(stale)+".")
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
		out = append(out, n+" left out because of --min-severity="+given(d.MinSeverity, d.Given))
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

// comparedText distinguishes vulnerability coverage from a core comparison,
// which can run without any advisory data.
func (d FleetDiff) comparedText() string {
	s := plural(d.Totals.Compared, "site", "sites") + " compared"
	n := 0
	for _, site := range d.Sites {
		if site.after != nil && site.after.CoreChecksums != nil {
			n++
		}
	}
	if n > 0 {
		return "Core files checked on " + plural(n, "site", "sites") + ", " + s + " for vulnerabilities"
	}
	return s
}

// nothing is the one line of a diff without anything to report.
func (d FleetDiff) nothing() string {
	what := "No changes"
	if d.NewOnly {
		what = "Nothing new"
	}
	what += d.scope()
	if d.MinSeverity != MinExploited && strings.Contains(d.Given, MinExploited) {
		what += ", or known to be exploited"
	}
	s := what + " (" + d.comparedText()
	if d.LeftOut > 0 {
		s += "; " + plural(d.LeftOut, "other finding", "other findings") + " left out by --min-severity"
	}
	if d.noticesLeftOut > 0 {
		s += "; " + plural(d.noticesLeftOut, "informational notice", "informational notices") + " left out"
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
	affected := map[string]bool{}
	for _, x := range d.changes() {
		n[x.what]++
		if x.what == "new" {
			c.Add(x.Severity)
			if !report.IsInformational(x.Finding) {
				affected[x.Site] = true
			}
		}
	}
	rated := n["new"] - c.Unknown
	s := plural(rated, "new finding", "new findings")
	if rated > 0 {
		s += " on " + plural(len(affected), "site", "sites") + " (" + c.Breakdown() + ")"
	}
	if c.Unknown > 0 {
		s += ", plus " + plural(c.Unknown, "informational notice", "informational notices")
	}
	for _, x := range []struct {
		n    int
		text string
	}{{n["now exploited"] + n["suspended"], "now known to be exploited"}, {n["raised"], "with a higher severity"},
		{n["expired"] + n["withdrawn"], "no longer accepted"}, {n["accepted"] + n["new, accepted"], "now accepted"}, {n["resolved"], "resolved"}, {n[noLongerInData], noLongerInData}} {
		if x.n > 0 {
			parts = append(parts, report.FormatInt(x.n)+" "+x.text)
		}
	}
	s = d.comparedText() + ". " + strings.Join(append([]string{s}, parts...), ", ")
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
	if d.noticesLeftOut > 0 {
		s += " " + plural(d.noticesLeftOut, "informational notice is", "informational notices are") + " left out."
	}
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
	return span(old) + " -> " + span(now) + " (UTC)"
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
		k := strings.Join([]string{c.what, c.was, c.Severity, c.ComponentType, c.Slug, c.entry, c.AdvisoryID, acceptanceText(c.Finding), exploitedShort(c.Finding)}, "\x00")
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

// label names the component, and the main file when other main files share
// its slug.
func (c groupedChange) label() string {
	if c.entry != "" {
		return report.FindingLabel(c.Finding) + " (" + c.entry + ")"
	}
	return report.FindingLabel(c.Finding)
}

func (c groupedChange) severity() string {
	if c.was != "" {
		return report.SeverityLabel(c.was) + " -> " + report.SeverityLabel(c.Severity)
	}
	return report.SeverityLabel(c.Severity)
}

func (c groupedChange) whatText() string {
	if a := acceptanceText(c.Finding); a != "" && c.what != "resolved" && c.what != noLongerInData && a != c.what {
		return c.what + " (" + a + ")"
	}
	return c.what
}

// componentChange is the same change of a component on one or more sites.
type componentChange struct {
	kind     componentKind
	old, new Spellings
	c        Change
	sites    []string
	entry    string // as oddEntry, on one of the sites
}

func (d FleetDiff) componentChanges() []componentChange {
	var out []componentChange
	for _, kind := range componentKinds {
		type key struct {
			typ, slug, entry string
			old, new         advisory.VersionKey
		}
		groups := map[key]*componentChange{}
		var cs []*componentChange
		for i := range d.Sites {
			site := &d.Sites[i]
			shared := sharedSlugs(site.before, site.after)
			for _, c := range site.rows(kind) {
				k := key{c.ComponentType, c.Slug, deref(c.EntryID), advisory.Key(c.ComponentType, deref(c.Old)), advisory.Key(c.ComponentType, deref(c.New))}
				g := groups[k]
				if g == nil {
					g = &componentChange{kind: kind, c: c, old: Spellings{}, new: Spellings{}}
					groups[k] = g
					cs = append(cs, g)
				}
				if e := oddEntry(c, shared); e != "" {
					g.entry = e
				}
				g.old.Add(verText(c.Old), site.Site)
				g.new.Add(verText(c.New), site.Site)
				// Two plugins of one name can have the same change.
				if n := len(g.sites); n == 0 || g.sites[n-1] != site.Site {
					g.sites = append(g.sites, site.Site)
				}
			}
		}
		slices.SortStableFunc(cs, func(a, b *componentChange) int {
			x, y := a.c, b.c
			if c := cmp.Or(cmp.Compare(changeRank(x.ComponentType), changeRank(y.ComponentType)), tf.NaturalCompare(x.Slug, y.Slug),
				tf.NaturalCompare(deref(x.EntryID), deref(y.EntryID))); c != 0 {
				return c
			}
			return cmp.Or(VersionOrder(x.ComponentType, deref(x.Old), deref(y.Old)), VersionOrder(x.ComponentType, deref(x.New), deref(y.New)))
		})
		for _, c := range cs {
			out = append(out, *c)
		}
	}
	return out
}

// unseenNote explains the rows of components that one list could not show.
func unseenNote(cs []componentChange) string {
	if slices.ContainsFunc(cs, func(c componentChange) bool {
		return c.kind.kind == "not_seen_now" || c.kind.kind == "not_known_before"
	}) {
		return unseenMeansNote
	}
	return ""
}

func (c componentChange) versions() (from, to string) {
	if c.kind.from {
		from = c.old.Text(c.c.ComponentType)
	}
	if c.kind.to {
		to = c.new.Text(c.c.ComponentType)
	}
	if c.c.Direction == "downgrade" || c.c.NotComparable {
		to += " (" + c.c.direction() + ")"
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

func (d FleetDiff) findingNames() map[string]report.ComponentNames {
	names := make(map[string]report.ComponentNames)
	for _, s := range d.Sites {
		if s.after != nil && len(s.after.Findings) > 0 {
			names[s.Site] = report.NamesIn(s.after)
		}
	}
	return names
}

func (o *textOut) fleetDiff(d FleetDiff) {
	if note := d.collectionNote(); note != "" {
		o.para(note, "", "", plain)
	}
	empty := d.empty()
	if empty {
		o.para(d.nothing(), "", "", plain)
	} else {
		o.heading("FLEET CHANGES: " + d.period())
		o.para(d.headline(), "  ", "  ", plain)
	}
	if note := d.datasetNote(); note != "" {
		o.para(note, "  ! ", "    ", tf.Yellow)
	}
	if empty {
		return
	}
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
		o.findingBlocks(fs, d.findingNames())
	}
	o.coreFiles(d.coreFiles())
	blocks("NEW FINDINGS", "new")
	blocks("NOW KNOWN TO BE EXPLOITED", "now exploited", "suspended")
	other := d.grouped(func(what string) bool { return what != "new" && what != "now exploited" && what != "suspended" })
	if len(other) > 0 {
		o.heading("OTHER CHANGES OF FINDINGS")
		table := findingTable()
		styles := map[string]tf.Style{"resolved": tf.Green, "accepted": tf.Cyan, "new, accepted": tf.Cyan}
		for _, c := range other {
			st, ok := styles[c.what]
			if !ok {
				st = tf.BoldYellow
			}
			table.add([]tf.Cell{tf.S(c.whatText(), st), tf.S(c.severity(), report.SeverityStyle(c.Severity)), tf2(c.label()), tf2(report.AdvisoryLabel(c.Finding))},
				tf2("on "+siteList(c.sites)))
		}
		table.render(o)
	}
	if cs := d.componentChanges(); len(cs) > 0 {
		o.heading("COMPONENTS")
		table := componentTable("SITES")
		for _, c := range cs {
			from, to := c.versions()
			table.add([]tf.Cell{tf.S(c.kind.what, c.kind.style), tf2(changeLabel(c.c)), tf2(c.entry), tf2(from), tf2(to), tf2(siteList(c.sites))})
		}
		table.render(o)
		if n := unseenNote(cs); n != "" {
			o.b.WriteString("\n")
			o.para(n, "  ", "  ", dim)
		}
	}
	if d.Totals.New > 0 {
		o.b.WriteString("\n")
		o.para(d.newMeans(), "  ", "  ", dim)
	}
}

func mdFleetDiff(b *strings.Builder, d FleetDiff) {
	p := func(f string, a ...any) { fmt.Fprintf(b, f, a...) }
	if data := d.datasetNote(); data != "" {
		p("%s\n\n", md(data))
	}
	note := d.collectionNote()
	if note != "" {
		p("%s\n\n", md(note))
	}
	if d.empty() {
		p("%s\n", md(d.nothing()))
		return
	}
	p("## Changes across the fleet\n\n")
	if note == "" {
		p("Compared scans from %s.\n\n", strings.Replace(d.period(), "->", "and", 1))
	} else {
		p("Collection dates before and after: %s.\n\n", strings.Replace(d.period(), "->", "and", 1))
	}
	p("%s\n\n", md(d.headline()))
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
		mdFindings(b, d.findingNames(), fs, []string{"Severity", "Known to be exploited", "Site", "Component", "Installed", "Fixed in", "Update to", "Advisory", "Confidence", "Related", "Acceptance", "Title"},
			func(f FleetFinding) []string { return []string{md(acceptanceText(f.Finding))} })
	}
	mdCoreFiles(b, d.coreFiles())
	section("New findings", "new")
	section("Now known to be exploited", "now exploited", "suspended")
	if other := d.grouped(func(what string) bool { return what != "new" && what != "now exploited" && what != "suspended" }); len(other) > 0 {
		p("### Other changes of findings\n\n")
		t := tf.MarkdownTable{Headers: []string{"Change", "Severity", "Component", "Advisory", "Sites"}}
		for _, c := range other {
			t.Add(tf.Capitalize(md(c.whatText())), tf.Capitalize(md(c.severity())), mdFindingLabel(c.Finding, c.entry), tf.MarkdownLink(report.AdvisoryLabel(c.Finding), c.Reference), md(siteList(c.sites)))
		}
		t.Render(b)
		p("\n")
	}
	if cs := d.componentChanges(); len(cs) > 0 {
		p("### Components\n\n")
		t := tf.MarkdownTable{Headers: []string{"Change", "Component", "Entry", "From", "To", "Sites"}, OmitEmpty: []bool{false, false, true, true, true}}
		for _, c := range cs {
			from, to := c.versions()
			t.Add(tf.Capitalize(c.kind.what), md(mdChangeLabel(c.c)), md(c.entry), md(from), md(to), md(siteList(c.sites)))
		}
		t.Render(b)
		p("\n")
		if n := unseenNote(cs); n != "" {
			p("%s\n\n", n)
		}
	}
	if d.Totals.New > 0 {
		p("%s\n", d.newMeans())
	}
}

// fleetDiffCSV writes one row per change. A site without an answer has rows
// too, one per problem, so that the file never looks clear.
func fleetDiffCSV(d FleetDiff, row func(...string), once func([]string) string) {
	row("site", "change", "component_type", "slug", "entry_id", "old_version", "new_version", "direction", "severity", "previous_severity", "advisory_id", "cve", "title",
		"acceptance_expires", "acceptance_reason", "known_exploited", "exploited_cve", "exploited_date_added", "exploited_ransomware", "problem", "findings_not_compared", "update_to", "severity_source", "accept_exploited", "attribution")
	coreCSV(d.coreFiles(), 25, 1, row)
	state := func(site, change, problem string, n int) {
		cells := make([]string, 25)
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
	for i := range d.Sites {
		s := &d.Sites[i]
		comp := func(kind string, cs []Change) {
			for _, c := range cs {
				cells := make([]string, 25)
				copy(cells, []string{s.Site, kind, c.ComponentType, c.Slug, optStr(c.EntryID), optStr(c.Old), optStr(c.New), c.direction()})
				row(cells...)
			}
		}
		if s.Core != nil {
			comp("updated", []Change{*s.Core})
		}
		for _, k := range componentKinds {
			comp(k.kind, *k.of(s))
		}
	}
	for _, c := range d.changes() {
		f := c.Finding
		_, expires, reason := acceptanceCells(f)
		cells := []string{c.Site, c.kind, f.ComponentType, f.Slug, optStr(f.EntryID), f.InstalledVersion, "", "", f.Severity, c.was, f.AdvisoryID, optStr(f.CVE), f.Title, expires, reason}
		cells = append(append(cells, exploitedCells(c.inv, f)...), "", "")
		row(append(append(cells, cells11(f)...), once(c.attributions()))...)
	}
}
