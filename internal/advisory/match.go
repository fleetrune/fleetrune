package advisory

import (
	"errors"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/fleetrune/fleetrune/internal/clock"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

// MaxUncheckedVersions bounds the total ranges, single versions and fixes
// to check by hand per dataset.
const MaxUncheckedVersions = maxKeptRanges

// Options configures Match.
type Options struct {
	WordPressSources    []string                 // rematch: expected source at each WordPress path
	WordPressOrder      []int                    // rematch: selected path indexes in saved order, nil for all
	ComposerLast        bool                     // on rematch, the last path came from --composer-advisories
	ComposerUnversioned []string                 // branch packages reviewed for this scan
	Now                 time.Time                // zero = clock.Now()
	Ages                map[string]time.Duration // per-source overrides for MaxAge
	MaxAge              time.Duration            // 0 = policy.DefaultMaxAdvisoryAge
	// Deadline, when set, bounds matching by the real clock (the scan's
	// deadline). Past it, matching stops and the advisories check fails
	// closed with reason deadline_exceeded: no findings are reported rather
	// than an incomplete list that would read as "the rest is fine".
	Deadline time.Time
	// MaxComparisons bounds the version comparisons of one match; 0 means
	// policy.MaxMatchComparisons, and larger values are lowered to it. Past
	// it the check fails closed with reason limit_reached.
	MaxComparisons int
	// Updates, when set, receives the versions to update to: for the action
	// table of the text and Markdown reports, and for SetUpdates.
	Updates *[]UpdateTarget
	// PluginCoverage keeps installed slugs without a WordPress record.
	PluginCoverage bool
}

// errStop ends a read early when the deadline or the work limit is hit.
var errStop = errors.New("advisory: matching stopped")

// installed is one inventory component that records can match.
type installed struct {
	ref        model.ComponentRef
	group      *string // Composer packages only
	version    string
	key        VersionKey // for comparison only
	confidence string
}

type compKey struct{ typ, slug string }

// ErrSameCoverage means a second Composer file or a repeated WordPress source.
var ErrSameCoverage = errors.New("give each WordPress dataset a different source and use at most one Composer dataset")

// ErrTooManyDatasets is the limit on distinct WordPress files per site.
var ErrTooManyDatasets = errors.New("give at most eight WordPress datasets")

// ErrSourceChanged prevents a replacement file from changing site selection.
var ErrSourceChanged = errors.New("WordPress dataset source changed during rematch")

// ErrWrongCoverage means a rematch option named the other kind of dataset.
var ErrWrongCoverage = errors.New("advisory: wrong coverage for this option")

// Sources checks the headers both before scanning and as the files are read.
// Source names identify WordPress datasets in findings, including merged ones.
type Sources struct {
	wordpress map[string]bool
	Composer  bool
}

func (s *Sources) Add(h Header) error {
	if h.Covers == model.CoversComposer {
		if s.Composer {
			return ErrSameCoverage
		}
		s.Composer = true
		return nil
	}
	if s.wordpress == nil {
		s.wordpress = map[string]bool{}
	}
	if s.wordpress[h.Source] {
		return ErrSameCoverage
	}
	if len(s.wordpress) >= policy.MaxWordPressDatasets {
		return ErrTooManyDatasets
	}
	s.wordpress[h.Source] = true
	return nil
}

// Match streams the datasets at paths and matches them against inv.
//
// On success it sets inv.Findings (non-nil) and, for each dataset given,
// inv.Advisories, inv.AdditionalAdvisories or inv.ComposerAdvisories, and returns the "advisories"
// check. A non-nil error is a *FileError: a dataset was unreadable, invalid
// or over limits; inv is then left unchanged and the returned check is
// "failed", for callers that report it.
//
// With a Composer dataset, inv becomes a schema 1.1 inventory, and reports of
// one vulnerability in software that is both a Composer package and a plugin
// or theme become one finding (see mergeReports).
//
// Check status:
//   - ok: datasets current and every part of the inventory could be compared.
//   - partial/undetermined: some component could not be compared. That is an
//     installed component with records whose version is unknown or outside
//     the grammar, or whose record is incomplete; a missing or uncomparable
//     core version (always listed in Undetermined, records or not); or a part
//     of the inventory that a dataset covers not being available (inv.Plugins
//     or inv.Themes nil, composer.lock not read), which leaves nothing to
//     list.
//   - partial/no_dataset: only a Composer dataset was given, so core, plugins
//     and themes were not compared with anything.
//   - partial/limit_reached: more than policy.MaxFindings findings; the first
//     MaxFindings in output order are kept.
//   - stale/stale_dataset: fetched_at or feed_updated_at of a dataset is older
//     than MaxAge and nothing else applies. Findings are still produced. A
//     feed whose newest record is months old is stale however recently the
//     file was copied.
//   - failed/deadline_exceeded or failed/limit_reached: matching ran past
//     opts.Deadline or opts.MaxComparisons. The advisories objects and
//     inv.Findings stay nil (fail closed) and the error is nil: the datasets
//     were fine.
//
// partial wins over stale: incompleteness must make the inventory partial
// (the status rule in docs/reference/inventory-schema.md ignores stale checks).
// When more than one condition applies the reason is "multiple"; staleness
// stays visible in the advisories objects.
func Match(paths []string, inv *model.Inventory, opts Options) (model.Check, error) {
	return match(paths, inv, opts, Limits{})
}

// FileError is an error in one of the datasets given to Match.
type FileError struct {
	Index int // in paths
	Err   error
}

func (e *FileError) Error() string { return e.Err.Error() }
func (e *FileError) Unwrap() error { return e.Err }

// ReadHeader reads only the header of the dataset at path.
func ReadHeader(path string) (Header, error) {
	var hdr Header
	_, err := ReadFile(path, Limits{}, func(h Header) error { hdr = h; return errStop }, nil)
	if errors.Is(err, errStop) {
		err = nil
	}
	return hdr, err
}

func match(paths []string, inv *model.Inventory, opts Options, lim Limits) (model.Check, error) {
	if inv == nil || len(paths) == 0 {
		return failedCheck(model.ReasonMalformed), errors.New("advisory: no inventory or no dataset")
	}
	now := opts.Now
	if now.IsZero() {
		now = clock.Now()
	}
	maxAge := opts.MaxAge
	if maxAge <= 0 {
		maxAge = policy.DefaultMaxAdvisoryAge
	}

	budget := opts.MaxComparisons
	if budget <= 0 || budget > policy.MaxMatchComparisons {
		budget = policy.MaxMatchComparisons
	}
	index := buildIndex(inv)
	var missing map[compKey]bool
	inv.PluginCoverage = nil
	if opts.PluginCoverage {
		missing = make(map[compKey]bool)
		for _, p := range inv.Plugins {
			missing[compKey{model.ComponentPlugin, p.Slug}] = true
		}
		for _, t := range inv.Themes {
			missing[compKey{model.ComponentTheme, t.Slug}] = true
		}
	}
	reviewed, _ := BranchReviews(opts.ComposerUnversioned)
	day := now.UTC().Format(time.DateOnly)
	var stale, limited, incomplete bool
	var findings, composerFindings []model.Finding
	var known *knownRecords
	if opts.Updates != nil {
		known = newKnownRecords()
	}
	var sources Sources
	var wp, packages *model.AdvisoryMeta
	var extra []model.AdvisoryMeta
	var wpDetails, wpVersions int
	// Validate unused files too, without counting their records towards
	// findings, updates, coverage or the comparison budget.
	order := slices.Clone(opts.WordPressOrder)
	for i := range paths {
		if !slices.Contains(order, i) {
			order = append(order, i)
		}
	}
	for pos, i := range order {
		skip := opts.WordPressOrder != nil && pos >= len(opts.WordPressOrder) && i < len(opts.WordPressSources)
		m := &matcher{index: index, missing: missing, lastRecord: map[unknownKey]int{}, undetermined: map[unknownKey]model.ComponentRef{}, deadline: opts.Deadline, budget: budget, known: known}
		var hdr Header
		record := m.record
		if skip {
			record = func(*model.AdvisoryRecord) error { return m.checkClock() }
		}
		n, err := ReadFile(paths[i], lim, func(h Header) error {
			hdr = h
			if inv.Rematched && (opts.ComposerLast && i == len(paths)-1) != (h.Covers == model.CoversComposer) {
				return ErrWrongCoverage
			}
			if i < len(opts.WordPressSources) && opts.WordPressSources[i] != h.Source {
				return ErrSourceChanged
			}
			m.source = h.Source
			if h.Covers == model.CoversWordPress {
				m.details, m.versions = wpDetails, wpVersions
			}
			return sources.Add(h)
		}, record)
		if errors.Is(err, errStop) {
			// Fail closed: a partial list of findings would read as "the rest
			// is not affected".
			inv.Advisories, inv.AdditionalAdvisories, inv.ComposerAdvisories, inv.Findings = nil, nil, nil, nil
			return failedCheck(m.stopReason), nil
		}
		if err != nil {
			reason := model.ReasonMalformed
			switch {
			case errors.Is(err, ErrDatasetUnreadable):
				reason = model.ReasonUnreadable
			case errors.Is(err, ErrDatasetTooLarge):
				reason = model.ReasonLimitReached
			}
			return failedCheck(reason), &FileError{Index: i, Err: err}
		}
		if skip {
			continue
		}
		budget = m.budget
		if inv.Rematched && hdr.Covers == model.CoversComposer && len(inv.Composer) == 0 {
			// Validate the whole supplied file even when there is no
			// package to check. Leave composer_advisories null.
			continue
		}
		if hdr.Covers == model.CoversWordPress && !inv.WordPress.Component {
			// An unknown core version is undetermined whether or not the
			// dataset has core records: core is always installed, so "no
			// finding" would read as "core not affected".
			if v := inv.WordPress.Version; v == nil || !ValidVersion(*v) {
				core := model.ComponentRef{ComponentType: model.ComponentCore, Slug: "wordpress"}
				k := unknownKey{refKey: keyOf(core)}
				if _, exists := m.undetermined[k]; !exists {
					m.undetermined[k] = core
				}
			}
			incomplete = incomplete || inv.Plugins == nil || inv.Themes == nil
		} else if hdr.Covers == model.CoversComposer {
			incomplete = incomplete || composerUnread(inv)
		}

		fs, more := m.result()
		if hdr.Covers == model.CoversWordPress {
			wpDetails, wpVersions = m.details, m.versions
			if wp != nil {
				fs = mergeWordPress(findings, fs)
			}
			findings = append(findings, fs...)
			// A later WordPress dataset can add reports, but it never
			// changes the sort key of a finding already kept.
			if len(findings) > policy.MaxFindings {
				sort.SliceStable(findings, func(i, j int) bool { return findingLess(&findings[i], &findings[j]) })
				clear(findings[policy.MaxFindings:])
				findings = findings[:policy.MaxFindings]
				limited = true
			}
		} else {
			composerFindings = fs
		}
		limited = limited || more
		undetermined := make([]model.ComponentRef, 0, len(m.undetermined))
		for _, r := range m.undetermined {
			// Keep the records and every confirmed finding. Only a named
			// branch with complete records can be marked as checked by hand.
			if until, ok := reviewed[model.LowerASCII(r.Slug)]; ok && (until == "" || until >= day) && Reviewable(r) {
				r.CheckedByHand, r.Until = true, until
			} else {
				incomplete = true
			}
			undetermined = append(undetermined, r)
		}
		sort.Slice(undetermined, func(i, j int) bool {
			return refLess(undetermined[i], undetermined[j])
		})
		age := maxAge
		if d := opts.Ages[hdr.Source]; d > 0 {
			age = d
		}
		old := IsStale(hdr, now, age)
		stale = stale || old
		meta := &model.AdvisoryMeta{
			Source:        hdr.Source,
			FeedUpdatedAt: hdr.FeedUpdatedAt,
			FetchedAt:     hdr.FetchedAt,
			Stale:         old,
			Records:       n,
			Attribution:   hdr.Attribution,
			Undetermined:  undetermined,
		}
		switch {
		case hdr.Covers == model.CoversComposer:
			packages = meta
		case wp == nil:
			wp = meta
		default:
			extra = append(extra, *meta)
		}
	}

	inv.Advisories, inv.AdditionalAdvisories, inv.ComposerAdvisories = wp, extra, packages
	if inv.ComposerAdvisories != nil {
		findings = mergeReports(inv, append(findings, composerFindings...))
	}
	sort.SliceStable(findings, func(i, j int) bool { return findingLess(&findings[i], &findings[j]) })
	if len(findings) > policy.MaxFindings {
		limited = true
		findings = findings[:policy.MaxFindings:policy.MaxFindings]
	}
	if findings == nil {
		findings = []model.Finding{}
	}
	inv.Findings = findings
	if inv.Advisories != nil && opts.PluginCoverage {
		out := &model.PluginCoverage{}
		inv.PluginCoverage = out
		if inv.Plugins != nil {
			out.Plugins = []string{}
		}
		if inv.Themes != nil {
			out.Themes = []string{}
		}
		for k := range missing {
			if k.typ == model.ComponentPlugin {
				out.Plugins = append(out.Plugins, k.slug)
			} else {
				out.Themes = append(out.Themes, k.slug)
			}
		}
		slices.Sort(out.Plugins)
		slices.Sort(out.Themes)
	}
	if len(extra) > 0 || inv.ComposerAdvisories != nil || slices.ContainsFunc(findings, func(f model.Finding) bool { return len(f.OtherCVEs) > 0 || f.Malicious }) {
		inv.Extend()
	}
	if opts.Updates != nil {
		*opts.Updates = known.targets(inv, index, opts.Deadline)
	}

	var reasons []string
	if inv.CollectionStale {
		reasons = append(reasons, model.ReasonStaleCollection)
	}
	if stale {
		reasons = append(reasons, model.ReasonStaleDataset)
	}
	if incomplete {
		reasons = append(reasons, model.ReasonUndetermined)
	}
	if inv.Advisories == nil {
		reasons = append(reasons, model.ReasonNoDataset)
	}
	if limited {
		reasons = append(reasons, model.ReasonLimitReached)
	}
	c := model.Check{ID: model.CheckAdvisories, Status: model.CheckOK, Skipped: []model.SkippedCount{}}
	switch {
	case len(reasons) == 0:
		return c, nil
	case len(reasons) == 1 && stale:
		c.Status = model.CheckStale
	default:
		c.Status = model.CheckPartial
	}
	if len(reasons) > 1 {
		c.Reason = model.Str(model.ReasonMultipleReasons)
	} else {
		c.Reason = model.Str(reasons[0])
	}
	return c, nil
}

// BranchReviews maps each package to its last day in UTC, or "" without
// an expiry. A later entry (including an expired site override) wins.
func BranchReviews(values []string) (map[string]string, bool) {
	reviews := make(map[string]string, len(values))
	for _, value := range values {
		name, until, dated := strings.Cut(value, "@")
		if !ValidPackageName(name) {
			return nil, false
		}
		if dated {
			if _, err := time.Parse(time.DateOnly, until); err != nil {
				return nil, false
			}
		}
		reviews[model.LowerASCII(name)] = until
	}
	return reviews, true
}

// Reviewable reports whether a dev branch can be marked as checked by hand.
func Reviewable(r model.ComponentRef) bool {
	return r.ComponentType == model.ComponentComposer && r.InstalledVersion != nil &&
		composerBranch.MatchString(*r.InstalledVersion) && len(r.Details) > 0 &&
		!slices.ContainsFunc(r.Details, func(d model.UncheckedAdvisory) bool { return d.Incomplete })
}

// composerUnread reports whether the site may have Composer packages that the
// inventory does not list. A site without a composer.lock has none to list.
func composerUnread(inv *model.Inventory) bool {
	if inv.Composer != nil {
		return false
	}
	for _, c := range inv.Checks {
		if c.ID == model.CheckComposer {
			return !c.NoLockfile()
		}
	}
	return true
}

func failedCheck(reason string) model.Check {
	return model.Check{ID: model.CheckAdvisories, Status: model.CheckFailed, Reason: model.Str(reason), Skipped: []model.SkippedCount{}}
}

// StaleRule names which timestamp made a dataset stale.
type StaleRule int

// Stale rules, as returned by Staleness.
const (
	NotStale    StaleRule = iota
	StaleFetch            // fetched_at is older than the maximum age
	StaleFeed             // feed_updated_at is older (the feed itself is old)
	StaleBoth             // both are
	StaleFuture           // fetched_at or feed_updated_at is more than policy.MaxClockSkew after now
)

// Staleness applies the staleness rule shared by the scanner and
// "fleetrune-advisories inspect": a dataset is stale when fetched_at OR
// feed_updated_at is more than maxAge before now. A feed whose newest record
// is months old is stale no matter when the file was copied.
//
// A timestamp more than policy.MaxClockSkew after now cannot be right: one
// of the clocks is wrong, or the file was edited. Its age is unknown, so the
// dataset counts as stale (StaleFuture, which wins over the other rules). Up
// to MaxClockSkew ahead is ordinary clock skew and not stale; reports note
// it.
func Staleness(h Header, now time.Time, maxAge time.Duration) StaleRule {
	fetchOld, feedOld := false, false
	ahead := func(t time.Time) bool { return t.Sub(now) > policy.MaxClockSkew }
	if t, err := time.Parse(time.RFC3339, h.FetchedAt); err == nil {
		if ahead(t) {
			return StaleFuture
		}
		fetchOld = now.Sub(t) > maxAge
	}
	if h.FeedUpdatedAt != nil {
		if t, err := time.Parse(time.RFC3339, *h.FeedUpdatedAt); err == nil {
			if ahead(t) {
				return StaleFuture
			}
			feedOld = now.Sub(t) > maxAge
		}
	}
	switch {
	case fetchOld && feedOld:
		return StaleBoth
	case fetchOld:
		return StaleFetch
	case feedOld:
		return StaleFeed
	}
	return NotStale
}

// IsStale reports whether Staleness finds the dataset stale.
func IsStale(h Header, now time.Time, maxAge time.Duration) bool {
	return Staleness(h, now, maxAge) != NotStale
}

// buildIndex collects the components records can match, keyed by type and
// slug. Several plugin entries may share a slug (several entry points in one
// directory); each is matched on its own.
func buildIndex(inv *model.Inventory) map[compKey][]installed {
	idx := map[compKey][]installed{}
	// addAs indexes a component under matchAs while the finding keeps slug.
	addAs := func(typ, matchAs, slug string, entry *string, version *string, confidence string) {
		key := model.MatchSlug(typ, matchAs)
		if !ValidIdentifier(key) {
			return // cannot equal any valid record slug
		}
		in := installed{
			ref:        model.ComponentRef{ComponentType: typ, Slug: slug, EntryID: entry},
			confidence: confidence,
		}
		if version != nil && ValidVersion(*version) {
			in.version = *version
			in.key = matchKey(typ, *version)
		}
		k := compKey{typ, key}
		idx[k] = append(idx[k], in)
	}
	add := func(typ, slug string, entry *string, version *string, confidence string) {
		addAs(typ, slug, slug, entry, version, confidence)
	}
	if !inv.WordPress.Component {
		add(model.ComponentCore, "wordpress", nil, inv.WordPress.Version, model.ConfidenceSlugAndVersion)
	}
	for _, p := range inv.Plugins {
		conf := model.ConfidenceSlugAndVersion
		if p.OriginHint == model.OriginCustomUpdateSource {
			conf = model.ConfidenceLow
		}
		entry := p.EntryID
		// must_use plugins are plugins for matching purposes.
		add(model.ComponentPlugin, p.Slug, &entry, p.Version, conf)
		// Hello Dolly ships with WordPress as the single file plugins/hello.php,
		// but WordPress.org and the advisory feeds know it as "hello-dolly".
		// The finding keeps the inventory's slug ("hello").
		if p.Slug == "hello" && p.EntryID == "hello.php" {
			addAs(model.ComponentPlugin, model.HelloDollySlug, p.Slug, &entry, p.Version, conf)
		}
	}
	for _, t := range inv.Themes {
		add(model.ComponentTheme, t.Slug, nil, t.Version, model.ConfidenceSlugAndVersion)
	}
	for _, p := range inv.Composer {
		k := compKey{model.ComponentComposer, model.LowerASCII(p.Name)}
		idx[k] = append(idx[k], installed{
			ref:        model.ComponentRef{ComponentType: model.ComponentComposer, Slug: p.Name},
			group:      model.Str(p.Group),
			version:    p.Version,
			key:        Key(model.ComponentComposer, p.Version),
			confidence: model.ConfidenceSlugAndVersion,
		})
	}
	return idx
}

type refKey struct {
	typ, slug, entry string
	hasEntry         bool
}

// unknownKey is a component that could not be compared. Two of them can be one
// package in two versions.
type unknownKey struct {
	refKey
	version string
}

// unknown remembers a component that could not be compared. As for a finding,
// the runtime group stands for a package that both groups have in one version.
func (m *matcher) unknown(c *installed, record *model.AdvisoryRecord) error {
	k, r := unknownKey{refKey: keyOf(c.ref)}, c.ref
	if r.ComponentType == model.ComponentComposer {
		k.version = c.version
		r.InstalledVersion, r.ComposerGroup = model.Str(c.version), c.group
	}
	// A slug can occur thousands of times. Bound the total retained over
	// all entries, including ranges shared by several copies of a plugin.
	old := m.undetermined[k]
	if old.ComposerGroup != nil && *old.ComposerGroup == model.ComposerRuntime {
		r.ComposerGroup = old.ComposerGroup
	}
	if m.lastRecord[k] == m.recordNumber {
		r.Details = old.Details
		m.undetermined[k] = r
		return nil
	}
	m.lastRecord[k] = m.recordNumber
	m.details++
	m.versions += len(record.Affected) + len(record.AffectedVersions) + len(record.FixedVersions)
	if m.details > policy.MaxFindings || m.versions > MaxUncheckedVersions {
		m.stopReason = model.ReasonLimitReached
		return errStop
	}
	r.Details = append(old.Details, model.UncheckedAdvisory{
		AdvisoryID: record.ID, Severity: record.Severity, Affected: record.Affected,
		AffectedVersions: append([]string{}, record.AffectedVersions...), Incomplete: record.Incomplete, FixedVersions: record.FixedVersions,
	})
	m.undetermined[k] = r
	return nil
}

func keyOf(r model.ComponentRef) refKey {
	k := refKey{typ: r.ComponentType, slug: r.Slug}
	if r.EntryID != nil {
		k.entry, k.hasEntry = *r.EntryID, true
	}
	return k
}

type matcher struct {
	missing                         map[compKey]bool
	index                           map[compKey][]installed
	source                          string
	findings                        []model.Finding
	limited                         bool
	undetermined                    map[unknownKey]model.ComponentRef
	lastRecord                      map[unknownKey]int
	recordNumber, details, versions int

	deadline    time.Time
	budget      int // version comparisons left
	sinceCheck  int // comparisons since the last clock read
	stopReason  string
	memo        map[VersionKey]rangeResult // per record: installed version -> result
	comparisons int

	known *knownRecords // nil when nobody asked for update targets
}

// rangeResult is one record's answer for one installed version.
type rangeResult struct {
	affected, ok bool
	fixed        *string
	branch       bool // fixed is inside the affected ranges and one of several fixes
}

// spend charges n comparisons and checks the clock every few thousand. It
// returns errStop once the budget or the deadline is exhausted.
func (m *matcher) spend(n int) error {
	m.budget -= n
	m.comparisons += n
	if m.budget < 0 {
		m.stopReason = model.ReasonLimitReached
		return errStop
	}
	m.sinceCheck += n
	if m.sinceCheck >= 4096 {
		m.sinceCheck = 0
		return m.checkClock()
	}
	return nil
}

func (m *matcher) checkClock() error {
	if clock.Expired(m.deadline) {
		m.stopReason = model.ReasonDeadline
		return errStop
	}
	return nil
}

func (m *matcher) record(r *model.AdvisoryRecord) error {
	// The clock is read for every record too, so a dataset of many cheap
	// records cannot outrun the deadline either.
	if err := m.checkClock(); err != nil {
		return err
	}
	m.recordNumber++
	comps := m.index[compKey{r.Type, model.LowerASCII(r.Slug)}]
	if len(comps) > 0 {
		m.known.keep(r)
	}
	if len(comps) > 1 {
		// Many entries of one slug usually share a version: compare each
		// distinct version once per record.
		clear(m.memo)
		if m.memo == nil {
			m.memo = map[VersionKey]rangeResult{}
		}
	}
	for i := range comps {
		c := &comps[i]
		// Use the very same index, including aliases. An unknown
		// version can still have records for the operator to review.
		if len(m.missing) > 0 {
			delete(m.missing, compKey{r.Type, c.ref.Slug})
		}
		if !c.key.Comparable() && !(c.version != "" && coversAll(r)) {
			// Unknown is never "not affected": report it once per component.
			if err := m.unknown(c, r); err != nil {
				return err
			}
			continue
		}
		res, seen := m.memo[c.key]
		if len(comps) <= 1 || !seen {
			if err := m.spend(2*len(r.Affected) + len(r.AffectedVersions)); err != nil {
				return err
			}
			res = rangeResult{}
			res.affected, res.ok = isAffected(r, c.version)
			if res.ok && res.affected {
				if err := m.spend(len(r.FixedVersions)); err != nil {
					return err
				}
				res.fixed = fixFor(r.Type, c.version, r.FixedVersions, r.Affected)
				if res.fixed != nil && len(r.FixedVersions) > 1 {
					if err := m.spend(2 * len(r.Affected)); err != nil {
						return err
					}
					res.branch, _ = inRanges(r.Type, *res.fixed, r.Affected)
				}
			}
			if len(comps) > 1 {
				m.memo[c.key] = res
			}
		}
		affected, ok := res.affected, res.ok
		if !ok || (!affected && r.Incomplete) {
			// An incomplete record cannot rule a version out. Otherwise the
			// reader guarantees bounds are in the grammar and the
			// installed version was checked above, so !ok is unreachable;
			// treat it as undetermined rather than "not affected".
			if err := m.unknown(c, r); err != nil {
				return err
			}
			continue
		}
		if !affected {
			continue
		}
		m.findings = append(m.findings, model.Finding{
			ComponentType:               c.ref.ComponentType,
			Slug:                        c.ref.Slug,
			EntryID:                     c.ref.EntryID,
			InstalledVersion:            c.version,
			AdvisoryID:                  r.ID,
			Title:                       r.Title,
			CVE:                         r.CVE,
			OtherCVEs:                   r.OtherCVEs,
			Severity:                    r.Severity,
			CVSS:                        r.CVSS,
			FixedVersion:                res.fixed,
			FixedVersionBranchDependent: res.branch,
			Source:                      m.source,
			Reference:                   r.Reference,
			Confidence:                  c.confidence,
			ComposerGroup:               c.group,
			Malicious:                   r.Malicious,
		})
		// Keep memory bounded on a hostile dataset: compact to the first
		// MaxFindings in output order whenever the buffer doubles.
		if len(m.findings) >= 2*policy.MaxFindings {
			m.compact()
		}
	}
	return nil
}

// isAffected reports whether version v is one of r's affected versions.
func isAffected(r *model.AdvisoryRecord, v string) (affected, ok bool) {
	if coversAll(r) {
		return true, true
	}
	if affected, ok = inRanges(r.Type, v, r.Affected); affected || !ok {
		return affected, ok
	}
	for _, a := range r.AffectedVersions {
		if same, ok := isVersion(r.Type, v, a); same || !ok {
			return same, ok
		}
	}
	return false, true
}

// isVersion reports whether v is the version a, in any reading.
func isVersion(typ, v, a string) (same, ok bool) {
	for _, compare := range readings(typ) {
		c, ok := compare(v, a)
		if !ok {
			return false, false
		}
		same = same || c == 0
	}
	return same, true
}

// coversAll reports whether a Composer record covers every version there is,
// and so also a branch such as dev-main.
func coversAll(r *model.AdvisoryRecord) bool {
	if r.Type == model.ComponentComposer {
		for _, a := range r.Affected {
			if a.From == "" && a.To == "" {
				return true
			}
		}
	}
	return false
}

// InRanges reports whether v, a version of component type typ, lies in one of
// the ranges. It is false for a version that cannot be compared.
func InRanges(typ, v string, ranges []model.AffectedRange) bool {
	in, ok := inRanges(typ, v, ranges)
	return in && ok
}

// inRanges reports whether v lies in any range, in any reading of the versions. An
// empty bound is open; a range with both bounds empty covers every version.
func inRanges(typ, v string, ranges []model.AffectedRange) (in, ok bool) {
	for i := range ranges {
		for _, compare := range readings(typ) {
			if in, ok := inRange(typ, v, &ranges[i], compare); in || !ok {
				return in, ok
			}
		}
	}
	return false, true
}

func inRange(typ, v string, a *model.AffectedRange, compare versionOrder) (in, ok bool) {
	if a.From != "" {
		from := compare
		if typ == model.ComponentComposer && a.FromInclusive {
			from = composerFrom
		}
		c, ok := from(v, a.From)
		if !ok || c < 0 || c == 0 && !a.FromInclusive {
			return false, ok
		}
	}
	if a.To != "" {
		c, ok := compare(v, a.To)
		if !ok || c > 0 || c == 0 && !a.ToInclusive {
			return false, ok
		}
	}
	return true, true
}

// compact sorts, removes duplicate (component entry, version, advisory id)
// triples keeping the first seen, and truncates to MaxFindings.
func (m *matcher) compact() {
	sort.SliceStable(m.findings, func(i, j int) bool { return findingLess(&m.findings[i], &m.findings[j]) })
	out := m.findings[:0]
	for i := range m.findings {
		if len(out) > 0 && sameFinding(&out[len(out)-1], &m.findings[i]) {
			continue
		}
		out = append(out, m.findings[i])
	}
	if len(out) > policy.MaxFindings {
		m.limited = true
		clear(out[policy.MaxFindings:])
		out = out[:policy.MaxFindings]
	}
	m.findings = out
}

func (m *matcher) result() ([]model.Finding, bool) {
	m.compact()
	if m.findings == nil {
		m.findings = []model.Finding{}
	}
	return m.findings, m.limited
}

var typeRank = map[string]int{model.ComponentCore: 0, model.ComponentPlugin: 1, model.ComponentTheme: 2, model.ComponentComposer: 3}

// findingLess orders findings by component type (core, plugin, theme,
// composer), slug, entry ID (absent first), advisory ID and installed version,
// as docs/reference/inventory-schema.md says. The version matters only where two
// components have one name: plugins/foo.php and mu-plugins/foo.php.
func findingLess(a, b *model.Finding) bool {
	if ra, rb := typeRank[a.ComponentType], typeRank[b.ComponentType]; ra != rb {
		return ra < rb
	}
	if a.Slug != b.Slug {
		return a.Slug < b.Slug
	}
	if c := cmpEntry(a.EntryID, b.EntryID); c != 0 {
		return c < 0
	}
	if a.AdvisoryID != b.AdvisoryID {
		return a.AdvisoryID < b.AdvisoryID
	}
	if a.InstalledVersion != b.InstalledVersion {
		return a.InstalledVersion < b.InstalledVersion
	}
	// A package listed in both groups: the runtime one stands for both.
	return a.ComposerGroup != nil && b.ComposerGroup != nil && *a.ComposerGroup > *b.ComposerGroup
}

func sameFinding(a, b *model.Finding) bool {
	return a.ComponentType == b.ComponentType && a.Slug == b.Slug &&
		cmpEntry(a.EntryID, b.EntryID) == 0 && a.AdvisoryID == b.AdvisoryID && a.InstalledVersion == b.InstalledVersion
}

func refLess(a, b model.ComponentRef) bool {
	if ra, rb := typeRank[a.ComponentType], typeRank[b.ComponentType]; ra != rb {
		return ra < rb
	}
	if a.Slug != b.Slug {
		return a.Slug < b.Slug
	}
	if c := cmpEntry(a.EntryID, b.EntryID); c != 0 {
		return c < 0
	}
	return cmpEntry(a.InstalledVersion, b.InstalledVersion) < 0
}

func cmpEntry(a, b *string) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return -1
	case b == nil:
		return 1
	case *a < *b:
		return -1
	case *a > *b:
		return 1
	}
	return 0
}
