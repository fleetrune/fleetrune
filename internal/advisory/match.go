package advisory

import (
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

// Options configures Match.
type Options struct {
	Now    time.Time     // zero = time.Now()
	MaxAge time.Duration // 0 = policy.DefaultMaxAdvisoryAge
	// Deadline, when set, bounds matching by the real clock (the scan's
	// deadline). Past it, matching stops and the advisories check fails
	// closed with reason deadline_exceeded: no findings are reported rather
	// than an incomplete list that would read as "the rest is fine".
	Deadline time.Time
	// MaxComparisons bounds the version comparisons of one match; 0 means
	// policy.MaxMatchComparisons, and larger values are lowered to it. Past
	// it the check fails closed with reason limit_reached.
	MaxComparisons int
	// Updates, when set, receives the confirmed update targets, for the
	// action table of the text and Markdown reports. They are not part of
	// the inventory: whoever updates a site scans it again.
	Updates *[]UpdateTarget
}

// errStop ends a read early when the deadline or the work limit is hit.
var errStop = errors.New("advisory: matching stopped")

// installed is one inventory component that records can match.
type installed struct {
	ref        model.ComponentRef
	version    string
	comparable bool // version is known and inside the grammar
	confidence string
}

type compKey struct{ typ, slug string }

// helloDollySlug is the advisory slug of the plugin WordPress bundles as
// plugins/hello.php.
const helloDollySlug = "hello-dolly"

// matchSlug is the slug records are matched on. A theme one level deeper
// ("group/theme") is registered by WordPress under its directory name, which
// is what advisories use, so it matches on the last path element; findings
// keep the full slug.
//
// Matching ignores ASCII letter case: advisory slugs are lower case, and a
// folder named "Akismet" is still the akismet plugin. Missing it would be a
// silent false negative.
func matchSlug(typ, slug string) string {
	if typ == model.ComponentTheme {
		if i := strings.LastIndexByte(slug, '/'); i >= 0 {
			slug = slug[i+1:]
		}
	}
	return asciiLower(slug)
}

func asciiLower(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if b[j] >= 'A' && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

// Match streams the dataset at datasetPath and matches it against inv.
//
// On success it sets inv.Advisories and inv.Findings (both non-nil) and
// returns the "advisories" check. A non-nil error means the dataset was
// unreadable, invalid or over limits; inv is then left unchanged and the
// returned check is "failed", for callers that report it.
//
// Check status:
//   - ok: dataset current and every part of the inventory could be compared.
//   - partial/undetermined: some component could not be compared. That is an
//     installed component with records whose version is unknown or outside
//     the grammar; a missing or uncomparable core version (always listed in
//     Undetermined, records or not); or inv.Plugins or inv.Themes being nil,
//     meaning that part of the inventory was not available (nothing to list).
//   - partial/limit_reached: more than policy.MaxFindings findings; the first
//     MaxFindings in output order are kept.
//   - stale/stale_dataset: fetched_at or feed_updated_at is older than MaxAge
//     and nothing else applies. Findings are still produced. A feed whose
//     newest record is months old is stale however recently the file was
//     copied.
//   - failed/deadline_exceeded or failed/limit_reached: matching ran past
//     opts.Deadline or opts.MaxComparisons. inv.Advisories and inv.Findings
//     stay nil (fail closed) and the error is nil: the dataset was fine.
//
// partial wins over stale: incompleteness must make the inventory partial
// (the status rule in docs/reference/inventory-schema.md ignores stale checks). When more than one condition
// applies the reason is "multiple"; staleness stays visible in
// inv.Advisories.Stale.
func Match(datasetPath string, inv *model.Inventory, opts Options) (model.Check, error) {
	return match(datasetPath, inv, opts, Limits{})
}

func match(datasetPath string, inv *model.Inventory, opts Options, lim Limits) (model.Check, error) {
	if inv == nil {
		return failedCheck(model.ReasonMalformed), errors.New("advisory: nil inventory")
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	maxAge := opts.MaxAge
	if maxAge <= 0 {
		maxAge = policy.DefaultMaxAdvisoryAge
	}

	index := buildIndex(inv)
	var hdr Header
	budget := opts.MaxComparisons
	if budget <= 0 || budget > policy.MaxMatchComparisons {
		budget = policy.MaxMatchComparisons
	}
	m := &matcher{index: index, undetermined: map[refKey]model.ComponentRef{}, deadline: opts.Deadline, budget: budget, wantUpdates: opts.Updates != nil}
	// An unknown core version is undetermined whether or not the dataset has
	// core records: core is always installed, so "no finding" would read as
	// "core not affected".
	if v := inv.WordPress.Version; v == nil || !ValidVersion(*v) {
		core := model.ComponentRef{ComponentType: model.ComponentCore, Slug: "wordpress"}
		m.undetermined[keyOf(core)] = core
	}
	n, err := ReadFile(datasetPath, lim, func(h Header) error {
		hdr = h
		m.source = h.Source
		return nil
	}, m.record)
	if errors.Is(err, errStop) {
		// Fail closed: a partial list of findings would read as "the rest
		// is not affected".
		inv.Advisories, inv.Findings = nil, nil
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
		return failedCheck(reason), err
	}

	findings, limited := m.result()
	undetermined := make([]model.ComponentRef, 0, len(m.undetermined))
	for _, r := range m.undetermined {
		undetermined = append(undetermined, r)
	}
	sort.Slice(undetermined, func(i, j int) bool {
		return refLess(undetermined[i], undetermined[j])
	})

	stale := IsStale(hdr, now, maxAge)
	inv.Advisories = &model.AdvisoryMeta{
		Source:        hdr.Source,
		FeedUpdatedAt: hdr.FeedUpdatedAt,
		FetchedAt:     hdr.FetchedAt,
		Stale:         stale,
		Records:       n,
		Attribution:   hdr.Attribution,
		Undetermined:  undetermined,
	}
	inv.Findings = findings
	if opts.Updates != nil {
		*opts.Updates = m.confirmedUpdates()
	}

	incomplete := len(undetermined) > 0 || inv.Plugins == nil || inv.Themes == nil
	var reasons []string
	if stale {
		reasons = append(reasons, model.ReasonStaleDataset)
	}
	if incomplete {
		reasons = append(reasons, model.ReasonUndetermined)
	}
	if limited {
		reasons = append(reasons, model.ReasonLimitReached)
	}
	c := model.Check{ID: model.CheckAdvisories, Status: model.CheckOK, Skipped: []model.SkippedCount{}}
	switch {
	case len(reasons) == 0:
		return c, nil
	case incomplete || limited:
		c.Status = model.CheckPartial
	default:
		c.Status = model.CheckStale
	}
	if len(reasons) > 1 {
		c.Reason = model.Str(model.ReasonMultipleReasons)
	} else {
		c.Reason = model.Str(reasons[0])
	}
	return c, nil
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
		key := matchSlug(typ, matchAs)
		if !ValidIdentifier(key) {
			return // cannot equal any valid record slug
		}
		in := installed{
			ref:        model.ComponentRef{ComponentType: typ, Slug: slug, EntryID: entry},
			confidence: confidence,
		}
		if version != nil && ValidVersion(*version) {
			in.version = *version
			in.comparable = true
		}
		k := compKey{typ, key}
		idx[k] = append(idx[k], in)
	}
	add := func(typ, slug string, entry *string, version *string, confidence string) {
		addAs(typ, slug, slug, entry, version, confidence)
	}
	add(model.ComponentCore, "wordpress", nil, inv.WordPress.Version, model.ConfidenceSlugAndVersion)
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
			addAs(model.ComponentPlugin, helloDollySlug, p.Slug, &entry, p.Version, conf)
		}
	}
	for _, t := range inv.Themes {
		add(model.ComponentTheme, t.Slug, nil, t.Version, model.ConfidenceSlugAndVersion)
	}
	return idx
}

type refKey struct {
	typ, slug, entry string
	hasEntry         bool
}

func keyOf(r model.ComponentRef) refKey {
	k := refKey{typ: r.ComponentType, slug: r.Slug}
	if r.EntryID != nil {
		k.entry, k.hasEntry = *r.EntryID, true
	}
	return k
}

type matcher struct {
	index        map[compKey][]installed
	source       string
	findings     []model.Finding
	limited      bool
	undetermined map[refKey]model.ComponentRef

	deadline    time.Time
	budget      int // version comparisons left
	sinceCheck  int // comparisons since the last clock read
	stopReason  string
	memo        map[string]rangeResult // per record: installed version -> result
	comparisons int

	wantUpdates bool
	updates     map[refKey]*fixedRanges // nil once over maxKeptRanges
	keptRanges  int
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
	if !m.deadline.IsZero() && !time.Now().Before(m.deadline) {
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
	comps := m.index[compKey{r.Type, asciiLower(r.Slug)}]
	if len(comps) > 1 {
		// Many entries of one slug usually share a version: compare each
		// distinct version once per record.
		clear(m.memo)
		if m.memo == nil {
			m.memo = map[string]rangeResult{}
		}
	}
	for i := range comps {
		c := &comps[i]
		if !c.comparable {
			// Unknown is never "not affected": report it once per component.
			m.undetermined[keyOf(c.ref)] = c.ref
			continue
		}
		res, seen := m.memo[c.version]
		if len(comps) <= 1 || !seen {
			if err := m.spend(2 * len(r.Affected)); err != nil {
				return err
			}
			res = rangeResult{}
			res.affected, res.ok = inRanges(c.version, r.Affected)
			if res.ok && res.affected {
				if err := m.spend(len(r.FixedVersions)); err != nil {
					return err
				}
				res.fixed = FixedAbove(c.version, r.FixedVersions)
				if res.fixed != nil && len(r.FixedVersions) > 1 {
					if err := m.spend(2 * len(r.Affected)); err != nil {
						return err
					}
					res.branch, _ = inRanges(*res.fixed, r.Affected)
				}
			}
			if len(comps) > 1 {
				m.memo[c.version] = res
			}
		}
		affected, ok := res.affected, res.ok
		if !ok {
			// The reader guarantees bounds are in the grammar and the
			// installed version was checked above, so this is unreachable;
			// treat it as undetermined rather than "not affected".
			m.undetermined[keyOf(c.ref)] = c.ref
			continue
		}
		if !affected {
			continue
		}
		if res.fixed != nil && r.Severity != model.SeverityUnknown {
			m.keepForUpdate(c.ref, *res.fixed, r.Affected)
		}
		m.findings = append(m.findings, model.Finding{
			ComponentType:               c.ref.ComponentType,
			Slug:                        c.ref.Slug,
			EntryID:                     c.ref.EntryID,
			InstalledVersion:            c.version,
			AdvisoryID:                  r.ID,
			Title:                       r.Title,
			CVE:                         r.CVE,
			Severity:                    r.Severity,
			CVSS:                        r.CVSS,
			FixedVersion:                res.fixed,
			FixedVersionBranchDependent: res.branch,
			Source:                      m.source,
			Reference:                   r.Reference,
			Confidence:                  c.confidence,
		})
		// Keep memory bounded on a hostile dataset: compact to the first
		// MaxFindings in output order whenever the buffer doubles.
		if len(m.findings) >= 2*policy.MaxFindings {
			m.compact()
		}
	}
	return nil
}

// inRanges reports whether v lies in any range. An empty bound is open; a
// range with both bounds empty covers every version.
func inRanges(v string, ranges []model.AffectedRange) (bool, bool) {
	for _, a := range ranges {
		if a.From != "" {
			c, ok := CompareVersions(v, a.From)
			if !ok {
				return false, false
			}
			if c < 0 || (c == 0 && !a.FromInclusive) {
				continue
			}
		}
		if a.To != "" {
			c, ok := CompareVersions(v, a.To)
			if !ok {
				return false, false
			}
			if c > 0 || (c == 0 && !a.ToInclusive) {
				continue
			}
		}
		return true, true
	}
	return false, true
}

// compact sorts, removes duplicate (component entry, advisory id) pairs
// keeping the first seen, and truncates to MaxFindings.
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

var typeRank = map[string]int{model.ComponentCore: 0, model.ComponentPlugin: 1, model.ComponentTheme: 2}

// findingLess orders findings by component type (core, plugin, theme), slug,
// entry ID (absent first) and advisory ID, as docs/reference/inventory-schema.md says.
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
	return a.AdvisoryID < b.AdvisoryID
}

func sameFinding(a, b *model.Finding) bool {
	return a.ComponentType == b.ComponentType && a.Slug == b.Slug &&
		cmpEntry(a.EntryID, b.EntryID) == 0 && a.AdvisoryID == b.AdvisoryID
}

func refLess(a, b model.ComponentRef) bool {
	if ra, rb := typeRank[a.ComponentType], typeRank[b.ComponentType]; ra != rb {
		return ra < rb
	}
	if a.Slug != b.Slug {
		return a.Slug < b.Slug
	}
	return cmpEntry(a.EntryID, b.EntryID) < 0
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
