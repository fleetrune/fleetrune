// Package feed downloads and normalizes vulnerability feeds into the FleetRune
// advisory dataset (schemas/advisories-v1.json).
//
// This package and cmd/fleetrune-advisories are the only network code in the
// repository. It takes no website path and never reads scan targets; the
// scanner never imports it (internal/advisory's import test enforces that).
//
// # Wordfence Intelligence feed: verified vs assumed
//
// Verified on 2026-12-15 from the official documentation, "V3: Accessing and
// Consuming the Vulnerability Data Feed" (wordfence.com/help/wordfence-intelligence/
// v3-accessing-and-consuming-the-vulnerability-data-feed/, read through the
// Internet Archive copy of 2026-12-09 because wordfence.com answers scripted
// requests with a JavaScript challenge), and the v2 page (archive copy of
// 2026-07-13), whose record format is identical:
//
//   - Production feed: GET https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production
//     (the scanner feed is .../scanner; we use production, which has cvss,
//     cve and updated). Neither endpoint takes parameters; each returns the
//     complete feed.
//   - Auth: header "Authorization: Bearer <API key>". Keys are created under
//     Wordfence account > Integrations and shown once.
//   - Too many requests: HTTP 429. No other status codes are documented.
//   - Body: one JSON object keyed by vulnerability UUID. Each value has id,
//     title, software[], informational, description, references[], cwe,
//     cvss {vector, score (0.0-10.0), rating (None|Low|Medium|High|Critical)}
//     or null, cve or null, cve_link, researchers[], published, updated,
//     copyrights {message, <holder>: {notice, license, license_url}} or null.
//   - software[]: type (core|plugin|theme), name, slug, affected_versions
//     (object keyed by a display string; values {from_version, from_inclusive,
//     to_version, to_inclusive}), patched, patched_versions[], remediation.
//   - "*" as a whole from_version/to_version means "any version" (open bound).
//     "1.*" is literal.
//   - Dates are "YYYY-MM-DD hh:mm:ss" in UTC.
//   - Attribution: Defiant's licence requires a hyperlink to the record and
//     reproducing Defiant's copyright designation and licence in any copy;
//     MITRE's CVE notice must be shown for MITRE records that are displayed.
//
// Not documented (the live feed was fetched once, on 2026-12-15, and
// converted as expected; see docs/reference/advisory-dataset.md):
//   - The core slug is "wordpress"; we force it for type core regardless.
//   - There is no feed-wide timestamp; feed_updated_at is the newest
//     "updated" (else "published") of any record.
//   - The response may be gzip-encoded; Go's transport negotiates and
//     decompresses it. Retry-After may accompany 429; we show it if sane.
//   - Size: expected to be over 100 MB uncompressed; we stream
//     it and cap it at MaxFeedBytes.
//   - The documentation's example reference is "http://www.wordfence.com/
//     threat-intel/vulnerabilities/...". We take the first reference on
//     www.wordfence.com under /threat-intel/vulnerabilities/ and upgrade http
//     to https (same host); no other reference is used.
//   - Unknown fields may be added by Wordfence and are ignored; a field with
//     a different JSON type than documented makes the feed invalid.
package feed

import (
	"encoding/json"
	"errors"
	"html"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/advisory/jsonguard"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

// SourceWordfence is the dataset source name for Wordfence Intelligence.
const SourceWordfence = "wordfence"

// Limits on the raw feed. The production feed is >100 MB today; the cap
// leaves room for growth and bounds a decompression bomb, since it counts
// decompressed bytes.
const (
	MaxFeedBytes        = 1 << 30
	maxFeedDepth        = 16
	maxFeedString       = 4 << 20  // one string literal (descriptions can be long)
	maxFeedRecordBytes  = 16 << 20 // one vulnerability object
	maxCopyrightHolders = 16
	maxNoticeLen        = 256
	maxLicenseLen       = 2048
)

// Errors from conversion. They never contain feed content.
var (
	ErrFeedInvalid  = errors.New("feed content is not in the format of this source")
	ErrFeedTooLarge = errors.New("feed exceeds size limits")
	// ErrFeedRead means the input stream failed (network or disk), not that
	// the content was bad.
	ErrFeedRead = errors.New("reading the feed failed")
)

const wordfenceTermsURL = "https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/"

type wfVuln struct {
	ID            string                     `json:"id"`
	Title         string                     `json:"title"`
	Software      []wfSoftware               `json:"software"`
	Informational bool                       `json:"informational"`
	References    []string                   `json:"references"`
	CVSS          *wfCVSS                    `json:"cvss"`
	CVE           *string                    `json:"cve"`
	Published     *string                    `json:"published"`
	Updated       *string                    `json:"updated"`
	Copyrights    map[string]json.RawMessage `json:"copyrights"`
}

type wfSoftware struct {
	Type             string             `json:"type"`
	Slug             string             `json:"slug"`
	AffectedVersions map[string]wfRange `json:"affected_versions"`
	Patched          bool               `json:"patched"`
	PatchedVersions  []string           `json:"patched_versions"`
}

type wfRange struct {
	FromVersion   string `json:"from_version"`
	FromInclusive bool   `json:"from_inclusive"`
	ToVersion     string `json:"to_version"`
	ToInclusive   bool   `json:"to_inclusive"`
}

type wfCVSS struct {
	Score  *float64 `json:"score"`
	Rating string   `json:"rating"`
}

type wfCopyright struct {
	Notice     string `json:"notice"`
	License    string `json:"license"`
	LicenseURL string `json:"license_url"`
}

// ConvertOptions configures a conversion.
type ConvertOptions struct {
	FetchedAt time.Time // recorded as fetched_at; required
	MaxBytes  int64     // 0 = the source's limit; tests lower it
}

// Stats describes what a conversion kept and dropped.
type Stats struct {
	Advisories int // vulnerability objects read
	Records    int // dataset records written
	// Skipped counts software entries that could not be represented: a type
	// other than core/plugin/theme, a slug outside the identifier grammar, a
	// version bound outside the version grammar, no affected ranges, or an
	// advisory id that is not printable ASCII.
	Skipped int
	// FixesDropped counts fixed versions left out because their record
	// lists more than advisory.MaxFixedVersions; RecordsWithDroppedFixes is
	// the number of those records. Callers must report it: a site on an old
	// branch would otherwise be told a later fix than its own.
	FixesDropped            int
	RecordsWithDroppedFixes int

	// The rest is for the Composer source. Withdrawn advisories and those of
	// OtherSources (not GHSA or MAL) are left out on purpose. Incomplete is the
	// number of records with an affected range that could not be represented;
	// a scan reports such a package as undetermined unless it matches.
	Withdrawn, OtherSources, Incomplete int
}

// ConvertWordfence streams a Wordfence production (or scanner) feed from r
// and returns the normalized dataset.
func ConvertWordfence(r io.Reader, opts ConvertOptions) (*model.AdvisoryDataset, Stats, error) {
	var st Stats
	if opts.FetchedAt.IsZero() {
		return nil, st, errors.New("feed: FetchedAt is required")
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 || maxBytes > MaxFeedBytes {
		maxBytes = MaxFeedBytes
	}
	g := jsonguard.New(r, jsonguard.Limits{
		MaxBytes:      maxBytes,
		MaxDepth:      maxFeedDepth,
		MaxString:     maxFeedString,
		MaxScalar:     64,
		MaxSpace:      advisory.MaxSpace,
		ValueDepth:    2,
		MaxValueBytes: maxFeedRecordBytes,
	})
	dec := json.NewDecoder(g)
	n := &normalizer{records: map[recKey]*model.AdvisoryRecord{}, holders: map[string]wfCopyright{}, cut: map[recKey]bool{}}

	t, err := dec.Token()
	if err != nil {
		return nil, st, mapReadErr(err)
	}
	if t != json.Delim('{') {
		return nil, st, ErrFeedInvalid
	}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, st, mapReadErr(err)
		}
		key, ok := kt.(string)
		if !ok {
			return nil, st, ErrFeedInvalid
		}
		var v wfVuln
		if err := dec.Decode(&v); err != nil {
			return nil, st, mapReadErr(err)
		}
		st.Advisories++
		n.add(key, &v, &st)
		if len(n.records) > policy.MaxAdvisoryRecords {
			return nil, st, ErrFeedTooLarge
		}
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		if err != nil {
			return nil, st, mapReadErr(err)
		}
		return nil, st, ErrFeedInvalid
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return nil, st, ErrFeedInvalid
		}
		return nil, st, mapReadErr(err)
	}

	// A feed without one usable record is another file or another format, not a
	// world without vulnerabilities.
	if len(n.records) == 0 {
		return nil, st, ErrFeedInvalid
	}

	ds := &model.AdvisoryDataset{
		Format:      model.AdvisoryDatasetFormat,
		Version:     model.AdvisoryDatasetVersion,
		Source:      SourceWordfence,
		FetchedAt:   opts.FetchedAt.UTC().Truncate(time.Second).Format(time.RFC3339),
		Attribution: n.attribution(),
		Records:     n.sorted(),
	}
	if !n.updated.IsZero() {
		ds.FeedUpdatedAt = model.Str(n.updated.Format(time.RFC3339))
	}
	if len(ds.Attribution) > advisory.MaxAttributionLen {
		return nil, st, ErrFeedInvalid
	}
	st.Records = len(ds.Records)
	st.RecordsWithDroppedFixes = len(n.cut)
	return ds, st, nil
}

func mapReadErr(err error) error {
	var se *json.SyntaxError
	var ue *json.UnmarshalTypeError
	switch {
	case errors.Is(err, jsonguard.ErrTooLarge):
		return ErrFeedTooLarge
	case errors.Is(err, jsonguard.ErrTooDeep), errors.Is(err, jsonguard.ErrTooLong), errors.Is(err, jsonguard.ErrValue),
		errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF),
		errors.As(err, &se), errors.As(err, &ue):
		return ErrFeedInvalid
	}
	// encoding/json reports some content errors without a typed error.
	if strings.HasPrefix(err.Error(), "json: ") {
		return ErrFeedInvalid
	}
	return &readError{err: err}
}

// readError keeps the cause for errors.Is (timeouts, cancellation) but never
// prints it: network and OS errors can carry URLs and paths.
type readError struct{ err error }

func (e *readError) Error() string   { return ErrFeedRead.Error() }
func (e *readError) Unwrap() []error { return []error{ErrFeedRead, e.err} }

type recKey struct{ typ, slug, id string }

type normalizer struct {
	records map[recKey]*model.AdvisoryRecord
	holders map[string]wfCopyright
	cut     map[recKey]bool // records that lost fixed versions to the limit
	updated time.Time
}

const wfTimeLayout = "2006-01-02 15:04:05"

var cveRE = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)

func (n *normalizer) add(key string, v *wfVuln, st *Stats) {
	for _, ts := range []*string{v.Updated, v.Published} {
		if ts == nil {
			continue
		}
		if t, err := time.Parse(wfTimeLayout, *ts); err == nil {
			if t.After(n.updated) {
				n.updated = t.UTC()
			}
			break
		}
	}
	n.collectCopyrights(v.Copyrights)

	id := v.ID
	if id == "" {
		id = key
	}
	if !printableASCII(id, advisory.MaxIDLen) {
		st.Skipped += len(v.Software)
		return
	}
	// Entities first: what they decode to must pass the sanitizer too.
	title := truncate(advisory.SanitizeText(decodeEntities(v.Title)), policy.MaxTitleLen)
	var cve *string
	if v.CVE != nil && cveRE.MatchString(*v.CVE) {
		c := *v.CVE
		cve = &c
	}
	var cvss *float64
	rating := ""
	if v.CVSS != nil {
		if s := v.CVSS.Score; s != nil && *s >= 0 && *s <= 10 {
			f := *s
			cvss = &f
		}
		rating = v.CVSS.Rating
	}
	severity := severityOf(rating, cvss)
	ref := wordfenceReference(v.References)

	// Fixed versions are collected first and sorted once per record below, so
	// a feed that repeats one software entry many times stays cheap.
	fixes := map[recKey][]string{}
	for _, sw := range v.Software {
		typ := sw.Type
		slug := sw.Slug
		switch typ {
		case model.ComponentCore:
			slug = "wordpress"
		case model.ComponentPlugin, model.ComponentTheme:
			if !advisory.ValidIdentifier(slug) {
				st.Skipped++
				continue
			}
		default:
			st.Skipped++
			continue
		}
		ranges, ok := convertRanges(sw.AffectedVersions)
		if !ok || len(ranges) == 0 {
			st.Skipped++
			continue
		}
		k := recKey{typ, slug, id}
		if prev, dup := n.records[k]; dup {
			// The same software listed twice in one advisory: merge. Check
			// the bound first so a hostile feed cannot make every entry
			// re-sort a full range list.
			if len(prev.Affected)+len(ranges) > advisory.MaxRangesPerRecord {
				st.Skipped++
				continue
			}
			merged := mergeRanges(prev.Affected, ranges)
			if len(merged) > advisory.MaxRangesPerRecord {
				st.Skipped++
				continue
			}
			prev.Affected = merged
			if sw.Patched {
				fixes[k] = append(fixes[k], sw.PatchedVersions...)
			}
			continue
		}
		if len(ranges) > advisory.MaxRangesPerRecord {
			st.Skipped++
			continue
		}
		n.records[k] = &model.AdvisoryRecord{
			ID: id, Type: typ, Slug: slug, Title: title, CVE: cve, CVSS: cvss,
			Severity: severity, Affected: ranges, FixedVersions: []string{}, Reference: ref,
		}
		if sw.Patched {
			fixes[k] = append(fixes[k], sw.PatchedVersions...)
		}
	}
	for k, vs := range fixes {
		r := n.records[k]
		var dropped int
		r.FixedVersions, dropped = patchedVersions(append(vs, r.FixedVersions...))
		if dropped > 0 {
			st.FixesDropped += dropped
			n.cut[k] = true
		}
	}
}

// convertRanges maps Wordfence ranges to dataset ranges: "*" becomes an open
// (empty) bound. A bound outside the version grammar rejects the whole
// software entry, because dropping one range would under-report.
func convertRanges(av map[string]wfRange) ([]model.AffectedRange, bool) {
	out := make([]model.AffectedRange, 0, len(av))
	for _, r := range av {
		ar := model.AffectedRange{FromInclusive: r.FromInclusive, ToInclusive: r.ToInclusive}
		for _, b := range []struct {
			in  string
			out *string
		}{{r.FromVersion, &ar.From}, {r.ToVersion, &ar.To}} {
			v := strings.TrimSpace(b.in)
			switch {
			case v == "*":
				*b.out = ""
			case advisory.ValidVersion(v):
				*b.out = v
			default:
				return nil, false
			}
		}
		// An open bound has no inclusivity; normalize for stable output.
		if ar.From == "" {
			ar.FromInclusive = false
		}
		if ar.To == "" {
			ar.ToInclusive = false
		}
		out = append(out, ar)
	}
	return mergeRanges(nil, out), true
}

// mergeRanges returns the union of both lists with exact duplicates removed,
// in a deterministic order (the feed's ranges come from a JSON object).
func mergeRanges(a, b []model.AffectedRange) []model.AffectedRange {
	all := append(append([]model.AffectedRange{}, a...), b...)
	sort.Slice(all, func(i, j int) bool { return rangeLess(all[i], all[j]) })
	out := all[:0]
	for i, r := range all {
		if i > 0 && r == all[i-1] {
			continue
		}
		out = append(out, r)
	}
	return out
}

func rangeLess(a, b model.AffectedRange) bool {
	if a.From != b.From {
		return a.From < b.From
	}
	if a.To != b.To {
		return a.To < b.To
	}
	if a.FromInclusive != b.FromInclusive {
		return !a.FromInclusive
	}
	return !a.ToInclusive && b.ToInclusive
}

// patchedVersions returns every valid patched version, ascending and
// without duplicates. Software with several maintained branches lists one
// fix per branch (WordPress core: 4.7.22, 5.8.3, 6.4.3); the scanner picks
// the lowest one above the installed version. Past the dataset's limit the
// highest versions are kept, the ones current installs need, and the second
// result is the number left out.
func patchedVersions(vs []string) ([]string, int) {
	trimmed := make([]string, 0, len(vs))
	for _, v := range vs {
		trimmed = append(trimmed, strings.TrimSpace(v))
	}
	out := advisory.SortVersions(model.ComponentPlugin, trimmed)
	if over := len(out) - advisory.MaxFixedVersions; over > 0 {
		return out[over:], over
	}
	return out, 0
}

var entityRE = regexp.MustCompile(`&(?:#[0-9]{1,7}|#[xX][0-9a-fA-F]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});`)

// decodeEntities decodes HTML character references once: "&amp;lt;" becomes
// "&lt;". Only complete references count. HTML also accepts some without
// the semicolon ("&copy=1"), which would damage URLs and code in titles.
func decodeEntities(s string) string {
	return entityRE.ReplaceAllStringFunc(s, func(ref string) string {
		d := html.UnescapeString(ref)
		if strings.HasSuffix(d, ";") && d != ";" {
			return ref // unknown name, or one that only starts like a known one
		}
		return d
	})
}

// severityOf maps the CVSS rating to a severity; without a usable rating it
// uses the CVSS v3 score bands; without either it is unknown. Rating "None"
// (score 0.0) maps to unknown: the model has no "none", and "low" would
// overstate it.
func severityOf(rating string, score *float64) string {
	switch strings.ToLower(strings.TrimSpace(rating)) {
	case "critical":
		return model.SeverityCritical
	case "high":
		return model.SeverityHigh
	case "medium":
		return model.SeverityMedium
	case "low":
		return model.SeverityLow
	case "none":
		return model.SeverityUnknown
	}
	if score == nil {
		return model.SeverityUnknown
	}
	switch s := *score; {
	case s >= 9.0:
		return model.SeverityCritical
	case s >= 7.0:
		return model.SeverityHigh
	case s >= 4.0:
		return model.SeverityMedium
	case s > 0:
		return model.SeverityLow
	}
	return model.SeverityUnknown
}

// wordfenceReference picks the Wordfence advisory page from the references.
// Only www.wordfence.com/threat-intel/vulnerabilities/ URLs qualify; http is
// upgraded to https on that host. Anything else gives "".
func wordfenceReference(refs []string) string {
	for _, r := range refs {
		r = strings.TrimSpace(r)
		rest, ok := strings.CutPrefix(r, "https://")
		if !ok {
			rest, ok = strings.CutPrefix(r, "http://")
		}
		if !ok || !strings.HasPrefix(rest, "www.wordfence.com/threat-intel/vulnerabilities/") {
			continue
		}
		u := "https://" + rest
		if advisory.ValidReference(u) {
			return u
		}
	}
	return ""
}

func (n *normalizer) collectCopyrights(c map[string]json.RawMessage) {
	for holder, raw := range c {
		if holder == "message" {
			continue
		}
		var cr wfCopyright
		if json.Unmarshal(raw, &cr) != nil {
			continue
		}
		cr.Notice = truncate(advisory.SanitizeText(cr.Notice), maxNoticeLen)
		cr.License = truncate(advisory.SanitizeText(cr.License), maxLicenseLen)
		if !advisory.ValidReference(cr.LicenseURL) {
			cr.LicenseURL = ""
		}
		if cr.Notice == "" {
			continue
		}
		holder = strings.ToLower(holder)
		prev, ok := n.holders[holder]
		if !ok && len(n.holders) >= maxCopyrightHolders {
			continue
		}
		// Notices differ only by year range across records; keep the one that
		// sorts last ("2012-2026" after "2012-2023").
		if !ok || cr.Notice > prev.Notice || (cr.Notice == prev.Notice && cr.License > prev.License) {
			n.holders[holder] = cr
		}
	}
}

// attribution builds the dataset's attribution text: each copyright holder's
// notice, licence text and licence URL, as the Defiant licence requires them
// in any copy. Defiant comes first, then other holders by name.
func (n *normalizer) attribution() string {
	keys := make([]string, 0, len(n.holders))
	for k := range n.holders {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if (keys[i] == "defiant") != (keys[j] == "defiant") {
			return keys[i] == "defiant"
		}
		return keys[i] < keys[j]
	})
	parts := []string{"Vulnerability data: Wordfence Intelligence."}
	if len(keys) == 0 {
		parts = append(parts, "Copyright Defiant Inc. Terms: "+wordfenceTermsURL)
	}
	for _, k := range keys {
		c := n.holders[k]
		p := strings.TrimSuffix(c.Notice, ".") + "."
		if c.License != "" {
			p += " " + c.License
		}
		if c.LicenseURL != "" {
			p += " (" + c.LicenseURL + ")"
		}
		parts = append(parts, p)
	}
	return strings.Join(parts, " ")
}

var typeRank = map[string]int{model.ComponentCore: 0, model.ComponentPlugin: 1, model.ComponentTheme: 2}

func (n *normalizer) sorted() []model.AdvisoryRecord {
	out := make([]model.AdvisoryRecord, 0, len(n.records))
	for _, r := range n.records {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := &out[i], &out[j]
		if typeRank[a.Type] != typeRank[b.Type] {
			return typeRank[a.Type] < typeRank[b.Type]
		}
		if a.Slug != b.Slug {
			return a.Slug < b.Slug
		}
		return a.ID < b.ID
	})
	return out
}

// truncate cuts s to at most max bytes on a rune boundary.
func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strings.TrimRight(s[:cut], " ")
}

func printableASCII(s string, max int) bool {
	if len(s) == 0 || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
