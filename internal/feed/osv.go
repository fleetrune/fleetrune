package feed

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

// # OSV export for Packagist: verified vs assumed
//
// Verified on 2026-12-17 against the live export, which had 7,645 entries, and
// the OSV schema (ossf.github.io/osv-schema):
//
//   - GET https://storage.googleapis.com/osv-vulnerabilities/Packagist/all.zip,
//     without a key. A ZIP file with one JSON record per entry.
//   - Records come from several databases, told apart by the prefix of the ID.
//     GHSA- (GitHub Advisory Database, CC BY 4.0) and MAL- (OpenSSF malicious
//     packages, Apache 2.0) are used. Others, such as the Drupal ones, are
//     about software that is not used with WordPress and have other licences.
//   - A withdrawn record stays in the export, with a withdrawn time.
//   - affected[] can hold several entries for one package, and entries for
//     other ecosystems. Each entry has ranges of type ECOSYSTEM, versions, or
//     both; a version is affected when a range contains it or versions lists
//     it. Package names are case-insensitive.
//   - GHSA records carry a severity label in database_specific.severity, where
//     MODERATE means medium, and a CVSS vector. MAL records have neither.
//
// Assumed: nothing about the names in the ZIP file. They are never used as
// paths; a record is known by the id inside it.

// SourceOSV is the dataset source name for the OSV export of Packagist.
const SourceOSV = "osv-packagist"

// OSVPackagistURL is where the export is published.
const OSVPackagistURL = "https://storage.googleapis.com/osv-vulnerabilities/Packagist/all.zip"

// Limits on the export. On 2026-12-17 it was 11 MiB with 7,645 entries,
// 28 MiB unpacked, the largest 34 kB.
const (
	maxOSVArchive  = 64 << 20
	maxOSVEntries  = 100_000
	maxOSVEntry    = 4 << 20
	maxOSVUnpacked = 512 << 20
)

const osvAttribution = "Composer package advisories: GitHub Advisory Database (https://github.com/advisories), licensed under CC BY 4.0 " +
	"(https://creativecommons.org/licenses/by/4.0/), shortened and converted by FleetRune. " +
	"Malicious packages: OpenSSF Malicious Packages (https://github.com/ossf/malicious-packages), licensed under the Apache License 2.0 " +
	"(https://www.apache.org/licenses/LICENSE-2.0). Both obtained through OSV (https://osv.dev)."

type osvRecord struct {
	ID               string        `json:"id"`
	Modified         string        `json:"modified"`
	Withdrawn        *string       `json:"withdrawn"`
	Aliases          []string      `json:"aliases"`
	Summary          string        `json:"summary"`
	Severity         []osvSeverity `json:"severity"`
	Affected         []osvAffected `json:"affected"`
	DatabaseSpecific struct {
		Severity json.RawMessage `json:"severity"` // not a string in every database
	} `json:"database_specific"`
}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvAffected struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Severity []osvSeverity `json:"severity"`
	Ranges   []osvRange    `json:"ranges"`
	Versions []string      `json:"versions"`
}

type osvRange struct {
	Type   string     `json:"type"`
	Events []osvEvent `json:"events"`
}

type osvEvent struct {
	Introduced   *string `json:"introduced"`
	Fixed        *string `json:"fixed"`
	LastAffected *string `json:"last_affected"`
	Limit        *string `json:"limit"`
}

var osvID = regexp.MustCompile(`^(GHSA|MAL)-[A-Za-z0-9-]+$`)

// ConvertOSV reads the OSV export for Packagist from r and returns the dataset
// for Composer packages. The export is a ZIP file, so it is held in memory;
// its size, the number and size of its entries and what they unpack to are
// bounded.
func ConvertOSV(r io.Reader, opts ConvertOptions) (*model.AdvisoryDataset, Stats, error) {
	var st Stats
	if opts.FetchedAt.IsZero() {
		return nil, st, errors.New("feed: FetchedAt is required")
	}
	data, err := readAll(r, opts.MaxBytes, maxOSVArchive)
	if err != nil {
		return nil, st, err
	}
	// The ZIP reader allocates for every entry of the directory before it can
	// be asked how many there are, so count their signatures first.
	if bytes.Count(data, []byte("PK\x01\x02")) > maxOSVEntries {
		return nil, st, ErrFeedTooLarge
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, st, ErrFeedInvalid
	}
	var (
		unpacked int64
		updated  time.Time
		seen     = map[string]bool{}
		records  = []model.AdvisoryRecord{}
	)
	for _, f := range z.File {
		if strings.HasSuffix(f.Name, "/") {
			continue
		}
		b, err := readEntry(f, min(maxOSVEntry, maxOSVUnpacked-unpacked))
		if err != nil {
			return nil, st, err
		}
		unpacked += int64(len(b))
		var v osvRecord
		if json.Unmarshal(b, &v) != nil || v.ID == "" {
			return nil, st, ErrFeedInvalid
		}
		st.Advisories++
		if !osvID.MatchString(v.ID) || len(v.ID) > advisory.MaxIDLen {
			st.OtherSources++
			continue
		}
		if seen[v.ID] {
			return nil, st, ErrFeedInvalid // which of the two counts?
		}
		seen[v.ID] = true
		if t, err := time.Parse(time.RFC3339, v.Modified); err == nil && t.After(updated) {
			updated = t
		}
		if v.Withdrawn != nil {
			st.Withdrawn++
			continue
		}
		records = append(records, osvRecords(&v, &st)...)
		if len(records) > policy.MaxAdvisoryRecords {
			return nil, st, ErrFeedTooLarge
		}
	}
	// An export without one usable record is another file or another format,
	// not a world without vulnerabilities.
	if len(records) == 0 {
		return nil, st, ErrFeedInvalid
	}
	slices.SortFunc(records, func(a, b model.AdvisoryRecord) int {
		if c := strings.Compare(a.Slug, b.Slug); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	ds := &model.AdvisoryDataset{
		Format: model.AdvisoryDatasetFormat, Version: model.AdvisoryDatasetVersionComposer, Covers: model.CoversComposer,
		Source: SourceOSV, FetchedAt: opts.FetchedAt.UTC().Truncate(time.Second).Format(time.RFC3339),
		Attribution: osvAttribution, Records: records,
	}
	if !updated.IsZero() {
		ds.FeedUpdatedAt = model.Str(updated.UTC().Truncate(time.Second).Format(time.RFC3339))
	}
	st.Records = len(records)
	return ds, st, nil
}

// readAll reads r up to the lower of limit (when set) and max.
func readAll(r io.Reader, limit, max int64) ([]byte, error) {
	if limit > 0 && limit < max {
		max = limit
	}
	data, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, &readError{err: err}
	}
	if int64(len(data)) > max {
		return nil, ErrFeedTooLarge
	}
	return data, nil
}

// readEntry unpacks one entry of at most max bytes. The size the ZIP file
// claims is not trusted: what comes out is counted.
func readEntry(f *zip.File, max int64) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, ErrFeedInvalid
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, max+1))
	if err != nil {
		return nil, ErrFeedInvalid
	}
	if int64(len(b)) > max {
		return nil, ErrFeedTooLarge
	}
	return b, nil
}

// osvRecords converts one advisory: a record for each Packagist package it
// names. What cannot be represented is never dropped silently. It makes the
// record incomplete, and a scan then says that the package was not checked.
func osvRecords(v *osvRecord, st *Stats) []model.AdvisoryRecord {
	malicious := strings.HasPrefix(v.ID, "MAL-")
	byName := map[string]*model.AdvisoryRecord{}
	fixes := map[string][]string{}
	var names []string
	vectors := v.Severity
	for _, a := range v.Affected {
		if a.Package.Ecosystem != "Packagist" {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(a.Package.Name))
		if !advisory.ValidPackageName(name) {
			st.Skipped++
			continue
		}
		r := byName[name]
		if r == nil {
			r = &model.AdvisoryRecord{ID: v.ID, Type: model.ComponentComposer, Slug: name, Affected: []model.AffectedRange{}, AffectedVersions: []string{}, Malicious: malicious}
			byName[name] = r
			names = append(names, name)
		}
		if len(v.Severity) == 0 {
			vectors = append(vectors, a.Severity...)
		}
		ranges, versions, fixed, complete := osvAffectedVersions(&a)
		r.Affected = append(r.Affected, ranges...)
		r.AffectedVersions = append(r.AffectedVersions, versions...)
		r.Incomplete = r.Incomplete || !complete
		fixes[name] = append(fixes[name], fixed...)
	}

	cves := osvCVEs(v.Aliases)
	severity, score := osvSeverityOf(v, vectors, malicious)
	var out []model.AdvisoryRecord
	for _, name := range names {
		r := byName[name]
		r.Title = truncate(advisory.SanitizeText(v.Summary), policy.MaxTitleLen)
		if r.Title == "" {
			r.Title = map[bool]string{true: "Malicious code in ", false: "Vulnerability in "}[malicious] + name
		}
		r.OtherCVEs = []string{}
		if len(cves) > 0 {
			r.CVE, r.OtherCVEs = &cves[0], cves[1:]
		}
		r.Severity, r.CVSS = severity, score
		r.Reference = "https://github.com/advisories/" + v.ID
		if malicious {
			r.Reference = "https://osv.dev/vulnerability/" + v.ID
		}
		// Nothing left that a version could match.
		r.Incomplete = r.Incomplete || len(r.Affected)+len(r.AffectedVersions) == 0
		// The ranges of separate entries stay separate; only a repeated one is
		// dropped. Too many of either make the record incomplete.
		r.Affected = mergeRanges(nil, r.Affected)
		if len(r.Affected) > advisory.MaxRangesPerRecord {
			r.Affected, r.Incomplete = r.Affected[:advisory.MaxRangesPerRecord], true
		}
		r.AffectedVersions = advisory.SortVersions(r.Type, r.AffectedVersions)
		if len(r.AffectedVersions) > advisory.MaxAffectedVersions {
			r.AffectedVersions, r.Incomplete = r.AffectedVersions[:advisory.MaxAffectedVersions], true
		}
		r.FixedVersions = advisory.SortVersions(r.Type, fixes[name])
		if over := len(r.FixedVersions) - advisory.MaxFixedVersions; over > 0 {
			r.FixedVersions = r.FixedVersions[over:]
			st.FixesDropped += over
			st.RecordsWithDroppedFixes++
		}
		if r.Incomplete {
			st.Incomplete++
		}
		out = append(out, *r)
	}
	return out
}

// osvCVEs returns the CVE numbers among the aliases, sorted.
func osvCVEs(aliases []string) []string {
	var out []string
	for _, a := range aliases {
		if advisory.ValidCVE(a) {
			out = append(out, a)
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	return out[:min(len(out), 1+advisory.MaxOtherCVEs)]
}

// osvSeverityOf is the database's own label, else what the CVSS v3 score says.
// CVSS v4 scores are not computed, so a record with only a v4 vector and no
// label has no rating. A malicious package without a rating is critical: the
// package itself is the attack.
func osvSeverityOf(v *osvRecord, vectors []osvSeverity, malicious bool) (string, *float64) {
	var score *float64
	for _, s := range vectors {
		if s.Type == "CVSS_V3" {
			if f, ok := cvss3Base(s.Score); ok {
				score = &f
				break
			}
		}
	}
	var label string
	if json.Unmarshal(v.DatabaseSpecific.Severity, &label) != nil {
		label = ""
	}
	if strings.EqualFold(strings.TrimSpace(label), "moderate") {
		label = "medium"
	}
	severity := severityOf(label, score)
	if severity == model.SeverityUnknown && malicious {
		severity = model.SeverityCritical
	}
	return severity, score
}

// osvAffectedVersions converts one affected entry. complete is false when
// some of it could not be represented.
func osvAffectedVersions(a *osvAffected) (ranges []model.AffectedRange, versions, fixed []string, complete bool) {
	// Git ranges list commits, which say nothing about versions; the versions
	// are then in another range or in the list. An entry with Git ranges only
	// says nothing that can be compared, however many there are.
	complete = len(a.Versions) > 0 || slices.ContainsFunc(a.Ranges, func(r osvRange) bool { return r.Type != "GIT" })
	for _, r := range a.Ranges {
		if r.Type == "GIT" {
			continue
		}
		rs, fs, ok := osvEvents(r.Events)
		if ok = ok && (r.Type == "ECOSYSTEM" || r.Type == "SEMVER"); !ok {
			complete = false
			continue
		}
		ranges = append(ranges, rs...)
		fixed = append(fixed, fs...)
	}
	for _, v := range a.Versions {
		v = strings.TrimSpace(v)
		if strings.Contains(v, "*") {
			if r, ok := wildcardRange(v); ok {
				ranges = append(ranges, r)
			} else {
				complete = false
			}
			continue
		}
		// The list usually repeats what the ranges say. A version without a
		// place in Composer's order, such as a branch, can be left out: an
		// installed one like it is reported as undetermined anyway. So can one
		// that a range names as the fix: the export lists 8.0.2+build next to
		// "fixed in 8.0.2", and Composer takes the two for the same version.
		if advisory.ComposerComparable(v) && !advisory.InRanges(model.ComponentComposer, v, ranges) && !isOneOf(v, fixed) {
			versions = append(versions, v)
		}
	}
	return ranges, versions, fixed, complete
}

func isOneOf(v string, versions []string) bool {
	return slices.ContainsFunc(versions, func(o string) bool {
		c, ok := advisory.CompareComposer(v, o)
		return ok && c == 0
	})
}

// wildcardRange converts "*", "1.2.*" and "1.2.x" to a range.
func wildcardRange(v string) (model.AffectedRange, bool) {
	if v == "*" {
		return model.AffectedRange{}, true
	}
	base, ok := strings.CutSuffix(strings.TrimPrefix(v, "v"), ".*")
	if !ok || strings.Trim(base, "0123456789.") != "" || !advisory.ComposerComparable(base) {
		return model.AffectedRange{}, false
	}
	parts := strings.Split(base, ".")
	if len(parts) > 3 {
		return model.AffectedRange{}, false
	}
	next := increment(parts[len(parts)-1])
	// "-dev" is the lowest form of a version: 1.3.0-beta1 is not a 1.2.*.
	to := strings.Join(append(slices.Clone(parts[:len(parts)-1]), next), ".") + "-dev"
	if !advisory.ComposerComparable(to) {
		return model.AffectedRange{}, false
	}
	return model.AffectedRange{From: base, FromInclusive: true, To: to}, true
}

// increment adds 1 to a decimal number of any length.
func increment(n string) string {
	b := []byte(n)
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] < '9' {
			b[i]++
			return string(b)
		}
		b[i] = '0'
	}
	return "1" + string(b)
}

type osvBound struct {
	version string // "" = before every version
	kind    int
}

const (
	boundIntroduced = iota
	boundFixed
	boundLastAffected
	boundLimit
)

// osvEvents turns the events of one range into ranges and the fixed versions.
// ok is false when an event cannot be read or compared: then none of the
// range is used.
func osvEvents(events []osvEvent) (out []model.AffectedRange, fixed []string, ok bool) {
	bounds := make([]osvBound, 0, len(events))
	introduced := false
	for _, e := range events {
		n := 0
		for kind, v := range []*string{e.Introduced, e.Fixed, e.LastAffected, e.Limit} {
			if v == nil {
				continue
			}
			n++
			b := osvBound{strings.TrimSpace(*v), kind}
			switch {
			case kind == boundIntroduced && b.version == "0":
				b.version = ""
			case kind == boundLimit && b.version == "*":
				n = 1 // no limit, the default
				continue
			case !advisory.ComposerComparable(b.version):
				return nil, nil, false
			}
			introduced = introduced || kind == boundIntroduced
			bounds = append(bounds, b)
			if kind == boundFixed {
				fixed = append(fixed, b.version)
			}
		}
		if n != 1 {
			return nil, nil, false
		}
	}
	if !introduced {
		return nil, nil, false
	}
	compare := func(a, b osvBound) int {
		switch {
		case a.version == b.version:
			return 0
		case a.version == "":
			return -1
		case b.version == "":
			return 1
		}
		c, _ := advisory.CompareComposer(a.version, b.version)
		return c
	}
	slices.SortStableFunc(bounds, compare)
	open := false
	var from string
	for i := 0; i < len(bounds); i++ {
		// At one version, an end that has nothing to end belongs to a start
		// listed after it.
		if !open && bounds[i].kind != boundIntroduced {
			for j := i + 1; j < len(bounds) && compare(bounds[i], bounds[j]) == 0; j++ {
				if bounds[j].kind == boundIntroduced {
					bounds[i], bounds[j] = bounds[j], bounds[i]
					break
				}
			}
		}
		b := bounds[i]
		switch {
		case b.kind == boundIntroduced:
			if !open {
				open, from = true, b.version
			}
		case open:
			open = false
			inclusive := b.kind == boundLastAffected
			if !inclusive && compare(osvBound{version: from}, b) == 0 {
				continue // starts and ends at one version: contains none
			}
			out = append(out, model.AffectedRange{From: from, FromInclusive: from != "", To: b.version, ToInclusive: inclusive})
		}
	}
	if open {
		out = append(out, model.AffectedRange{From: from, FromInclusive: from != ""})
	}
	return out, fixed, len(out) > 0
}
