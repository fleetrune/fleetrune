// Package advisory reads the normalized advisory dataset, compares versions
// the way PHP does and matches an inventory against the dataset.
//
// This package is linked into the offline scanner. It must not import net,
// net/http, os/exec or internal/feed, directly or transitively
// (imports_test.go enforces it). Its only I/O is reading the one dataset file
// it is given.
package advisory

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/fleetrune/fleetrune/internal/advisory/jsonguard"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/safeopen"
)

// Sentinel errors. Every error this package returns wraps exactly one of them
// and contains no dataset content, OS error text or path.
var (
	ErrDatasetUnreadable = errors.New("advisory dataset unreadable")
	// ErrDatasetLinks: the path is a chain of more than safeopen.MaxLinks
	// symbolic links, or a loop.
	ErrDatasetLinks    = errors.New("advisory dataset path has too many symbolic links")
	ErrDatasetInvalid  = errors.New("advisory dataset invalid")
	ErrDatasetTooLarge = errors.New("advisory dataset over limits")
	// ErrDatasetWrite is returned by Write when the destination fails. The
	// underlying error is dropped because OS errors carry paths.
	ErrDatasetWrite = errors.New("advisory dataset write failed")
)

// Field limits of the dataset format. schemas/advisories-v1.json mirrors them
// and schema_test.go keeps the two in sync. They are the inventory's limits
// (internal/report.Validate uses the same policy constants), so every value
// the reader accepts can be copied into an inventory unchanged. Free-text
// lengths are counted in Unicode code points, as JSON Schema counts them.
const (
	MaxIDLen           = policy.MaxAdvisoryIDLen  // advisory id: printable ASCII without spaces
	MaxCVELen          = policy.MaxCVELen         // CVE id: CVE-YYYY-NNNN...
	MaxSourceLen       = 64                       // source name
	MaxAttributionLen  = policy.MaxAttributionLen // attribution text, code points
	MaxReferenceLen    = policy.MaxReferenceLen   // reference URL, bytes (ASCII)
	MaxTimestampLen    = 64                       // RFC 3339 timestamps
	MaxRangesPerRecord = 1024
	MaxFixedVersions   = policy.MaxFixedVersions // patched versions per record
	// MaxSpace bounds a run of whitespace between tokens. Files
	// written by Write contain single newlines only.
	MaxSpace = 4096
	// MaxRawString bounds any raw JSON string literal in the file (escapes
	// included) before decoding. It only needs to exceed the largest field.
	MaxRawString = 64 << 10
	maxDepth     = 5 // root object > records array > record > affected array > range
	maxScalar    = 64
	// maxRecordBytes bounds one raw record. Ranges dominate: 1024 ranges of
	// two 64-byte versions fit comfortably.
	maxRecordBytes = 512 << 10
)

// DatasetError describes why a dataset was refused. Record and Field are
// diagnostics produced by this package (a record index and a fixed field
// name), never data from the file.
type DatasetError struct {
	Kind   error  // one of the sentinel errors
	Record int    // 0-based record index, or -1 for the header
	Field  string // field name from the format, or ""
	// Truncated is set when the file ended in the middle of the document:
	// typically a download or copy that was cut short.
	Truncated bool
}

func (e *DatasetError) Error() string {
	if w := e.Where(); w != "" {
		return e.Kind.Error() + " (" + w + ")"
	}
	return e.Kind.Error()
}

// Where locates the problem for messages: "record 3, field \"slug\"",
// "header field \"fetched_at\"" or "". Records are numbered from 1, in
// file order, everywhere FleetRune prints them (scanner and fetcher alike).
func (e *DatasetError) Where() string {
	switch {
	case e.Record >= 0 && e.Field != "":
		return fmt.Sprintf("record %d, field %q", e.Record+1, e.Field)
	case e.Record >= 0:
		return fmt.Sprintf("record %d", e.Record+1)
	case e.Field != "":
		return fmt.Sprintf("header field %q", e.Field)
	}
	return ""
}

// IsTruncated reports whether err says the dataset file ends early.
func IsTruncated(err error) bool {
	var de *DatasetError
	return errors.As(err, &de) && de.Truncated
}

func (e *DatasetError) Unwrap() error { return e.Kind }

func invalid(rec int, field string) error {
	return &DatasetError{Kind: ErrDatasetInvalid, Record: rec, Field: field}
}

// Header is the dataset metadata that precedes the records.
type Header struct {
	Format        string
	Version       string
	Source        string
	FeedUpdatedAt *string
	FetchedAt     string
	Attribution   string
}

// Limits bounds a read. Zero fields take the policy defaults. Only tests
// lower them; nothing may raise them above policy.
type Limits struct {
	MaxBytes   int64
	MaxRecords int
}

func (l Limits) withDefaults() Limits {
	if l.MaxBytes <= 0 || l.MaxBytes > policy.MaxAdvisoryBytes {
		l.MaxBytes = policy.MaxAdvisoryBytes
	}
	if l.MaxRecords <= 0 || l.MaxRecords > policy.MaxAdvisoryRecords {
		l.MaxRecords = policy.MaxAdvisoryRecords
	}
	return l
}

// ResolvePath follows the symbolic links of a dataset path, such as
// advisories.json -> advisories-2026-12-15.json, and returns the path of the
// file at the end (see safeopen.Resolve). Callers check where that file lies
// and pass the returned path, not the original, to ReadFile or Match, which
// follow no link.
func ResolvePath(path string) (string, error) {
	p, err := safeopen.Resolve(path)
	switch {
	case err == nil:
		return p, nil
	case errors.Is(err, safeopen.ErrTooManyLinks):
		return "", &DatasetError{Kind: ErrDatasetLinks, Record: -1}
	}
	return "", &DatasetError{Kind: ErrDatasetUnreadable, Record: -1}
}

// ReadFile opens path, checks that it is a regular file within the size
// limit, and streams it through Read. The path must not be a symbolic link;
// see ResolvePath.
//
// The file is opened non-blocking and without following a final symlink,
// and the open handle is checked (safeopen): a FIFO, device or symlink is
// refused, and one swapped in for the file cannot block the read.
func ReadFile(path string, lim Limits, hdr func(Header) error, rec func(*model.AdvisoryRecord) error) (int, error) {
	lim = lim.withDefaults()
	f, _, err := safeopen.Open(path, lim.MaxBytes)
	if err != nil {
		if errors.Is(err, safeopen.ErrTooLarge) {
			return 0, &DatasetError{Kind: ErrDatasetTooLarge, Record: -1}
		}
		return 0, &DatasetError{Kind: ErrDatasetUnreadable, Record: -1}
	}
	defer f.Close()
	return Read(f, lim, hdr, rec)
}

// Read streams a dataset from r. hdr is called once, when "records" is
// reached, with the validated header; rec is called for every validated
// record, in file order; each call gets a fresh record the callback may keep.
// A non-nil error from a callback stops the read and is returned unchanged.
//
// The whole stream must be valid: any problem in any record, an unknown or
// duplicate field, a header field after "records", trailing data, or a limit
// hit rejects the dataset. The caller must therefore not act on records until
// Read returns nil.
//
// It returns the number of records read.
func Read(r io.Reader, lim Limits, hdr func(Header) error, rec func(*model.AdvisoryRecord) error) (int, error) {
	lim = lim.withDefaults()
	g := jsonguard.New(bufio.NewReaderSize(r, 64<<10), jsonguard.Limits{
		MaxBytes:      lim.MaxBytes,
		MaxDepth:      maxDepth,
		MaxString:     MaxRawString,
		MaxScalar:     maxScalar,
		MaxSpace:      MaxSpace,
		ValueDepth:    3,
		MaxValueBytes: maxRecordBytes,
	})
	d := &decoder{dec: json.NewDecoder(g), rec: -1}
	d.dec.UseNumber()
	return d.dataset(lim, hdr, rec)
}

type decoder struct {
	dec *json.Decoder
	rec int // current record index, -1 in the header
}

// mapErr turns decoder and guard errors into sentinel errors.
func (d *decoder) mapErr(err error, field string) error {
	var de *DatasetError
	switch {
	case errors.As(err, &de):
		return err
	case errors.Is(err, jsonguard.ErrTooLarge):
		return &DatasetError{Kind: ErrDatasetTooLarge, Record: -1}
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return &DatasetError{Kind: ErrDatasetInvalid, Record: d.rec, Field: field, Truncated: true}
	case errors.Is(err, jsonguard.ErrTooDeep), errors.Is(err, jsonguard.ErrTooLong),
		errors.Is(err, jsonguard.ErrValue):
		return invalid(d.rec, field)
	}
	var se *json.SyntaxError
	var ue *json.UnmarshalTypeError
	if errors.As(err, &se) || errors.As(err, &ue) {
		return invalid(d.rec, field)
	}
	// Anything else came from the underlying reader.
	return &DatasetError{Kind: ErrDatasetUnreadable, Record: -1}
}

func (d *decoder) token(field string) (json.Token, error) {
	t, err := d.dec.Token()
	if err != nil {
		return nil, d.mapErr(err, field)
	}
	return t, nil
}

func (d *decoder) delim(want json.Delim, field string) error {
	t, err := d.token(field)
	if err != nil {
		return err
	}
	if t != want {
		return invalid(d.rec, field)
	}
	return nil
}

func (d *decoder) key() (string, error) {
	t, err := d.token("")
	if err != nil {
		return "", err
	}
	s, ok := t.(string)
	if !ok {
		return "", invalid(d.rec, "")
	}
	return s, nil
}

func (d *decoder) str(field string) (string, error) {
	t, err := d.token(field)
	if err != nil {
		return "", err
	}
	s, ok := t.(string)
	if !ok {
		return "", invalid(d.rec, field)
	}
	return s, nil
}

func (d *decoder) nullableStr(field string) (*string, error) {
	t, err := d.token(field)
	if err != nil {
		return nil, err
	}
	switch v := t.(type) {
	case nil:
		return nil, nil
	case string:
		return &v, nil
	}
	return nil, invalid(d.rec, field)
}

func (d *decoder) boolean(field string) (bool, error) {
	t, err := d.token(field)
	if err != nil {
		return false, err
	}
	b, ok := t.(bool)
	if !ok {
		return false, invalid(d.rec, field)
	}
	return b, nil
}

func (d *decoder) nullableNumber(field string) (*float64, error) {
	t, err := d.token(field)
	if err != nil {
		return nil, err
	}
	switch v := t.(type) {
	case nil:
		return nil, nil
	case json.Number:
		f, err := v.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, invalid(d.rec, field)
		}
		return &f, nil
	}
	return nil, invalid(d.rec, field)
}

var headerFields = []string{"format", "version", "source", "feed_updated_at", "fetched_at", "attribution"}

func (d *decoder) dataset(lim Limits, hdrFn func(Header) error, recFn func(*model.AdvisoryRecord) error) (int, error) {
	if err := d.delim('{', ""); err != nil {
		return 0, err
	}
	var h Header
	seen := map[string]bool{}
	n := 0
	recordsDone := false
	for d.dec.More() {
		k, err := d.key()
		if err != nil {
			return n, err
		}
		if seen[k] || recordsDone {
			// Duplicate key, or anything after "records": the header must come
			// first and "records" last so a reader never has to buffer.
			return n, invalid(-1, safeField(k))
		}
		seen[k] = true
		switch k {
		case "format":
			h.Format, err = d.str(k)
		case "version":
			h.Version, err = d.str(k)
		case "source":
			h.Source, err = d.str(k)
		case "feed_updated_at":
			h.FeedUpdatedAt, err = d.nullableStr(k)
		case "fetched_at":
			h.FetchedAt, err = d.str(k)
		case "attribution":
			h.Attribution, err = d.str(k)
		case "records":
			for _, f := range headerFields {
				if !seen[f] {
					return n, invalid(-1, f)
				}
			}
			if h, err = ValidateHeader(h); err != nil {
				return n, err
			}
			if hdrFn != nil {
				if err := hdrFn(h); err != nil {
					return n, err
				}
			}
			n, err = d.records(lim, recFn)
			recordsDone = true
		default:
			return n, invalid(-1, "")
		}
		if err != nil {
			return n, err
		}
	}
	d.rec = -1
	if !recordsDone {
		return n, invalid(-1, "records")
	}
	if err := d.delim('}', ""); err != nil {
		return n, err
	}
	// Exactly one JSON document: anything but whitespace after it is invalid.
	if _, err := d.dec.Token(); err != io.EOF {
		if err == nil {
			return n, invalid(-1, "")
		}
		return n, d.mapErr(err, "")
	}
	return n, nil
}

// safeField returns k when it is one of the format's own field names, so a
// diagnostic never echoes an arbitrary key from the file.
func safeField(k string) string {
	for _, f := range headerFields {
		if k == f {
			return k
		}
	}
	if k == "records" {
		return k
	}
	return ""
}

func (d *decoder) records(lim Limits, recFn func(*model.AdvisoryRecord) error) (int, error) {
	if err := d.delim('[', "records"); err != nil {
		return 0, err
	}
	n := 0
	for d.dec.More() {
		if n >= lim.MaxRecords {
			return n, &DatasetError{Kind: ErrDatasetTooLarge, Record: n}
		}
		d.rec = n
		r, err := d.record()
		if err != nil {
			return n, err
		}
		v, err := ValidateRecord(r)
		if err != nil {
			var de *DatasetError
			if errors.As(err, &de) {
				de.Record = n
			}
			return n, err
		}
		n++
		if recFn != nil {
			if err := recFn(&v); err != nil {
				return n, err
			}
		}
	}
	if err := d.delim(']', "records"); err != nil {
		return n, err
	}
	return n, nil
}

var recordFields = []string{"id", "type", "slug", "title", "cve", "cvss", "severity", "affected", "fixed_versions", "reference"}

func (d *decoder) record() (model.AdvisoryRecord, error) {
	var r model.AdvisoryRecord
	if err := d.delim('{', ""); err != nil {
		return r, err
	}
	seen := make(map[string]bool, len(recordFields))
	for d.dec.More() {
		k, err := d.key()
		if err != nil {
			return r, err
		}
		if seen[k] {
			return r, invalid(d.rec, safeRecordField(k))
		}
		seen[k] = true
		switch k {
		case "id":
			r.ID, err = d.str(k)
		case "type":
			r.Type, err = d.str(k)
		case "slug":
			r.Slug, err = d.str(k)
		case "title":
			r.Title, err = d.str(k)
		case "cve":
			r.CVE, err = d.nullableStr(k)
		case "cvss":
			r.CVSS, err = d.nullableNumber(k)
		case "severity":
			r.Severity, err = d.str(k)
		case "affected":
			r.Affected, err = d.ranges()
		case "fixed_versions":
			r.FixedVersions, err = d.versions(k)
		case "reference":
			r.Reference, err = d.str(k)
		default:
			return r, invalid(d.rec, "")
		}
		if err != nil {
			return r, err
		}
	}
	for _, f := range recordFields {
		if !seen[f] {
			return r, invalid(d.rec, f)
		}
	}
	return r, d.delim('}', "")
}

func safeRecordField(k string) string {
	for _, f := range recordFields {
		if k == f {
			return k
		}
	}
	return ""
}

// versions reads an array of at most MaxFixedVersions strings.
func (d *decoder) versions(field string) ([]string, error) {
	if err := d.delim('[', field); err != nil {
		return nil, err
	}
	out := []string{}
	for d.dec.More() {
		if len(out) >= MaxFixedVersions {
			return nil, invalid(d.rec, field)
		}
		v, err := d.str(field)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, d.delim(']', field)
}

var rangeFields = []string{"from", "from_inclusive", "to", "to_inclusive"}

func (d *decoder) ranges() ([]model.AffectedRange, error) {
	if err := d.delim('[', "affected"); err != nil {
		return nil, err
	}
	out := []model.AffectedRange{}
	for d.dec.More() {
		if len(out) >= MaxRangesPerRecord {
			return nil, invalid(d.rec, "affected")
		}
		if err := d.delim('{', "affected"); err != nil {
			return nil, err
		}
		var ar model.AffectedRange
		var seen [4]bool
		for d.dec.More() {
			k, err := d.key()
			if err != nil {
				return nil, err
			}
			idx := -1
			for i, f := range rangeFields {
				if k == f {
					idx = i
				}
			}
			if idx < 0 || seen[idx] {
				return nil, invalid(d.rec, "affected")
			}
			seen[idx] = true
			switch idx {
			case 0:
				ar.From, err = d.str("affected")
			case 1:
				ar.FromInclusive, err = d.boolean("affected")
			case 2:
				ar.To, err = d.str("affected")
			case 3:
				ar.ToInclusive, err = d.boolean("affected")
			}
			if err != nil {
				return nil, err
			}
		}
		if seen != [4]bool{true, true, true, true} {
			return nil, invalid(d.rec, "affected")
		}
		if err := d.delim('}', "affected"); err != nil {
			return nil, err
		}
		out = append(out, ar)
	}
	return out, d.delim(']', "affected")
}

// ValidateHeader checks header fields and returns them with free text
// sanitized. Errors are *DatasetError with Record -1.
func ValidateHeader(h Header) (Header, error) {
	if h.Format != model.AdvisoryDatasetFormat {
		return h, invalid(-1, "format")
	}
	if !validFormatVersion(h.Version) {
		return h, invalid(-1, "version")
	}
	if !ValidSource(h.Source) {
		return h, invalid(-1, "source")
	}
	if h.FeedUpdatedAt != nil && !validTimestamp(*h.FeedUpdatedAt) {
		return h, invalid(-1, "feed_updated_at")
	}
	if !validTimestamp(h.FetchedAt) {
		return h, invalid(-1, "fetched_at")
	}
	if utf8.RuneCountInString(h.Attribution) > MaxAttributionLen {
		return h, invalid(-1, "attribution")
	}
	h.Attribution = SanitizeText(h.Attribution)
	if h.Attribution == "" {
		// Attribution is a licence condition of the feed; a dataset without it
		// cannot be shown in a report.
		return h, invalid(-1, "attribution")
	}
	return h, nil
}

// ValidateRecord checks one record and returns it with free text sanitized:
// control characters are removed from the title and a reference that is not a
// bounded printable https URL is replaced by "". Errors are *DatasetError.
func ValidateRecord(r model.AdvisoryRecord) (model.AdvisoryRecord, error) {
	if !printableASCII(r.ID, MaxIDLen) {
		return r, invalid(-1, "id")
	}
	switch r.Type {
	case model.ComponentCore:
		if r.Slug != "wordpress" {
			return r, invalid(-1, "slug")
		}
	case model.ComponentPlugin, model.ComponentTheme:
		if !ValidIdentifier(r.Slug) {
			return r, invalid(-1, "slug")
		}
	default:
		return r, invalid(-1, "type")
	}
	if utf8.RuneCountInString(r.Title) > policy.MaxTitleLen {
		return r, invalid(-1, "title")
	}
	r.Title = SanitizeText(r.Title)
	if r.CVE != nil && !ValidCVE(*r.CVE) {
		return r, invalid(-1, "cve")
	}
	if r.CVSS != nil && (*r.CVSS < 0 || *r.CVSS > 10 || math.IsNaN(*r.CVSS)) {
		return r, invalid(-1, "cvss")
	}
	switch r.Severity {
	case model.SeverityUnknown, model.SeverityLow, model.SeverityMedium, model.SeverityHigh, model.SeverityCritical:
	default:
		return r, invalid(-1, "severity")
	}
	if len(r.Affected) == 0 || len(r.Affected) > MaxRangesPerRecord {
		return r, invalid(-1, "affected")
	}
	for _, a := range r.Affected {
		// A bound that cannot be compared would make the range meaningless;
		// the fetcher never writes one, so it means corruption.
		if a.From != "" && !ValidVersion(a.From) {
			return r, invalid(-1, "affected")
		}
		if a.To != "" && !ValidVersion(a.To) {
			return r, invalid(-1, "affected")
		}
	}
	if r.FixedVersions == nil || len(r.FixedVersions) > MaxFixedVersions {
		return r, invalid(-1, "fixed_versions")
	}
	for _, v := range r.FixedVersions {
		if !ValidVersion(v) {
			return r, invalid(-1, "fixed_versions")
		}
	}
	r.FixedVersions = SortVersions(r.FixedVersions)
	if !ValidReference(r.Reference) {
		r.Reference = ""
	}
	return r, nil
}

// SortVersions returns valid versions in ascending PHP version_compare
// order without duplicates (versions that compare equal are kept once, the
// first spelling wins). It does not modify vs.
func SortVersions(vs []string) []string {
	out := make([]string, 0, len(vs))
	for _, v := range vs {
		if ValidVersion(v) {
			out = append(out, v)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		c, _ := CompareVersions(out[i], out[j])
		return c < 0
	})
	uniq := out[:0]
	for _, v := range out {
		if len(uniq) > 0 {
			if c, _ := CompareVersions(uniq[len(uniq)-1], v); c == 0 {
				continue
			}
		}
		uniq = append(uniq, v)
	}
	return uniq
}

// FixedAbove returns the lowest version in fixed that is strictly greater
// than installed, or nil when none is. fixed must be sorted ascending
// (SortVersions). For software with several maintained branches this picks
// the fix on the installed branch: 5.8 with fixes 4.7.22 and 5.8.3 gives
// 5.8.3, never 4.7.22.
func FixedAbove(installed string, fixed []string) *string {
	for _, v := range fixed {
		if c, ok := CompareVersions(v, installed); ok && c > 0 {
			s := v
			return &s
		}
	}
	return nil
}

func validFormatVersion(v string) bool {
	// Major version 1, any minor: a 1.x reader accepts additive minor changes
	// only if they add no fields, which strict decoding already enforces.
	if len(v) < 3 || len(v) > 8 || !strings.HasPrefix(v, "1.") {
		return false
	}
	for i := 2; i < len(v); i++ {
		if !isDigit(v[i]) {
			return false
		}
	}
	return true
}

// ValidSource reports whether s is an acceptable source name: lowercase
// letters, digits, "-" and "_", starting with a letter, 1..MaxSourceLen bytes.
func ValidSource(s string) bool {
	if len(s) == 0 || len(s) > MaxSourceLen || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z') && !isDigit(c) && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// ValidIdentifier implements the contract's identifier grammar:
// [A-Za-z0-9._-], 1..policy.MaxIdentifierLen bytes, not starting with "." or "-".
func ValidIdentifier(s string) bool {
	if len(s) == 0 || len(s) > policy.MaxIdentifierLen || s[0] == '.' || s[0] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isAlnum(c) && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// Grammars shared with the inventory (internal/report/validate.go and
// schemas/inventory-v1.json use the identical patterns). A cross-package
// test feeds the same samples to both sides.
var (
	// RFC 3339 in UTC with a literal Z, as the inventory requires.
	reTimestamp = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$`)
	reCVE       = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
	// An https URL made only of RFC 3986 characters: no spaces, quotes,
	// angle brackets, backslashes, pipes, braces or backticks, no userinfo.
	reReference = regexp.MustCompile(`^https://[A-Za-z0-9][A-Za-z0-9.-]*(:[0-9]{1,5})?([/?#][A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*)?$`)
)

func validTimestamp(s string) bool {
	if len(s) == 0 || len(s) > MaxTimestampLen || !reTimestamp.MatchString(s) {
		return false
	}
	_, err := time.Parse(time.RFC3339, s)
	return err == nil
}

// ValidCVE reports whether s is a CVE identifier (CVE-YYYY-NNNN, four or
// more digits) of at most MaxCVELen bytes.
func ValidCVE(s string) bool {
	return len(s) <= MaxCVELen && reCVE.MatchString(s)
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

// ValidReference reports whether s is an https URL of at most
// MaxReferenceLen bytes made only of RFC 3986 characters, with a host name
// (no userinfo, no IP literal) and an optional port. It is the inventory's
// reference grammar, so a reference the reader keeps always validates.
func ValidReference(s string) bool {
	return len(s) <= MaxReferenceLen && reReference.MatchString(s)
}

// SanitizeText removes control characters (C0, DEL, C1), Unicode bidi
// controls and other format characters, and invalid UTF-8 from free text so
// it can never drive a terminal. Line breaks and tabs become spaces; runs of
// spaces collapse. It is not an escaping function for HTML or Markdown.
func SanitizeText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	space := false
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		switch {
		case r == utf8.RuneError && size <= 1:
			continue
		case r == '\t' || r == '\n' || r == '\r' || r == ' ' || unicode.Is(unicode.Zs, r):
			if !space && b.Len() > 0 {
				b.WriteByte(' ')
			}
			space = true
			continue
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r):
			continue
		}
		space = false
		b.WriteRune(r)
	}
	return strings.TrimRight(b.String(), " ")
}

// Write serializes ds with the header before "records", one record per line,
// so Read can stream it. Header and records are validated and sanitized as
// Read would; anything invalid is an error and nothing is half-valid. The
// output is bounded by policy.MaxAdvisoryBytes and MaxAdvisoryRecords.
func Write(w io.Writer, ds *model.AdvisoryDataset) error {
	if ds == nil {
		return invalid(-1, "")
	}
	h, err := ValidateHeader(Header{
		Format: ds.Format, Version: ds.Version, Source: ds.Source,
		FeedUpdatedAt: ds.FeedUpdatedAt, FetchedAt: ds.FetchedAt, Attribution: ds.Attribution,
	})
	if err != nil {
		return err
	}
	if len(ds.Records) > policy.MaxAdvisoryRecords {
		return &DatasetError{Kind: ErrDatasetTooLarge, Record: -1}
	}
	cw := &countingWriter{w: w, max: policy.MaxAdvisoryBytes}
	bw := bufio.NewWriterSize(cw, 64<<10)
	var scratch bytes.Buffer
	enc := json.NewEncoder(&scratch)
	enc.SetEscapeHTML(false)
	// put writes literal text followed by the JSON encoding of v without the
	// newline json.Encoder appends.
	put := func(lit string, v any) error {
		scratch.Reset()
		if err := enc.Encode(v); err != nil {
			return err
		}
		_, _ = bw.WriteString(lit)
		_, err := bw.Write(bytes.TrimSuffix(scratch.Bytes(), []byte("\n")))
		return err
	}
	fields := []struct {
		lit string
		v   any
	}{
		{`{"format":`, h.Format},
		{`,"version":`, h.Version},
		{`,"source":`, h.Source},
		{`,"feed_updated_at":`, h.FeedUpdatedAt},
		{`,"fetched_at":`, h.FetchedAt},
		{`,"attribution":`, h.Attribution},
	}
	for _, f := range fields {
		if err := put(f.lit, f.v); err != nil {
			return writeErr(err)
		}
	}
	_, _ = bw.WriteString(`,"records":[`)
	for i := range ds.Records {
		r, err := ValidateRecord(ds.Records[i])
		if err != nil {
			var de *DatasetError
			if errors.As(err, &de) {
				de.Record = i
			}
			return err
		}
		sep := "\n"
		if i > 0 {
			sep = ",\n"
		}
		if err := put(sep, &r); err != nil {
			return writeErr(err)
		}
	}
	_, _ = bw.WriteString("\n]}\n")
	if err := bw.Flush(); err != nil {
		return writeErr(err)
	}
	return nil
}

func writeErr(err error) error {
	if errors.Is(err, errWriteTooLarge) {
		return &DatasetError{Kind: ErrDatasetTooLarge, Record: -1}
	}
	return ErrDatasetWrite
}

var errWriteTooLarge = errors.New("dataset exceeds size limit")

type countingWriter struct {
	w   io.Writer
	n   int64
	max int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	if c.n+int64(len(p)) > c.max {
		return 0, errWriteTooLarge
	}
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}
