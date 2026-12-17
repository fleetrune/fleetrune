package advisory

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

const validHeader = `{"format":"fleetrune-advisories","version":"1.0","source":"wordfence",` +
	`"feed_updated_at":"2026-12-14T06:00:00Z","fetched_at":"2026-12-15T09:00:00Z",` +
	`"attribution":"Test attribution","records":[`

const validRecord = `{"id":"R1","type":"plugin","slug":"acme-forms","title":"XSS in form","cve":"CVE-2026-0001",` +
	`"cvss":6.1,"severity":"medium","affected":[{"from":"","from_inclusive":false,"to":"2.0.0","to_inclusive":false}],` +
	`"fixed_versions":["2.0.0"],"reference":"https://example.test/R1"}`

// doc is a valid dataset with the given records, or with validRecord.
func doc(records ...string) string {
	if len(records) == 0 {
		records = []string{validRecord}
	}
	return validHeader + strings.Join(records, ",\n") + "]}\n"
}

// withRecord returns validRecord with old replaced by new (must occur once).
func withRecord(t *testing.T, old, new string) string {
	t.Helper()
	if strings.Count(validRecord, old) != 1 {
		t.Fatalf("fixture: %q occurs %d times", old, strings.Count(validRecord, old))
	}
	return strings.Replace(validRecord, old, new, 1)
}

func readString(s string, lim Limits) ([]model.AdvisoryRecord, Header, error) {
	var recs []model.AdvisoryRecord
	var hdr Header
	_, err := Read(strings.NewReader(s), lim, func(h Header) error { hdr = h; return nil },
		func(r *model.AdvisoryRecord) error { recs = append(recs, *r); return nil })
	return recs, hdr, err
}

func TestReadValid(t *testing.T) {
	recs, hdr, err := readString(doc(validRecord, withRecord(t, `"id":"R1"`, `"id":"R2"`)), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if hdr.Source != "wordfence" || hdr.FetchedAt != "2026-12-15T09:00:00Z" || hdr.FeedUpdatedAt == nil {
		t.Fatalf("header = %+v", hdr)
	}
	if len(recs) != 2 || recs[0].ID != "R1" || recs[1].ID != "R2" {
		t.Fatalf("records = %+v", recs)
	}
	r := recs[0]
	if r.CVSS == nil || *r.CVSS != 6.1 || r.CVE == nil || *r.CVE != "CVE-2026-0001" || !reflect.DeepEqual(r.FixedVersions, []string{"2.0.0"}) {
		t.Fatalf("record = %+v", r)
	}
	if len(r.Affected) != 1 || r.Affected[0].To != "2.0.0" || r.Affected[0].ToInclusive {
		t.Fatalf("affected = %+v", r.Affected)
	}
}

const noRecords = validHeader + "]}\n"

// A dataset that says nothing would pass for a world without vulnerabilities.
func TestReadRefusesNoRecords(t *testing.T) {
	called := false
	if _, err := Read(strings.NewReader(noRecords), Limits{}, nil, func(*model.AdvisoryRecord) error { called = true; return nil }); !errors.Is(err, ErrDatasetInvalid) || !IsEmpty(err) || called {
		t.Errorf("Read: %v", err)
	}
	if err := Write(io.Discard, composerDataset()); !IsEmpty(err) {
		t.Errorf("Write: %v", err)
	}
	if _, _, err := readString(doc(), Limits{}); err != nil || IsEmpty(errors.New("x")) {
		t.Errorf("one record: %v", err)
	}
}

func TestReadNulls(t *testing.T) {
	s := strings.Replace(doc(), `"feed_updated_at":"2026-12-14T06:00:00Z"`, `"feed_updated_at":null`, 1)
	recs, hdr, err := readString(s, Limits{})
	if err != nil || len(recs) != 1 || hdr.FeedUpdatedAt != nil {
		t.Fatalf("recs=%v hdr=%+v err=%v", recs, hdr, err)
	}
	r := withRecord(t, `"cve":"CVE-2026-0001","cvss":6.1`, `"cvss":null,"cve":null`)
	r = strings.Replace(r, `"fixed_versions":["2.0.0"]`, `"fixed_versions":[]`, 1)
	recs, _, err = readString(doc(r), Limits{})
	if err != nil || recs[0].CVE != nil || recs[0].CVSS != nil || recs[0].FixedVersions == nil || len(recs[0].FixedVersions) != 0 {
		t.Fatalf("recs=%+v err=%v", recs, err)
	}
}

func TestReadSanitizes(t *testing.T) {
	cases := []struct {
		name, old, new string
		check          func(model.AdvisoryRecord) bool
	}{
		{"ansi title", `"title":"XSS in form"`, `"title":"\u001b[31mRED\u001b[0m \u0007bell"`,
			func(r model.AdvisoryRecord) bool { return r.Title == "[31mRED[0m bell" }},
		{"c1 and bidi", `"title":"XSS in form"`, `"title":"a\u009bb\u202ec\u2066d\u200be"`,
			func(r model.AdvisoryRecord) bool { return r.Title == "abcde" }},
		{"newlines", `"title":"XSS in form"`, `"title":"line1\r\nline2\tend  "`,
			func(r model.AdvisoryRecord) bool { return r.Title == "line1 line2 end" }},
		{"invalid utf8 title", `"title":"XSS in form"`, "\"title\":\"ok\xff\xfeok\"",
			func(r model.AdvisoryRecord) bool { return r.Title == "ok\ufffd\ufffdok" || r.Title == "okok" }},
		{"http reference", `"reference":"https://example.test/R1"`, `"reference":"http://example.test/R1"`,
			func(r model.AdvisoryRecord) bool { return r.Reference == "" }},
		{"javascript reference", `"reference":"https://example.test/R1"`, `"reference":"javascript:alert(1)"`,
			func(r model.AdvisoryRecord) bool { return r.Reference == "" }},
		{"escape in reference", `"reference":"https://example.test/R1"`, `"reference":"https://example.test/\u001b]8;;x"`,
			func(r model.AdvisoryRecord) bool { return r.Reference == "" }},
		{"space in reference", `"reference":"https://example.test/R1"`, `"reference":"https://example.test/a b"`,
			func(r model.AdvisoryRecord) bool { return r.Reference == "" }},
		{"userinfo reference", `"reference":"https://example.test/R1"`, `"reference":"https://user@evil.test/"`,
			func(r model.AdvisoryRecord) bool { return r.Reference == "" }},
		{"long reference", `"reference":"https://example.test/R1"`, `"reference":"https://example.test/` + strings.Repeat("a", MaxReferenceLen) + `"`,
			func(r model.AdvisoryRecord) bool { return r.Reference == "" }},
		{"empty reference", `"reference":"https://example.test/R1"`, `"reference":""`,
			func(r model.AdvisoryRecord) bool { return r.Reference == "" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			recs, _, err := readString(doc(withRecord(t, tc.old, tc.new)), Limits{})
			if err != nil {
				t.Fatal(err)
			}
			if !tc.check(recs[0]) {
				t.Fatalf("record = %+v", recs[0])
			}
			for _, c := range recs[0].Title {
				if c < 0x20 || (c >= 0x7f && c < 0xa0) {
					t.Fatalf("control character %U survived", c)
				}
			}
		})
	}
}

func TestReadAttributionSanitized(t *testing.T) {
	s := strings.Replace(doc(), `"attribution":"Test attribution"`, `"attribution":"Copyright\u001b[2J Defiant"`, 1)
	_, hdr, err := readString(s, Limits{})
	if err != nil || hdr.Attribution != "Copyright[2J Defiant" {
		t.Fatalf("hdr=%q err=%v", hdr.Attribution, err)
	}
}

func TestReadHostile(t *testing.T) {
	const marker = "EVILMARKER"
	nested := strings.Repeat("[", 10000) + strings.Repeat("]", 10000)
	cases := []struct {
		name string
		in   string
		want error
	}{
		{"empty file", "", ErrDatasetInvalid},
		{"not json", "hello " + marker, ErrDatasetInvalid},
		{"array root", `[]`, ErrDatasetInvalid},
		{"wrong format", strings.Replace(doc(), `"fleetrune-advisories"`, `"`+marker+`"`, 1), ErrDatasetInvalid},
		{"wrong major version", strings.Replace(doc(), `"version":"1.0"`, `"version":"2.0"`, 1), ErrDatasetInvalid},
		{"version not string", strings.Replace(doc(), `"version":"1.0"`, `"version":1.0`, 1), ErrDatasetInvalid},
		{"bad source", strings.Replace(doc(), `"source":"wordfence"`, `"source":"Word Fence"`, 1), ErrDatasetInvalid},
		{"bad fetched_at", strings.Replace(doc(), `"2026-12-15T09:00:00Z"`, `"yesterday"`, 1), ErrDatasetInvalid},
		{"empty attribution", strings.Replace(doc(), `"Test attribution"`, `"\u0000"`, 1), ErrDatasetInvalid},
		{"long attribution", strings.Replace(doc(), `"Test attribution"`, `"`+strings.Repeat("a", MaxAttributionLen+1)+`"`, 1), ErrDatasetInvalid},
		{"unknown header field", strings.Replace(doc(), `"source":`, `"`+marker+`":1,"source":`, 1), ErrDatasetInvalid},
		{"duplicate header field", strings.Replace(doc(), `"source":"wordfence"`, `"source":"wordfence","source":"other"`, 1), ErrDatasetInvalid},
		{"missing header field", strings.Replace(doc(), `"attribution":"Test attribution",`, ``, 1), ErrDatasetInvalid},
		{"header after records", strings.Replace(doc(validRecord), `]}`, `],"extra":1}`, 1), ErrDatasetInvalid},
		{"no records", strings.Replace(noRecords, `,"records":[]}`, `}`, 1), ErrDatasetInvalid},
		{"records not array", strings.Replace(noRecords, `"records":[]`, `"records":{}`, 1), ErrDatasetInvalid},
		{"unknown record field", doc(withRecord(t, `"id":"R1"`, `"id":"R1","`+marker+`":"x"`)), ErrDatasetInvalid},
		{"duplicate record field", doc(withRecord(t, `"id":"R1"`, `"id":"R1","id":"R2"`)), ErrDatasetInvalid},
		{"missing record field", doc(withRecord(t, `"cve":"CVE-2026-0001",`, ``)), ErrDatasetInvalid},
		{"record not object", doc(`"x"`), ErrDatasetInvalid},
		{"unknown range field", doc(withRecord(t, `"to_inclusive":false`, `"to_inclusive":false,"x":1`)), ErrDatasetInvalid},
		{"missing range field", doc(withRecord(t, `,"to_inclusive":false`, ``)), ErrDatasetInvalid},
		{"empty affected", doc(withRecord(t, `[{"from":"","from_inclusive":false,"to":"2.0.0","to_inclusive":false}]`, `[]`)), ErrDatasetInvalid},
		{"bad type", doc(withRecord(t, `"type":"plugin"`, `"type":"library"`)), ErrDatasetInvalid},
		{"traversal slug", doc(withRecord(t, `"slug":"acme-forms"`, `"slug":"../etc"`)), ErrDatasetInvalid},
		{"slug with space", doc(withRecord(t, `"slug":"acme-forms"`, `"slug":"acme forms"`)), ErrDatasetInvalid},
		{"core slug", doc(withRecord(t, `"type":"plugin","slug":"acme-forms"`, `"type":"core","slug":"acme-forms"`)), ErrDatasetInvalid},
		{"bad severity", doc(withRecord(t, `"severity":"medium"`, `"severity":"urgent"`)), ErrDatasetInvalid},
		{"cvss too high", doc(withRecord(t, `"cvss":6.1`, `"cvss":10.5`)), ErrDatasetInvalid},
		{"cvss negative", doc(withRecord(t, `"cvss":6.1`, `"cvss":-1`)), ErrDatasetInvalid},
		{"cvss string", doc(withRecord(t, `"cvss":6.1`, `"cvss":"6.1"`)), ErrDatasetInvalid},
		{"cvss huge exponent", doc(withRecord(t, `"cvss":6.1`, `"cvss":1e999`)), ErrDatasetInvalid},
		{"long number literal", doc(withRecord(t, `"cvss":6.1`, `"cvss":`+strings.Repeat("1", 100))), ErrDatasetInvalid},
		{"id with space", doc(withRecord(t, `"id":"R1"`, `"id":"R 1"`)), ErrDatasetInvalid},
		{"empty id", doc(withRecord(t, `"id":"R1"`, `"id":""`)), ErrDatasetInvalid},
		{"cve control char", doc(withRecord(t, `"CVE-2026-0001"`, `"CVE-2026\u001b0001"`)), ErrDatasetInvalid},
		// The inventory accepts only CVE-YYYY-NNNN..., so the reader does too.
		{"cve grammar", doc(withRecord(t, `"CVE-2026-0001"`, `"GHSA-xxxx-yyyy"`)), ErrDatasetInvalid},
		{"cve too long", doc(withRecord(t, `"CVE-2026-0001"`, `"CVE-2026-`+strings.Repeat("1", 24)+`"`)), ErrDatasetInvalid},
		{"fetched_at not UTC", strings.Replace(doc(validRecord), `"2026-12-15T09:00:00Z"`, `"2026-12-15T11:00:00+02:00"`, 1), ErrDatasetInvalid},
		{"title too long", doc(withRecord(t, `"XSS in form"`, `"`+strings.Repeat("t", policy.MaxTitleLen+1)+`"`)), ErrDatasetInvalid},
		{"giant string", doc(withRecord(t, `"XSS in form"`, `"`+strings.Repeat("A", 200<<10)+`"`)), ErrDatasetInvalid},
		{"bad range bound", doc(withRecord(t, `"to":"2.0.0"`, `"to":"2.0 beta"`)), ErrDatasetInvalid},
		{"wildcard range bound", doc(withRecord(t, `"to":"2.0.0"`, `"to":"*"`)), ErrDatasetInvalid},
		{"bad fixed version", doc(withRecord(t, `"fixed_versions":["2.0.0"]`, `"fixed_versions":["next"]`)), ErrDatasetInvalid},
		{"fixed versions null", doc(withRecord(t, `"fixed_versions":["2.0.0"]`, `"fixed_versions":null`)), ErrDatasetInvalid},
		{"fixed versions string", doc(withRecord(t, `"fixed_versions":["2.0.0"]`, `"fixed_versions":"2.0.0"`)), ErrDatasetInvalid},
		{"fixed versions too many", doc(withRecord(t, `"fixed_versions":["2.0.0"]`, `"fixed_versions":[`+strings.Repeat(`"1.0",`, MaxFixedVersions)+`"2.0"]`)), ErrDatasetInvalid},
		{"old fixed_version field", doc(withRecord(t, `"fixed_versions":["2.0.0"]`, `"fixed_version":"2.0.0"`)), ErrDatasetInvalid},
		{"whitespace run", doc(withRecord(t, `"fixed_versions":`, `"fixed_versions":`+strings.Repeat(" ", MaxSpace+1))), ErrDatasetInvalid},
		{"inclusive not bool", doc(withRecord(t, `"to_inclusive":false`, `"to_inclusive":"false"`)), ErrDatasetInvalid},
		{"deeply nested", strings.Replace(noRecords, `"records":[]`, `"records":[`+nested+`]`, 1), ErrDatasetInvalid},
		{"nested value in field", doc(withRecord(t, `"title":"XSS in form"`, `"title":{"a":[1]}`)), ErrDatasetInvalid},
		{"truncated", doc(validRecord)[:len(doc(validRecord))/2], ErrDatasetInvalid},
		{"truncated after records", strings.TrimSuffix(doc(validRecord), "}\n"), ErrDatasetInvalid},
		{"trailing garbage", doc(validRecord) + marker, ErrDatasetInvalid},
		{"second document", doc(validRecord) + doc(validRecord), ErrDatasetInvalid},
		{"trailing comma", strings.Replace(doc(validRecord), `}]}`, `},]}`, 1), ErrDatasetInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := readString(tc.in, Limits{})
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			var de *DatasetError
			if !errors.As(err, &de) {
				t.Fatalf("err %T is not *DatasetError", err)
			}
			if strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), "AAAA") {
				t.Fatalf("error echoes dataset content: %v", err)
			}
		})
	}
}

func TestReadLimits(t *testing.T) {
	s := doc(validRecord, withRecord(t, `"id":"R1"`, `"id":"R2"`), withRecord(t, `"id":"R1"`, `"id":"R3"`))
	if _, _, err := readString(s, Limits{MaxBytes: int64(len(s))}); err != nil {
		t.Fatalf("exact size: %v", err)
	}
	if _, _, err := readString(s, Limits{MaxBytes: int64(len(s) - 1)}); !errors.Is(err, ErrDatasetTooLarge) {
		t.Fatalf("oversized: %v", err)
	}
	if _, _, err := readString(s, Limits{MaxRecords: 3}); err != nil {
		t.Fatalf("exact records: %v", err)
	}
	if _, _, err := readString(s, Limits{MaxRecords: 2}); !errors.Is(err, ErrDatasetTooLarge) {
		t.Fatalf("too many records: %v", err)
	}
	// Limits can only be lowered.
	if l := (Limits{MaxBytes: 1 << 40, MaxRecords: 1 << 30}).withDefaults(); l.MaxBytes != policy.MaxAdvisoryBytes || l.MaxRecords != policy.MaxAdvisoryRecords {
		t.Fatalf("limits raised: %+v", l)
	}
	// A record over the per-record raw size is refused even when the file fits.
	many := `[` + strings.Repeat(`{"from":"1.0","from_inclusive":true,"to":"2.0","to_inclusive":true},`, MaxRangesPerRecord+1)
	many = strings.TrimSuffix(many, ",") + `]`
	r := withRecord(t, `[{"from":"","from_inclusive":false,"to":"2.0.0","to_inclusive":false}]`, many)
	if _, _, err := readString(doc(r), Limits{}); !errors.Is(err, ErrDatasetInvalid) {
		t.Fatalf("too many ranges: %v", err)
	}
}

func TestReadFile(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "ok.json")
	if err := os.WriteFile(good, []byte(doc(validRecord)), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := ReadFile(good, Limits{}, nil, nil); err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if _, err := ReadFile(good, Limits{MaxBytes: 10}, nil, nil); !errors.Is(err, ErrDatasetTooLarge) {
		t.Fatalf("stat size limit: %v", err)
	}
	missing := filepath.Join(dir, "missing.json")
	if _, err := ReadFile(missing, Limits{}, nil, nil); !errors.Is(err, ErrDatasetUnreadable) || strings.Contains(err.Error(), dir) {
		t.Fatalf("missing: %v", err)
	}
	if _, err := ReadFile(dir, Limits{}, nil, nil); !errors.Is(err, ErrDatasetUnreadable) {
		t.Fatalf("directory: %v", err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(link, Limits{}, nil, nil); !errors.Is(err, ErrDatasetUnreadable) {
		t.Fatalf("symlink: %v", err)
	}
	// The FIFO case is in dataset_unix_test.go (syscall.Mkfifo is Unix-only).
}

func TestReadCallbackError(t *testing.T) {
	stop := errors.New("stop")
	_, err := Read(strings.NewReader(doc(validRecord)), Limits{}, nil, func(*model.AdvisoryRecord) error { return stop })
	if err != stop {
		t.Fatalf("err = %v", err)
	}
	_, err = Read(strings.NewReader(doc(validRecord)), Limits{}, func(Header) error { return stop }, nil)
	if err != stop {
		t.Fatalf("err = %v", err)
	}
}

type failingReader struct{ n int }

func (f *failingReader) Read(p []byte) (int, error) {
	if f.n <= 0 {
		return 0, errors.New("disk on fire /secret/path")
	}
	s := doc(validRecord)
	n := copy(p, s[:min(len(s), f.n)])
	f.n = 0
	return n, nil
}

func TestReadIOError(t *testing.T) {
	_, err := Read(&failingReader{n: 40}, Limits{}, nil, nil)
	if !errors.Is(err, ErrDatasetUnreadable) || strings.Contains(err.Error(), "secret") {
		t.Fatalf("err = %v", err)
	}
}

func sampleDataset() *model.AdvisoryDataset {
	cvss := 9.8
	return &model.AdvisoryDataset{
		Format: model.AdvisoryDatasetFormat, Version: model.AdvisoryDatasetVersion, Source: "wordfence",
		FeedUpdatedAt: model.Str("2026-12-14T06:00:00Z"), FetchedAt: "2026-12-15T09:00:00Z",
		Attribution: "Copyright Example",
		Records: []model.AdvisoryRecord{
			{ID: "A", Type: model.ComponentCore, Slug: "wordpress", Title: "Core bug", Severity: model.SeverityHigh,
				Affected:      []model.AffectedRange{{From: "6.0", FromInclusive: true, To: "6.4.2", ToInclusive: true}},
				FixedVersions: []string{"6.4.3"}, Reference: "https://example.test/A"},
			{ID: "B", Type: model.ComponentPlugin, Slug: "acme-forms", Title: "Forms <script>\x1b[2J", CVE: model.Str("CVE-2026-0001"),
				CVSS: &cvss, Severity: model.SeverityCritical,
				Affected:      []model.AffectedRange{{To: "2.0.0"}, {From: "3.0", FromInclusive: true, To: "3.1"}},
				FixedVersions: []string{"3.1.1", "2.0.0", "2.0.0"}, Reference: "http://insecure.test/B"},
		},
	}
}

func TestWriteRoundTrip(t *testing.T) {
	ds := sampleDataset()
	var buf bytes.Buffer
	if err := Write(&buf, ds); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(buf.String(), `{"format":"fleetrune-advisories","version":"1.0","source":"wordfence","feed_updated_at":`) {
		t.Fatalf("header order: %.120s", buf.String())
	}
	if strings.Count(buf.String(), "\n") != 4 { // header line, two records, closing
		t.Fatalf("expected one record per line:\n%s", buf.String())
	}
	recs, hdr, err := readString(buf.String(), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if hdr.Attribution != ds.Attribution || *hdr.FeedUpdatedAt != *ds.FeedUpdatedAt {
		t.Fatalf("header = %+v", hdr)
	}
	want := ds.Records
	want[1].Title = "Forms <script>[2J"                // sanitized
	want[1].Reference = ""                             // not https
	want[1].FixedVersions = []string{"2.0.0", "3.1.1"} // sorted, duplicates dropped
	if !reflect.DeepEqual(recs, want) {
		t.Fatalf("round trip:\n got %+v\nwant %+v", recs, want)
	}
	// Writing what was read reproduces the bytes.
	var again bytes.Buffer
	ds.Records = recs
	if err := Write(&again, ds); err != nil || again.String() != buf.String() {
		t.Fatalf("not idempotent: %v", err)
	}
}

func TestWriteRejectsInvalid(t *testing.T) {
	ds := sampleDataset()
	ds.Records[1].Severity = "bogus"
	if err := Write(&bytes.Buffer{}, ds); !errors.Is(err, ErrDatasetInvalid) {
		t.Fatalf("err = %v", err)
	}
	ds = sampleDataset()
	ds.Format = "x"
	if err := Write(&bytes.Buffer{}, ds); !errors.Is(err, ErrDatasetInvalid) {
		t.Fatalf("err = %v", err)
	}
	if err := Write(&bytes.Buffer{}, nil); !errors.Is(err, ErrDatasetInvalid) {
		t.Fatalf("err = %v", err)
	}
	if err := Write(errWriter{}, sampleDataset()); !errors.Is(err, ErrDatasetWrite) || strings.Contains(err.Error(), "secret") {
		t.Fatalf("err = %v", err)
	}
}

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, errors.New("write /secret/path: no space") }

func FuzzDatasetRead(f *testing.F) {
	f.Add([]byte(doc(validRecord)))
	f.Add([]byte(doc()))
	var buf bytes.Buffer
	_ = Write(&buf, sampleDataset())
	f.Add(buf.Bytes())
	f.Add([]byte(`{"format":"fleetrune-advisories","records":[[[[[[[]]]]]]]}`))
	f.Add([]byte(doc(withRecordF(`"title":"XSS in form"`, `"title":"\u001b\u202e\u0000"`))))
	f.Fuzz(func(t *testing.T, data []byte) {
		lim := Limits{MaxBytes: 1 << 20, MaxRecords: 1000}
		var recs []model.AdvisoryRecord
		var hdr Header
		n, err := Read(bytes.NewReader(data), lim, func(h Header) error { hdr = h; return nil },
			func(r *model.AdvisoryRecord) error { recs = append(recs, *r); return nil })
		if n > lim.MaxRecords {
			t.Fatalf("read %d records over limit", n)
		}
		if err != nil {
			if !errors.Is(err, ErrDatasetInvalid) && !errors.Is(err, ErrDatasetTooLarge) && !errors.Is(err, ErrDatasetUnreadable) {
				t.Fatalf("uncontrolled error: %v", err)
			}
			return
		}
		// A dataset that reads cleanly must write and read back unchanged.
		ds := &model.AdvisoryDataset{Format: hdr.Format, Version: hdr.Version, Source: hdr.Source,
			FeedUpdatedAt: hdr.FeedUpdatedAt, FetchedAt: hdr.FetchedAt, Attribution: hdr.Attribution, Records: recs}
		var out bytes.Buffer
		if err := Write(&out, ds); err != nil {
			t.Fatalf("rewrite: %v", err)
		}
		back, _, err := readString(out.String(), lim)
		if err != nil {
			t.Fatalf("reread: %v", err)
		}
		if len(back) != len(recs) {
			t.Fatalf("reread %d records, want %d", len(back), len(recs))
		}
		for i := range back {
			if !reflect.DeepEqual(normalizeNil(back[i]), normalizeNil(recs[i])) {
				t.Fatalf("record %d changed:\n%+v\n%+v", i, back[i], recs[i])
			}
		}
	})
}

func withRecordF(old, new string) string { return strings.Replace(validRecord, old, new, 1) }

func normalizeNil(r model.AdvisoryRecord) model.AdvisoryRecord {
	if r.Affected == nil {
		r.Affected = []model.AffectedRange{}
	}
	return r
}
