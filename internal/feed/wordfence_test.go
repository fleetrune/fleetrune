package feed

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/model"
)

var update = flag.Bool("update", false, "rewrite testdata/advisories/sample-advisories.json")

const (
	sampleFeed     = "../../testdata/advisories/wordfence-sample-feed.json"
	sampleDataset  = "../../testdata/advisories/sample-advisories.json"
	sampleFetchedS = "2026-12-15T00:00:00Z"
)

var sampleFetched = time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)

func convertSample(t *testing.T) (*model.AdvisoryDataset, Stats) {
	t.Helper()
	f, err := os.Open(sampleFeed)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	ds, st, err := ConvertWordfence(f, ConvertOptions{FetchedAt: sampleFetched})
	if err != nil {
		t.Fatal(err)
	}
	return ds, st
}

// TestSampleDataset keeps testdata/advisories/sample-advisories.json equal to
// the converter's output for the sample feed. Regenerate with
// go test ./internal/feed -run TestSampleDataset -update
func TestSampleDataset(t *testing.T) {
	ds, _ := convertSample(t)
	var buf bytes.Buffer
	if err := advisory.Write(&buf, ds); err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile(sampleDataset, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(sampleDataset)
	if err != nil {
		t.Fatalf("%v (run with -update to create it)", err)
	}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("sample-advisories.json is out of date; run go test ./internal/feed -run TestSampleDataset -update")
	}
	// The committed file passes the scanner-side reader.
	n, err := advisory.ReadFile(sampleDataset, advisory.Limits{}, nil, nil)
	if err != nil || n != len(ds.Records) {
		t.Fatalf("reader: n=%d err=%v", n, err)
	}
}

func find(t *testing.T, ds *model.AdvisoryDataset, id, slug string) model.AdvisoryRecord {
	t.Helper()
	for _, r := range ds.Records {
		if strings.HasSuffix(r.ID, id) && r.Slug == slug {
			return r
		}
	}
	t.Fatalf("record %s/%s not found", id, slug)
	return model.AdvisoryRecord{}
}

func TestConvertSampleNormalization(t *testing.T) {
	ds, st := convertSample(t)
	if st.Advisories != 15 || st.Records != 15 || st.Skipped != 3 {
		t.Fatalf("stats = %+v", st)
	}
	if ds.Source != "wordfence" || ds.FetchedAt != sampleFetchedS || ds.FeedUpdatedAt == nil || *ds.FeedUpdatedAt != "2026-12-14T06:00:00Z" {
		t.Fatalf("header = %+v", ds)
	}
	for _, want := range []string{"Vulnerability data: Wordfence Intelligence.", "Copyright 2012-2026 Defiant Inc.", "Defiant hereby grants you",
		"https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/", "Copyright 1999-2026 The MITRE Corporation", "https://www.cve.org/Legal/TermsOfUse"} {
		if !strings.Contains(ds.Attribution, want) {
			t.Errorf("attribution lacks %q", want)
		}
	}
	if strings.Contains(ds.Attribution, "2012-2024") || strings.Index(ds.Attribution, "Defiant") > strings.Index(ds.Attribution, "MITRE") {
		t.Errorf("attribution should keep the newest Defiant notice, Defiant first: %s", ds.Attribution)
	}

	// Order: core, plugins by slug then id, themes.
	var order []string
	for _, r := range ds.Records {
		order = append(order, r.Type+"/"+r.Slug+"/"+r.ID[len(r.ID)-1:])
	}
	wantOrder := []string{"core/wordpress/5", "core/wordpress/9", "core/wordpress/5", "plugin/acme-forms/1", "plugin/acme-forms/2", "plugin/acme-forms/7",
		"plugin/acme-premium/1", "plugin/acme-shop/2", "plugin/acme-shop/6", "plugin/agency-tools/0", "plugin/cache-control/3",
		"plugin/hello-fleet/3", "theme/acme-theme/4", "theme/agency-base/2", "theme/agency-child/4"}
	if !reflect.DeepEqual(order, wantOrder) {
		t.Fatalf("order = %v", order)
	}

	r := find(t, ds, "1", "acme-forms")
	if !reflect.DeepEqual(r.Affected, []model.AffectedRange{{From: "", To: "2.3.1", ToInclusive: true}}) ||
		!reflect.DeepEqual(r.FixedVersions, []string{"2.3.2"}) || r.Severity != model.SeverityMedium || *r.CVSS != 6.1 || *r.CVE != "CVE-2026-90001" ||
		r.Reference != "https://www.wordfence.com/threat-intel/vulnerabilities/id/00000000-0000-4000-8000-000000000001?source=api-prod" {
		t.Errorf("record 1 = %+v", r)
	}
	r = find(t, ds, "2", "acme-forms")
	if !reflect.DeepEqual(r.Affected, []model.AffectedRange{{From: "1.0.0", FromInclusive: true, To: "1.5.0"}}) ||
		!reflect.DeepEqual(r.FixedVersions, []string{"1.5.0", "2.0.0"}) || r.Severity != model.SeverityCritical {
		t.Errorf("record 2/forms = %+v", r)
	}
	r = find(t, ds, "2", "acme-shop")
	if !reflect.DeepEqual(r.Affected, []model.AffectedRange{{From: "1.0.0-beta", FromInclusive: true, To: "3.2.0", ToInclusive: true}}) ||
		!reflect.DeepEqual(r.FixedVersions, []string{"3.2.1"}) {
		t.Errorf("record 2/shop = %+v", r)
	}
	r = find(t, ds, "3", "hello-fleet")
	if !reflect.DeepEqual(r.Affected, []model.AffectedRange{{}}) || len(r.FixedVersions) != 0 || r.FixedVersions == nil || r.CVE != nil || r.CVSS != nil ||
		r.Severity != model.SeverityUnknown ||
		r.Reference != "https://www.wordfence.com/threat-intel/vulnerabilities/wordpress-plugins/hello-fleet/hello-fleet-missing-authorization" {
		t.Errorf("record 3 = %+v", r)
	}
	r = find(t, ds, "4", "acme-theme")
	if r.Type != model.ComponentTheme || !reflect.DeepEqual(r.Affected, []model.AffectedRange{{From: "1.0", To: "1.4", ToInclusive: true}}) {
		t.Errorf("record 4 = %+v", r)
	}
	r = find(t, ds, "5", "wordpress")
	if r.Type != model.ComponentCore || r.Severity != model.SeverityHigh || !reflect.DeepEqual(r.FixedVersions, []string{"6.4.3"}) {
		t.Errorf("record 5 = %+v", r)
	}
	// Several maintained branches: every patched version is kept.
	r = find(t, ds, "15", "wordpress")
	if r.Type != model.ComponentCore || len(r.Affected) != 4 || !reflect.DeepEqual(r.FixedVersions, []string{"3.7.37", "4.7.22", "5.8.3", "6.7.2"}) {
		t.Errorf("record 15 = %+v", r)
	}
	r = find(t, ds, "6", "acme-shop")
	if !reflect.DeepEqual(r.Affected, []model.AffectedRange{{To: "1.9.9", ToInclusive: true}, {From: "2.0.0", FromInclusive: true, To: "2.0.4", ToInclusive: true}}) ||
		!reflect.DeepEqual(r.FixedVersions, []string{"1.9.10", "2.0.5"}) || r.Severity != model.SeverityHigh || r.CVE != nil {
		t.Errorf("record 6 = %+v", r)
	}
	r = find(t, ds, "7", "acme-forms")
	if r.Severity != model.SeverityUnknown || *r.CVSS != 0 || r.Reference != "" ||
		!reflect.DeepEqual(r.Affected, []model.AffectedRange{{To: "3.0.0-beta2"}}) {
		t.Errorf("record 7 = %+v", r)
	}
}

func TestSeverityOf(t *testing.T) {
	f := func(v float64) *float64 { return &v }
	cases := []struct {
		rating string
		score  *float64
		want   string
	}{
		{"Critical", nil, "critical"}, {"HIGH", nil, "high"}, {" medium ", nil, "medium"}, {"Low", f(9.9), "low"},
		{"None", f(0), "unknown"}, {"", f(9.0), "critical"}, {"", f(8.9), "high"}, {"", f(7.0), "high"},
		{"", f(6.9), "medium"}, {"", f(4.0), "medium"}, {"", f(3.9), "low"}, {"", f(0.1), "low"}, {"", f(0), "unknown"},
		{"bogus", nil, "unknown"}, {"", nil, "unknown"},
	}
	for _, c := range cases {
		if got := severityOf(c.rating, c.score); got != c.want {
			t.Errorf("severityOf(%q, %v) = %s, want %s", c.rating, c.score, got, c.want)
		}
	}
}

func TestConvertHostile(t *testing.T) {
	good := `{"u1":{"id":"u1","title":"t","software":[{"type":"plugin","slug":"p","affected_versions":{"*":{"from_version":"*","from_inclusive":true,"to_version":"1.0","to_inclusive":true}},"patched":false,"patched_versions":[]}],"references":[],"cvss":null,"cve":null,"copyrights":null}}`
	cases := []struct {
		name string
		in   string
		max  int64
		want error
	}{
		{"empty", "", 0, ErrFeedInvalid},
		{"array root", `[]`, 0, ErrFeedInvalid},
		{"no advisories", `{}`, 0, ErrFeedInvalid},
		{"no usable record", strings.Replace(good, `"type":"plugin"`, `"type":"other"`, 1), 0, ErrFeedInvalid},
		{"malformed", `{"u1":{"id":`, 0, ErrFeedInvalid},
		{"trailing garbage", good + "x", 0, ErrFeedInvalid},
		{"wrong type", strings.Replace(good, `"title":"t"`, `"title":5`, 1), 0, ErrFeedInvalid},
		{"cvss wrong type", strings.Replace(good, `"cvss":null`, `"cvss":"9.8"`, 1), 0, ErrFeedInvalid},
		{"deep nesting", `{"u1":` + strings.Repeat(`[`, 100) + strings.Repeat(`]`, 100) + `}`, 0, ErrFeedInvalid},
		{"oversized", good, 50, ErrFeedTooLarge},
		{"huge string", `{"u1":{"id":"` + strings.Repeat("a", maxFeedString+1) + `"}}`, 0, ErrFeedInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := ConvertWordfence(strings.NewReader(tc.in), ConvertOptions{FetchedAt: sampleFetched, MaxBytes: tc.max})
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
	ds, st, err := ConvertWordfence(strings.NewReader(good), ConvertOptions{FetchedAt: sampleFetched})
	if err != nil || st.Records != 1 || ds.FeedUpdatedAt != nil || !strings.Contains(ds.Attribution, "Defiant") {
		t.Fatalf("good: %+v %+v %v", ds, st, err)
	}
}

func TestConvertSanitizesAndSkips(t *testing.T) {
	//lint:ignore ST1018 the raw U+202E in this hostile feed sample is the point of the test.
	in := `{
"a":{"id":"bad id","title":"x","software":[{"type":"plugin","slug":"p","affected_versions":{"*":{"from_version":"*","from_inclusive":true,"to_version":"*","to_inclusive":true}},"patched":false,"patched_versions":[]}]},
"b":{"title":"\u001b[31mred‮` + strings.Repeat("y", 400) + `","software":[
  {"type":"plugin","slug":"p","affected_versions":{"x":{"from_version":"1.0","from_inclusive":true,"to_version":"2.0","to_inclusive":false},"y":{"from_version":"1.0","from_inclusive":true,"to_version":"2.0","to_inclusive":false}},"patched":true,"patched_versions":["not a version","2.0","10.0"]},
  {"type":"plugin","slug":"p","affected_versions":{"z":{"from_version":"3.0","from_inclusive":true,"to_version":"3.1","to_inclusive":false}},"patched":true,"patched_versions":["1.5"]},
  {"type":"plugin","slug":"q","affected_versions":{},"patched":false,"patched_versions":[]}],
 "cve":"CVE-2026-1; rm -rf","cvss":{"score":11,"rating":"High"},"references":["javascript:alert(1)","https://www.wordfence.com/threat-intel/vulnerabilities/x\u001b"],
 "copyrights":{"message":"m","defiant":{"notice":"Copyright\u0007 X","license":"L","license_url":"http://insecure"},"evil":"notanobject"}}
}`
	ds, st, err := ConvertWordfence(strings.NewReader(in), ConvertOptions{FetchedAt: sampleFetched})
	if err != nil {
		t.Fatal(err)
	}
	if st.Advisories != 2 || st.Records != 1 || st.Skipped != 2 {
		t.Fatalf("stats = %+v", st)
	}
	r := ds.Records[0]
	if r.ID != "b" || strings.ContainsAny(r.Title, "\x1b\u202e") || len(r.Title) > 300 || r.CVE != nil || r.CVSS != nil ||
		r.Severity != model.SeverityHigh || r.Reference != "" || !reflect.DeepEqual(r.FixedVersions, []string{"1.5", "2.0", "10.0"}) {
		t.Fatalf("record = %+v", r)
	}
	if !reflect.DeepEqual(r.Affected, []model.AffectedRange{{From: "1.0", FromInclusive: true, To: "2.0"}, {From: "3.0", FromInclusive: true, To: "3.1"}}) {
		t.Fatalf("ranges = %+v", r.Affected)
	}
	if ds.Attribution != "Vulnerability data: Wordfence Intelligence. Copyright X. L" {
		t.Fatalf("attribution = %q", ds.Attribution)
	}
	if err := advisory.Write(&bytes.Buffer{}, ds); err != nil {
		t.Fatalf("converted dataset must be writable: %v", err)
	}
}

func TestWriteDatasetFile(t *testing.T) {
	ds, _ := convertSample(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "advisories.json")
	if err := WriteDatasetFile(out, ds); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(out)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, err = %v", fi.Mode(), err)
	}
	// Round trip through the scanner-side reader.
	var got []model.AdvisoryRecord
	if _, err := advisory.ReadFile(out, advisory.Limits{}, nil, func(r *model.AdvisoryRecord) error { got = append(got, *r); return nil }); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, ds.Records) {
		t.Fatalf("round trip differs")
	}
	// Overwrite an existing regular file.
	if err := WriteDatasetFile(out, ds); err != nil {
		t.Fatal(err)
	}
	// Refuse non-regular targets.
	sub := filepath.Join(dir, "sub")
	os.Mkdir(sub, 0o700)
	if err := WriteDatasetFile(sub, ds); !errors.Is(err, ErrOutputNotRegular) {
		t.Fatalf("dir: %v", err)
	}
	link := filepath.Join(dir, "link.json")
	victim := filepath.Join(dir, "victim")
	os.WriteFile(victim, []byte("keep"), 0o600)
	os.Symlink(victim, link)
	if err := WriteDatasetFile(link, ds); !errors.Is(err, ErrOutputNotRegular) {
		t.Fatalf("symlink: %v", err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatal("symlink target modified")
	}
	if err := WriteDatasetFile(filepath.Join(dir, "missing", "x.json"), ds); !errors.Is(err, ErrOutputDir) {
		t.Fatalf("missing dir: %v", err)
	}
	// An invalid dataset leaves no temp file and no output.
	bad := *ds
	bad.Format = "nope"
	badOut := filepath.Join(dir, "bad.json")
	if err := WriteDatasetFile(badOut, &bad); !errors.Is(err, advisory.ErrDatasetInvalid) {
		t.Fatalf("invalid: %v", err)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".fleetrune-advisories-") || e.Name() == "bad.json" {
			t.Fatalf("leftover %s", e.Name())
		}
	}
}

func TestPatchedVersions(t *testing.T) {
	var many []string
	for i := 0; i < advisory.MaxFixedVersions+6; i++ {
		many = append(many, fmt.Sprintf("1.%d", i))
	}
	got, dropped := patchedVersions(many)
	if len(got) != advisory.MaxFixedVersions || got[0] != "1.6" || got[len(got)-1] != fmt.Sprintf("1.%d", advisory.MaxFixedVersions+5) || dropped != 6 {
		t.Fatalf("over the limit the highest versions are kept and the rest counted: %d versions, %d dropped", len(got), dropped)
	}
	if got, dropped := patchedVersions([]string{" 5.8.3 ", "4.7.22", "x", "5.8.3", "6.0"}); !reflect.DeepEqual(got, []string{"4.7.22", "5.8.3", "6.0"}) || dropped != 0 {
		t.Fatalf("got %v, %d dropped", got, dropped)
	}
	if got, _ := patchedVersions(nil); got == nil || len(got) != 0 {
		t.Fatalf("nil input must give [] (JSON array), got %#v", got)
	}
}

// manyBranchFeed is a feed with one plugin advisory of n maintained branches
// 1.0 to 1.(n-1): affected 1.i.0 to 1.i.5, fixed in 1.i.6. Real records have
// up to 102 (Jetpack).
func manyBranchFeed(n int) string {
	var ranges, fixed []string
	for i := 0; i < n; i++ {
		ranges = append(ranges, fmt.Sprintf(`"1.%d.0 - 1.%d.5":{"from_version":"1.%d.0","from_inclusive":true,"to_version":"1.%d.5","to_inclusive":true}`, i, i, i, i))
		fixed = append(fixed, fmt.Sprintf(`"1.%d.6"`, i))
	}
	return `{"u1":{"id":"u1","title":"t","software":[{"type":"plugin","slug":"branchy","affected_versions":{` + strings.Join(ranges, ",") +
		`},"patched":true,"patched_versions":[` + strings.Join(fixed, ",") + `]}]}}`
}

// TestManyBranchesKeepEveryFix: an advisory with 102 branches keeps all 102
// fixes, so a site on an old branch is told its own branch's fix and not the
// oldest one that happened to fit.
func TestManyBranchesKeepEveryFix(t *testing.T) {
	ds, st, err := ConvertWordfence(strings.NewReader(manyBranchFeed(102)), ConvertOptions{FetchedAt: sampleFetched})
	if err != nil || len(ds.Records) != 1 {
		t.Fatalf("err %v, stats %+v", err, st)
	}
	r := ds.Records[0]
	if len(r.Affected) != 102 || len(r.FixedVersions) != 102 || st.FixesDropped != 0 {
		t.Fatalf("%d ranges, %d fixes, %d dropped; want 102, 102, 0", len(r.Affected), len(r.FixedVersions), st.FixesDropped)
	}
	if got := advisory.FixedAbove("plugin", "1.3.2", r.FixedVersions); got == nil || *got != "1.3.6" {
		t.Errorf("fix for 1.3.2 = %v, want its own branch's 1.3.6", got)
	}
	// The file round-trips through the scanner's reader.
	p := filepath.Join(t.TempDir(), "ds.json")
	if err := WriteDatasetFile(p, ds); err != nil {
		t.Fatal(err)
	}
	if n, err := advisory.ReadFile(p, advisory.Limits{}, func(advisory.Header) error { return nil }, func(*model.AdvisoryRecord) error { return nil }); err != nil || n != 1 {
		t.Errorf("read back: %d records, %v", n, err)
	}
}

// TestTooManyFixesAreCounted: past the limit something has to go, and the
// statistics say so (also when the fixes arrive split over duplicate
// software entries).
func TestTooManyFixesAreCounted(t *testing.T) {
	entry := func(from, to int) string {
		var fixed []string
		for i := from; i < to; i++ {
			fixed = append(fixed, fmt.Sprintf(`"1.%d"`, i))
		}
		return `{"type":"plugin","slug":"p","affected_versions":{"* - 1":{"from_version":"*","from_inclusive":true,"to_version":"1","to_inclusive":true}},"patched":true,"patched_versions":[` + strings.Join(fixed, ",") + `]}`
	}
	for name, sw := range map[string]string{
		"one entry":   entry(0, advisory.MaxFixedVersions+10),
		"two entries": entry(0, 700) + "," + entry(700, advisory.MaxFixedVersions+10),
	} {
		ds, st, err := ConvertWordfence(strings.NewReader(`{"u1":{"id":"u1","title":"t","software":[`+sw+`]}}`), ConvertOptions{FetchedAt: sampleFetched})
		if err != nil {
			t.Fatal(err)
		}
		if n := len(ds.Records[0].FixedVersions); n != advisory.MaxFixedVersions || st.FixesDropped != 10 || st.RecordsWithDroppedFixes != 1 {
			t.Errorf("%s: %d fixes kept, stats %+v", name, n, st)
		}
	}
}

// TestTitleEntities: titles carry HTML entities. They are decoded once,
// before sanitizing and length-limiting.
func TestTitleEntities(t *testing.T) {
	for in, want := range map[string]string{
		`Posts &amp; Pages <= 1.0`:               `Posts & Pages <= 1.0`,
		`A &lt;= 1.0 &quot;x&quot; &#039;y&#39;`: `A <= 1.0 "x" 'y'`,
		`twice &amp;lt;b&amp;gt;`:                `twice &lt;b&gt;`,
		`dash &#8211; &#x2014; &hellip;`:         "dash \u2013 \u2014 \u2026",
		`no &nbsp; gap`:                          `no gap`,
		`esc&#27;[31m bell&#x7; c1&#x9b;`:        `esc[31m bell c1` + "\u203a", // HTML maps 0x9b to a visible character
		`bidi&#8238;x&#x2066;y&rlm;&#8203;z`:     `bidixyz`,
		`line&#10;break&NewLine;two`:             `line break two`,
		`query ?a=1&section=2&copy=3 &bogus; &`:  `query ?a=1&section=2&copy=3 &bogus; &`,
		`odd &section; stays`:                    `odd &section; stays`,
		strings.Repeat("&amp;", 400):             strings.Repeat("&", 300),
	} {
		feed, err := json.Marshal(map[string]any{"u1": map[string]any{"id": "u1", "title": in, "software": []any{map[string]any{
			"type": "plugin", "slug": "p", "affected_versions": map[string]any{"*": map[string]any{"from_version": "*", "to_version": "*"}},
		}}}})
		if err != nil {
			t.Fatal(err)
		}
		ds, _, err := ConvertWordfence(bytes.NewReader(feed), ConvertOptions{FetchedAt: sampleFetched})
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if got := ds.Records[0].Title; got != want {
			t.Errorf("title %q = %q, want %q", in, got, want)
		}
	}
}

// TestConvertWhitespaceBound: a feed padded with whitespace between records
// is refused instead of being buffered.
func TestConvertWhitespaceBound(t *testing.T) {
	in := `{"u1":{"id":"u1","title":"t","software":[]},` + strings.Repeat(" ", advisory.MaxSpace+1) + `"u2":{"id":"u2","title":"t","software":[]}}`
	if _, _, err := ConvertWordfence(strings.NewReader(in), ConvertOptions{FetchedAt: sampleFetched}); !errors.Is(err, ErrFeedInvalid) {
		t.Fatalf("err = %v", err)
	}
}

// TestLargestRecordRoundTrips: a record at every per-record limit at once
// (ranges, fixed versions, version length) still fits the reader's byte
// limit for one record.
func TestLargestRecordRoundTrips(t *testing.T) {
	v := func(i int) string { return fmt.Sprintf("%04d.", i) + strings.Repeat("9", 59) }
	r := model.AdvisoryRecord{ID: "u1", Type: "plugin", Slug: "p", Title: strings.Repeat("é", 300), Severity: "high"}
	for i := 0; i < advisory.MaxRangesPerRecord; i++ {
		r.Affected = append(r.Affected, model.AffectedRange{From: v(i), To: v(i), ToInclusive: true})
	}
	for i := 0; i < advisory.MaxFixedVersions; i++ {
		r.FixedVersions = append(r.FixedVersions, v(i+1))
	}
	ds := &model.AdvisoryDataset{Format: "fleetrune-advisories", Version: "1.0", Source: "x", FetchedAt: "2026-12-15T00:00:00Z", Attribution: "x", Records: []model.AdvisoryRecord{r}}
	p := filepath.Join(t.TempDir(), "ds.json")
	if err := WriteDatasetFile(p, ds); err != nil {
		t.Fatal(err)
	}
	n, err := advisory.ReadFile(p, advisory.Limits{}, func(advisory.Header) error { return nil }, func(*model.AdvisoryRecord) error { return nil })
	if err != nil || n != 1 {
		t.Fatalf("%d records, %v", n, err)
	}
}
