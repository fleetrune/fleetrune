package feed

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/model"
)

const (
	osvSampleDir     = "../../testdata/advisories/osv-sample"
	osvSampleDataset = "../../testdata/advisories/sample-composer-advisories.json"
)

// entry is one file of a ZIP archive, in the order it is written.
type entry struct{ name, body string }

func zipOf(t testing.TB, entries ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, e := range entries {
		f, err := w.Create(e.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(f, e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func osvSample(t testing.TB) []byte {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(osvSampleDir, "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no sample records: %v", err)
	}
	var es []entry
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		es = append(es, entry{filepath.Base(f), string(b)})
	}
	return zipOf(t, es...)
}

func convertOSV(t testing.TB, data []byte) (*model.AdvisoryDataset, Stats, error) {
	t.Helper()
	return ConvertOSV(bytes.NewReader(data), ConvertOptions{FetchedAt: sampleFetched})
}

// TestOSVSampleDataset keeps testdata/advisories/sample-composer-advisories.json
// equal to the converter's output for the sample records. Regenerate with
// go test ./internal/feed -run TestOSVSampleDataset -update
func TestOSVSampleDataset(t *testing.T) {
	ds, st, err := convertOSV(t, osvSample(t))
	if err != nil {
		t.Fatal(err)
	}
	if want := (Stats{Advisories: 9, Records: 8, Withdrawn: 1, OtherSources: 1}); st != want {
		t.Errorf("stats %+v, want %+v", st, want)
	}
	if ds.Source != "osv-packagist" || ds.Version != "1.1" || ds.Covers != "composer" || *ds.FeedUpdatedAt != "2026-12-14T05:00:00Z" || ds.FetchedAt != sampleFetchedS {
		t.Errorf("header %+v", ds)
	}
	for _, credit := range []string{"GitHub Advisory Database", "CC BY 4.0", "https://creativecommons.org/licenses/by/4.0/", "converted by FleetRune", "OpenSSF", "Apache License 2.0"} {
		if !strings.Contains(ds.Attribution, credit) {
			t.Errorf("the attribution does not say %q", credit)
		}
	}
	var buf bytes.Buffer
	if err := advisory.Write(&buf, ds); err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile(osvSampleDataset, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(osvSampleDataset)
	if err != nil {
		t.Fatalf("%v (run with -update to create it)", err)
	}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatal("sample-composer-advisories.json is out of date; run go test ./internal/feed -run TestOSVSampleDataset -update")
	}
	if n, err := advisory.ReadFile(osvSampleDataset, advisory.Limits{}, nil, nil); err != nil || n != len(ds.Records) {
		t.Fatalf("reader: n=%d err=%v", n, err)
	}
}

// osvOne converts an archive with one record made of the given fields.
func osvOne(t testing.TB, fields string) ([]model.AdvisoryRecord, Stats) {
	t.Helper()
	ds, st, err := convertOSV(t, zipOf(t, entry{"a.json", `{"id":"GHSA-test",` + fields + `}`}))
	if err != nil {
		t.Fatalf("%s: %v", fields, err)
	}
	return ds.Records, st
}

func packagist(name, rest string) string {
	return `{"package":{"ecosystem":"Packagist","name":"` + name + `"},` + rest + `}`
}

func ecosystem(events string) string {
	return `"ranges":[{"type":"ECOSYSTEM","events":[` + events + `]}]`
}

// TestOSVBoundaries follows records in the true format through the dataset to
// the match, at the versions around every bound. The first is CVE-2024-37297,
// which affects woocommerce/woocommerce on two branches. As in Composer, a
// pre-release of the first affected version is affected too.
func TestOSVBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, affected string
		want           map[string]string // version -> the fixed version, "" = none known, "-" = not affected, "?" = undetermined
	}{
		{
			"two affected entries for one package",
			packagist("woocommerce/woocommerce", ecosystem(`{"introduced":"8.8.0"},{"fixed":"8.8.5"}`)) + "," +
				packagist("woocommerce/woocommerce", ecosystem(`{"introduced":"8.9.0"},{"fixed":"8.9.3"}`)),
			map[string]string{"8.7.9": "-", "8.8.0": "8.8.5", "v8.8.4": "8.8.5", "8.8.5": "-", "8.8.6": "-", "8.9.0-beta.1": "8.9.3", "8.9.0": "8.9.3", "8.9.2": "8.9.3", "8.9.3": "-", "9.0.0": "-", "dev-trunk": "?", "8.8.x-dev": "?"},
		},
		{
			"one range with two intervals",
			packagist("woocommerce/woocommerce", ecosystem(`{"introduced":"1.0.0"},{"fixed":"1.4.2"},{"introduced":"2.0.0"},{"fixed":"2.1.0"}`)),
			map[string]string{"0.9": "-", "1.0": "1.4.2", "1.4.1.9": "1.4.2", "1.4.2": "-", "2.0.0-RC1": "2.1.0", "2.0.0": "2.1.0", "2.1.0-RC2": "2.1.0", "2.1": "-"},
		},
		{
			"last affected",
			packagist("woocommerce/woocommerce", ecosystem(`{"introduced":"0"},{"last_affected":"2.2.0"}`)),
			map[string]string{"0.0.1-alpha": "", "2.2.0": "", "2.2": "", "2.2.0-patch1": "-", "2.2.1": "-"},
		},
		{
			"no end", packagist("woocommerce/woocommerce", ecosystem(`{"introduced":"3.0"}`)),
			map[string]string{"2.9.9": "-", "3.0.0": "", "99.0": ""},
		},
		{
			"listed versions only", packagist("WooCommerce/WooCommerce", `"versions":["5.0.2","v5.1.0-beta1"]`),
			map[string]string{"5.0.1": "-", "v5.0.2": "", "5.0.2.0": "", "5.1.0-b1": "", "5.1.0": "-"},
		},
		{
			"a version outside the range is listed", packagist("woocommerce/woocommerce", ecosystem(`{"introduced":"0"},{"fixed":"1.0"}`)+`,"versions":["0.9","1.5"]`),
			map[string]string{"0.9": "1.0", "1.0": "-", "1.4": "-", "1.5": "", "1.6": "-"},
		},
		{
			"wildcards", packagist("woocommerce/woocommerce", `"versions":["1.2.*","v3.*"]`),
			map[string]string{"1.1.9": "-", "1.2": "", "1.2.99": "", "1.3.0-dev": "-", "1.3.0-beta1": "-", "1.3": "-", "2.9": "-", "3.0": "", "3.99.1": "", "4.0.0-alpha1": "-"},
		},
		{
			"the fixed version is listed with a build number",
			packagist("woocommerce/woocommerce", ecosystem(`{"introduced":"0"},{"fixed":"8.0.2"}`)+`,"versions":["8.0.1+b1","8.0.2+b1"]`),
			map[string]string{"8.0.1+b1": "8.0.2", "8.0.2+b1": "-", "8.0.2": "-"},
		},
		{
			"an entry that lists only a branch",
			packagist("woocommerce/woocommerce", ecosystem(`{"introduced":"0"},{"fixed":"1.0"}`)) + "," + packagist("woocommerce/woocommerce", `"versions":["2.x-dev"]`),
			map[string]string{"0.9": "1.0", "1.0": "-", "2.x-dev": "?"},
		},
		{"every version", packagist("woocommerce/woocommerce", `"versions":["*"]`), map[string]string{"0.1": "", "dev-trunk": ""}},
		{
			"one entry that cannot be compared",
			packagist("woocommerce/woocommerce", ecosystem(`{"introduced":"0"},{"fixed":"1.3.0r4"}`)) + "," +
				packagist("woocommerce/woocommerce", ecosystem(`{"introduced":"2.0"},{"fixed":"2.5"}`)),
			map[string]string{"1.0": "?", "2.1": "2.5", "2.5": "?"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ds, _, err := convertOSV(t, zipOf(t, entry{"a.json", `{"id":"GHSA-test","affected":[` + tc.affected + `]}`}))
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "ds.json")
			if err := WriteDatasetFile(path, ds); err != nil {
				t.Fatal(err)
			}
			for version, want := range tc.want {
				inv := &model.Inventory{Composer: []model.ComposerPackage{{Name: "woocommerce/woocommerce", Version: version, Group: model.ComposerRuntime}}}
				inv.Extend()
				if _, err := advisory.Match([]string{path}, inv, advisory.Options{Now: sampleFetched}); err != nil {
					t.Fatal(err)
				}
				got := "-"
				switch {
				case len(inv.Findings) == 1 && inv.Findings[0].FixedVersion == nil:
					got = ""
				case len(inv.Findings) == 1:
					got = *inv.Findings[0].FixedVersion
				case len(inv.Findings) > 1:
					got = "more than one finding"
				case len(inv.ComposerAdvisories.Undetermined) == 1:
					got = "?"
				}
				if got != want {
					t.Errorf("%s: %q, want %q", version, got, want)
				}
			}
		})
	}
}

// TestOSVEvents: ranges whose events are in an unusual order, or say nothing.
func TestOSVEvents(t *testing.T) {
	for _, tc := range []struct{ events, want, fixed string }{
		{`{"fixed":"2.0"},{"introduced":"1.0"}`, "[1.0 2.0)", "2.0"},
		{`{"introduced":"2.0"},{"introduced":"0"},{"fixed":"2.5"},{"fixed":"1.0"}`, "( 1.0) [2.0 2.5)", "2.5 1.0"},
		{`{"introduced":"1.0"},{"introduced":"1.5"},{"fixed":"2.0"}`, "[1.0 2.0)", "2.0"},
		{`{"introduced":"1.0"},{"last_affected":"1.0"}`, "[1.0 1.0]", ""},
		{`{"last_affected":"1.0"},{"introduced":"1.0"}`, "[1.0 1.0]", ""},
		{`{"introduced":"0"},{"fixed":"1.0"},{"introduced":"1.0"},{"fixed":"2.0"}`, "( 1.0) [1.0 2.0)", "1.0 2.0"},
		{`{"introduced":"0"},{"limit":"*"}`, "( )", ""},
		{`{"introduced":"0"},{"limit":"3.0"}`, "( 3.0)", ""},
		{`{"introduced":" 1.0 "},{"fixed":"v1.1"}`, "[1.0 v1.1)", "v1.1"},
		// Not usable: the record is marked as incomplete.
		{``, "no", ""},
		{`{}`, "no", ""},
		{`{"fixed":"1.0"}`, "no", ""},
		{`{"introduced":"1.0"},{"fixed":"1.0"}`, "no", ""},
		{`{"introduced":""},{"fixed":"1.0"}`, "no", ""},
		{`{"introduced":"0"},{"fixed":"dev-main"}`, "no", ""},
		{`{"introduced":"0"},{"last_affected":"2024.92.x-dev"}`, "no", ""},
		{`{"introduced":"0","fixed":"1.0"}`, "no", ""},
	} {
		var events []osvEvent
		if err := json.Unmarshal([]byte("["+tc.events+"]"), &events); err != nil {
			t.Fatal(err)
		}
		rs, fixed, ok := osvEvents(events)
		var out []string
		for _, r := range rs {
			s := "(" + r.From + " " + r.To
			if r.FromInclusive {
				s = "[" + s[1:]
			}
			out = append(out, s+map[bool]string{true: "]", false: ")"}[r.ToInclusive])
		}
		got := strings.Join(out, " ")
		if !ok {
			got, fixed = "no", nil
		}
		if got != tc.want || strings.Join(fixed, " ") != tc.fixed {
			t.Errorf("%s: %s, fixed %v; want %s, fixed %s", tc.events, got, fixed, tc.want, tc.fixed)
		}
	}
}

func TestOSVSeverityAndNames(t *testing.T) {
	const (
		high = `"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}]`
		v4   = `"severity":[{"type":"CVSS_V4","score":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}]`
	)
	affected := `"affected":[` + packagist("a/b", ecosystem(`{"introduced":"0"}`)) + `]`
	for fields, want := range map[string]string{
		`"database_specific":{"severity":"MODERATE"}`:    "medium -",
		`"database_specific":{"severity":"LOW"},` + high: "low 7.5", // the label wins
		`"database_specific":{"severity":7},` + high:     "high 7.5",
		`"database_specific":null,` + high:               "high 7.5",
		`"database_specific":{"severity":"SERIOUS"}`:     "unknown -",
		v4: "unknown -",
		`"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/nope"}]`: "unknown -",
	} {
		rs, _ := osvOne(t, fields+","+affected)
		got := rs[0].Severity + " -"
		if rs[0].CVSS != nil {
			got = fmt.Sprintf("%s %.1f", rs[0].Severity, *rs[0].CVSS)
		}
		if got != want {
			t.Errorf("%s: %s, want %s", fields, got, want)
		}
	}

	// A severity inside the affected entry counts when the record has none.
	if rs, _ := osvOne(t, `"affected":[`+packagist("a/b", ecosystem(`{"introduced":"0"}`)+","+high)+`]`); rs[0].Severity != "high" {
		t.Errorf("severity of the affected entry: %s", rs[0].Severity)
	}

	rs, st := osvOne(t, `"aliases":["CVE-2026-2","x","CVE-2026-1111","CVE-2025-9999","CVE-2026-1111"],"summary":"A \u001b[31mred\u202e title","affected":[`+
		packagist("Zed/B", ecosystem(`{"introduced":"0"}`))+","+packagist("../../etc/passwd", ecosystem(`{"introduced":"0"}`))+","+
		packagist("acme/a", ecosystem(`{"introduced":"0"}`))+`,{"package":{"ecosystem":"npm","name":"acme/npm"},"versions":["1.0"]},{"package":{"ecosystem":"packagist","name":"acme/c"}},{}]`)
	if len(rs) != 2 || rs[0].Slug != "acme/a" || rs[1].Slug != "zed/b" || st.Skipped != 1 {
		t.Fatalf("records %+v, %+v", rs, st)
	}
	if *rs[0].CVE != "CVE-2025-9999" || !reflect.DeepEqual(rs[0].OtherCVEs, []string{"CVE-2026-1111"}) {
		t.Errorf("CVEs %s %v", *rs[0].CVE, rs[0].OtherCVEs)
	}
	if strings.ContainsAny(rs[0].Title, "\x1b\u202e") || rs[0].Reference != "https://github.com/advisories/GHSA-test" {
		t.Errorf("title %q, reference %s", rs[0].Title, rs[0].Reference)
	}
}

// TestOSVIncomplete: what cannot be represented makes a record incomplete.
func TestOSVIncomplete(t *testing.T) {
	for _, tc := range []struct {
		affected   string
		incomplete bool
	}{
		{`"ranges":[{"type":"GIT","events":[{"introduced":"0"},{"fixed":"abc"}]}]`, true},
		{`"ranges":[{"type":"GIT","events":[{"introduced":"0"}]}],"versions":["1.0"]`, false},
		{`"ranges":[{"type":"GIT","events":[{"introduced":"0"}]},{"type":"GIT","events":[{"introduced":"abc"}]}]`, true},
		{`"ranges":[{"type":"GIT","events":[{"introduced":"0"}]},{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.0"}]}]`, false},
		{`"ranges":[{"type":"NEW","events":[{"introduced":"0"}]}]`, true},
		{`"ranges":[]`, true},
		{`"versions":["dev-main"]`, true},
		{`"versions":["dev-main","1.0"]`, false},
		{`"versions":["1.*.3"]`, true},
		{`"versions":["1.2.3.4.*"]`, true},
		{`"versions":["*.1"]`, true},
	} {
		rs, st := osvOne(t, `"affected":[`+packagist("a/b", tc.affected)+`]`)
		if rs[0].Incomplete != tc.incomplete || (st.Incomplete == 1) != tc.incomplete {
			t.Errorf("%s: incomplete %v, %+v", tc.affected, rs[0].Incomplete, st)
		}
		// Another entry about the package does not make up for it.
		if tc.affected == `"versions":["dev-main"]` {
			continue // a branch: an installed one is undetermined anyway
		}
		good := packagist("a/b", ecosystem(`{"introduced":"3.0"},{"fixed":"3.1"}`))
		for _, both := range []string{packagist("a/b", tc.affected) + "," + good, good + "," + packagist("a/b", tc.affected)} {
			if rs, _ := osvOne(t, `"affected":[`+both+`]`); len(rs) != 1 || rs[0].Incomplete != tc.incomplete {
				t.Errorf("%s: %+v", both, rs)
			}
		}
	}
	// More versions or ranges than a record can hold.
	var versions, ranges []string
	for i := range advisory.MaxAffectedVersions + 1 {
		versions = append(versions, fmt.Sprintf(`"1.%d"`, i))
	}
	for i := range advisory.MaxRangesPerRecord + 1 {
		ranges = append(ranges, packagist("a/b", ecosystem(fmt.Sprintf(`{"introduced":"%d.0"},{"fixed":"%d.5"}`, i, i))))
	}
	for _, affected := range []string{packagist("a/b", `"versions":[`+strings.Join(versions, ",")+`]`), strings.Join(ranges, ",")} {
		rs, _ := osvOne(t, `"affected":[`+affected+`]`)
		if _, err := advisory.ValidateRecord(rs[0]); err != nil || !rs[0].Incomplete {
			t.Errorf("over the limit: incomplete %v, %v", rs[0].Incomplete, err)
		}
	}
}

// TestOSVDeterministic: the order of the files in the archive does not matter.
func TestOSVDeterministic(t *testing.T) {
	one := entry{"1.json", `{"id":"GHSA-1","affected":[` + packagist("a/b", ecosystem(`{"introduced":"0"}`)) + `]}`}
	two := entry{"../../2.json", `{"id":"GHSA-2","affected":[` + packagist("a/b", ecosystem(`{"introduced":"1"}`)) + `]}`}
	a, _, err := convertOSV(t, zipOf(t, one, entry{"dir/", ""}, two))
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := convertOSV(t, zipOf(t, two, one))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Error("the result depends on the order")
	}
}

// TestOSVHostile: an archive that is damaged, too large or not what it claims
// to be is refused whole. Half of it would read as fewer vulnerabilities.
func TestOSVHostile(t *testing.T) {
	good := entry{"GHSA-1.json", `{"id":"GHSA-1","affected":[` + packagist("a/b", ecosystem(`{"introduced":"0"}`)) + `]}`}
	valid := zipOf(t, good)
	corrupt := bytes.Clone(valid)
	corrupt[45] ^= 0xff
	big := `{"id":"GHSA-2","summary":"` + strings.Repeat("a", maxOSVEntry) + `"}`

	// A directory with more signatures than entries are allowed, without the
	// entries: the count alone must stop it.
	many := bytes.Repeat([]byte("PK\x01\x02"), maxOSVEntries+1)

	for _, tc := range []struct {
		name string
		data []byte
		want error
	}{
		{"empty", nil, ErrFeedInvalid},
		{"not a ZIP file", []byte(`{"id":"GHSA-1"}`), ErrFeedInvalid},
		{"cut short", valid[:len(valid)-30], ErrFeedInvalid},
		{"corrupt entry", corrupt, ErrFeedInvalid},
		{"a ZIP file without entries", zipOf(t), ErrFeedInvalid},
		{"nothing usable", zipOf(t, entry{"a.json", `{"id":"DRUPAL-1"}`}), ErrFeedInvalid},
		{"an entry that is not JSON", zipOf(t, good, entry{"readme.txt", "hello"}), ErrFeedInvalid},
		{"an entry without an ID", zipOf(t, good, entry{"a.json", `{}`}), ErrFeedInvalid},
		{"an entry with more after it", zipOf(t, good, entry{"a.json", `{"id":"GHSA-2"}{}`}), ErrFeedInvalid},
		{"one ID twice", zipOf(t, good, entry{"other.json", good.body}), ErrFeedInvalid},
		{"wrong types", zipOf(t, good, entry{"a.json", `{"id":"GHSA-2","affected":{"a":1}}`}), ErrFeedInvalid},
		{"deep nesting", zipOf(t, good, entry{"a.json", `{"id":"GHSA-2","x":` + strings.Repeat("[", 1<<20) + `}`}), ErrFeedInvalid},
		{"an entry that unpacks to too much", zipOf(t, good, entry{"bomb.json", big}), ErrFeedTooLarge},
		{"an entry that lies about its size", lyingZip(t, big), ErrFeedInvalid},
		{"too many entries", many, ErrFeedTooLarge},
	} {
		ds, _, err := convertOSV(t, tc.data)
		if ds != nil || !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	if _, _, err := ConvertOSV(bytes.NewReader(valid), ConvertOptions{FetchedAt: sampleFetched, MaxBytes: 50}); !errors.Is(err, ErrFeedTooLarge) {
		t.Errorf("over the download limit: %v", err)
	}
	if _, _, err := ConvertOSV(bytes.NewReader(valid), ConvertOptions{}); err == nil {
		t.Error("no time given: accepted")
	}
}

// lyingZip has one deflated entry that says it unpacks to 10 bytes.
func lyingZip(t *testing.T, body string) []byte {
	t.Helper()
	data := zipOf(t, entry{"a.json", body})
	at := bytes.LastIndex(data, []byte("PK\x01\x02"))
	binary.LittleEndian.PutUint32(data[at+16:], crc32.ChecksumIEEE([]byte(body[:10])))
	binary.LittleEndian.PutUint32(data[at+24:], 10)
	return data
}

// TestOSVUnpackedTotal: many entries, each allowed, that unpack to too much.
func TestOSVUnpackedTotal(t *testing.T) {
	if testing.Short() {
		t.Skip("unpacks 512 MiB")
	}
	body := `{"id":"GHSA-%d","summary":"` + strings.Repeat("a", maxOSVEntry-100) + `"}`
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for i := range maxOSVUnpacked/maxOSVEntry + 2 {
		f, err := w.Create(fmt.Sprint(i))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(f, body, i)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := convertOSV(t, buf.Bytes()); !errors.Is(err, ErrFeedTooLarge) {
		t.Errorf("%d bytes: %v", buf.Len(), err)
	}
}

// TestCVSS3Base: example scores published by FIRST for v3.1, and malformed
// vectors.
func TestCVSS3Base(t *testing.T) {
	for vector, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N":          5.4,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N":          6.4,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H":          9.8,
		"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H":          10,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H":          7.8,
		"CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N":          3.1,
		"CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H":          6.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N":          0,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U/RL:O": 9.8,
		"": -1, "CVSS:3.1/": -1, "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P": -1,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H":          -1,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:X":      -1,
		"CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": -1,
	} {
		got, ok := cvss3Base(vector)
		if !ok {
			got = -1
		}
		if got != want {
			t.Errorf("%s: %v, want %v", vector, got, want)
		}
	}
}
