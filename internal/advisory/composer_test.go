package advisory

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

func composerDataset(recs ...model.AdvisoryRecord) *model.AdvisoryDataset {
	return &model.AdvisoryDataset{
		Format: model.AdvisoryDatasetFormat, Version: model.AdvisoryDatasetVersionComposer, Covers: model.CoversComposer,
		Source: "osv-packagist", FeedUpdatedAt: model.Str(fetched.Format(time.RFC3339)), FetchedAt: fetched.Format(time.RFC3339),
		Attribution: "Package example notice", Records: recs,
	}
}

func writeComposer(t testing.TB, recs ...model.AdvisoryRecord) string {
	t.Helper()
	if len(recs) == 0 { // a dataset needs one; it is about nothing installed
		recs = []model.AdvisoryRecord{rec("OTHER", model.ComponentComposer, "not-installed/anywhere", span("1.0", "2.0"))}
	}
	var buf bytes.Buffer
	if err := Write(&buf, composerDataset(recs...)); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "composer.json")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// span is the range from <= v < to.
func span(from, to string) model.AffectedRange {
	return model.AffectedRange{From: from, FromInclusive: from != "", To: to}
}

func pkg(name, version string) model.ComposerPackage {
	return model.ComposerPackage{Name: name, Version: version, Group: model.ComposerRuntime}
}

func withPackages(pkgs ...model.ComposerPackage) *model.Inventory {
	inv := inventory(model.Str("6.8"), []model.Plugin{}, []model.Theme{})
	inv.Composer = append([]model.ComposerPackage{}, pkgs...)
	return inv
}

func matchAll(t *testing.T, inv *model.Inventory, paths ...string) model.Check {
	t.Helper()
	c, err := Match(paths, inv, Options{Now: fetched.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestFormat11RoundTrip(t *testing.T) {
	a := rec("GHSA-aaaa-aaaa-aaaa", model.ComponentComposer, "acme/http", span("1.0", "1.2.3"))
	a.CVE, a.OtherCVEs = model.Str("CVE-2026-0001"), []string{"CVE-2026-0002"}
	a.AffectedVersions = []string{"2.0.0-beta1"}
	b := rec("MAL-2026-1", model.ComponentComposer, "acme/evil")
	b.Affected, b.AffectedVersions, b.Malicious = nil, []string{"5.0.2"}, true
	c := rec("GHSA-cccc-cccc-cccc", model.ComponentComposer, "acme/half")
	c.Affected, c.Incomplete = nil, true
	var buf bytes.Buffer
	if err := Write(&buf, composerDataset(a, b, c)); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(buf.String(), `{"format":"fleetrune-advisories","version":"1.1","covers":"composer","source":"osv-packagist",`) {
		t.Fatalf("header: %.140s", buf.String())
	}
	recs, hdr, err := readString(buf.String(), Limits{})
	if err != nil || hdr.Covers != model.CoversComposer || len(recs) != 3 {
		t.Fatalf("hdr = %+v, %d records, err = %v", hdr, len(recs), err)
	}
	if recs[0].OtherCVEs[0] != "CVE-2026-0002" || recs[0].AffectedVersions[0] != "2.0.0-beta1" || !recs[1].Malicious || !recs[2].Incomplete {
		t.Fatalf("records = %+v", recs)
	}
	var again bytes.Buffer
	if err := Write(&again, composerDataset(recs...)); err != nil || again.String() != buf.String() {
		t.Fatalf("not idempotent: %v", err)
	}
}

func TestFormatVersionsDoNotMix(t *testing.T) {
	const header11 = `{"format":"fleetrune-advisories","version":"1.1","covers":"composer","source":"osv-packagist",` +
		`"feed_updated_at":null,"fetched_at":"2026-12-15T09:00:00Z","attribution":"x","records":[`
	const record11 = `{"id":"G1","type":"composer","slug":"acme/http","title":"t","cve":"CVE-2026-0001","other_cves":[],"cvss":null,"severity":"low",` +
		`"affected":[{"from":"","from_inclusive":false,"to":"2.0.0","to_inclusive":false}],"affected_versions":[],"incomplete":false,"malicious":false,` +
		`"fixed_versions":["2.0.0"],"reference":""}`
	doc11 := func(rec string) string { return header11 + rec + "]}" }
	sub := func(s, old, new string) string {
		if strings.Count(s, old) != 1 {
			t.Fatalf("fixture: %q occurs %d times", old, strings.Count(s, old))
		}
		return strings.Replace(s, old, new, 1)
	}
	if _, _, err := readString(doc11(record11), Limits{}); err != nil {
		t.Fatal(err)
	}
	for name, in := range map[string]string{
		"1.0 with covers":            sub(doc11(record11), `"version":"1.1"`, `"version":"1.0"`),
		"1.0 with a 1.1 field":       doc(withRecord(t, `"id":"R1"`, `"id":"R1","malicious":false`)),
		"1.0 with a package":         doc(withRecord(t, `"type":"plugin","slug":"acme-forms"`, `"type":"composer","slug":"acme/forms"`)),
		"1.1 without covers":         sub(doc11(record11), `"covers":"composer",`, ``),
		"1.1 covers something else":  sub(doc11(record11), `"covers":"composer"`, `"covers":"npm"`),
		"1.1 without malicious":      doc11(sub(record11, `"malicious":false,`, ``)),
		"plugin in a composer file":  doc11(sub(record11, `"type":"composer","slug":"acme/http"`, `"type":"plugin","slug":"acme"`)),
		"package in wordpress file":  sub(doc11(record11), `"covers":"composer"`, `"covers":"wordpress"`),
		"capitals in package":        doc11(sub(record11, `acme/http`, `Acme/http`)),
		"package without vendor":     doc11(sub(record11, `acme/http`, `http`)),
		"package with three parts":   doc11(sub(record11, `acme/http`, `acme/http/x`)),
		"traversal in package":       doc11(sub(record11, `acme/http`, `../http`)),
		"branch as bound":            doc11(sub(record11, `"to":"2.0.0"`, `"to":"2.0.x-dev"`)),
		"branch as version":          doc11(sub(record11, `"affected_versions":[]`, `"affected_versions":["dev-main1"]`)),
		"branch as fix":              doc11(sub(record11, `"fixed_versions":["2.0.0"]`, `"fixed_versions":["dev-fix1"]`)),
		"bad other cve":              doc11(sub(record11, `"other_cves":[]`, `"other_cves":["GHSA-x"]`)),
		"other cve without cve":      doc11(sub(sub(record11, `"cve":"CVE-2026-0001"`, `"cve":null`), `"other_cves":[]`, `"other_cves":["CVE-2026-0001"]`)),
		"too many versions":          doc11(sub(record11, `"affected_versions":[]`, `"affected_versions":[`+strings.Repeat(`"1.0",`, MaxAffectedVersions)+`"1.0"]`)),
		"matches nothing, silently":  doc11(sub(record11, `[{"from":"","from_inclusive":false,"to":"2.0.0","to_inclusive":false}]`, `[]`)),
		"malicious not a boolean":    doc11(sub(record11, `"malicious":false`, `"malicious":0`)),
		"other_cves not an array":    doc11(sub(record11, `"other_cves":[]`, `"other_cves":null`)),
		"deep value in new position": doc11(sub(record11, `"incomplete":false`, `"incomplete":[[[[[[]]]]]]`)),
	} {
		if _, _, err := readString(in, Limits{}); !errors.Is(err, ErrDatasetInvalid) {
			t.Errorf("%s: err = %v, want ErrDatasetInvalid", name, err)
		}
	}
	// What 1.0 cannot say must not be lost in writing.
	ds := sampleDataset()
	ds.Records[1].Malicious = true
	if err := Write(&bytes.Buffer{}, ds); !errors.Is(err, ErrDatasetInvalid) {
		t.Errorf("a 1.0 file with a malicious record: err = %v", err)
	}
}

// TestLargestRecordFits: a record at every limit stays under maxRecordBytes.
func TestLargestRecordFits(t *testing.T) {
	long := func(i int) string { return strconv.Itoa(i) + ".0.0+" + strings.Repeat("x", 50) }
	r := rec(strings.Repeat("G", MaxIDLen), model.ComponentComposer, "v/"+strings.Repeat("p", 150))
	r.Affected = nil
	for i := 0; i < MaxRangesPerRecord; i++ {
		r.Affected = append(r.Affected, span(long(2*i), long(2*i+1)))
	}
	for i := 0; i < MaxAffectedVersions; i++ {
		r.AffectedVersions = append(r.AffectedVersions, long(i))
	}
	for i := 0; i < MaxFixedVersions; i++ {
		r.FixedVersions = append(r.FixedVersions, long(i))
	}
	r.Title = strings.Repeat("ü", policy.MaxTitleLen)
	var buf bytes.Buffer
	if err := Write(&buf, composerDataset(r)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readString(buf.String(), Limits{}); err != nil {
		t.Fatal(err)
	}
}

// TestMatchSeparateRanges is CVE-2024-37297: one record lists the same
// package twice. The ranges must not become 8.8.0 to 8.9.3.
func TestMatchSeparateRanges(t *testing.T) {
	r := rec("GHSA-1", model.ComponentComposer, "woocommerce/woocommerce", span("8.8.0", "8.8.5"), span("8.9.0", "8.9.3"))
	r.FixedVersions = []string{"8.8.5", "8.9.3"}
	path := writeComposer(t, r)
	for v, want := range map[string]string{ // version -> fixed version, "" = not affected
		"8.7.9": "", "8.8.0": "8.8.5", "8.8.4": "8.8.5", "8.8.5": "", "8.8.6": "",
		"8.9.0": "8.9.3", "8.9.2": "8.9.3", "8.9.3": "", "8.9.4": "", "9.0.0": "",
		"v8.8.4": "8.8.5", "8.8.4.0": "8.8.5", "8.8.5.0": "", "8.8.5-RC1": "8.8.5", "8.8.5-p1": "", "8.8.0-beta.1": "8.8.5",
	} {
		inv := withPackages(pkg("woocommerce/woocommerce", v))
		matchAll(t, inv, path)
		got := ""
		if len(inv.Findings) > 0 {
			got = deref(inv.Findings[0].FixedVersion)
		}
		if got != want || len(inv.ComposerAdvisories.Undetermined) != 0 {
			t.Errorf("%s: fixed in %q, want %q (undetermined %v)", v, got, want, inv.ComposerAdvisories.Undetermined)
		}
	}
}

func TestMatchComposerBounds(t *testing.T) {
	last := rec("GHSA-last", model.ComponentComposer, "acme/last", model.AffectedRange{From: "1.0", FromInclusive: true, To: "1.4.2", ToInclusive: true})
	open := rec("GHSA-open", model.ComponentComposer, "acme/open", span("2.0", ""))
	single := rec("GHSA-single", model.ComponentComposer, "acme/single", span("1.0", "1.1"))
	single.AffectedVersions = []string{"3.0.0", "4.0.0-beta1"}
	path := writeComposer(t, last, open, single)
	for _, c := range []struct {
		name, version string
		want          bool
	}{
		{"acme/last", "1.4.2", true}, {"acme/last", "1.4.2.0", true}, {"acme/last", "1.4.2-p1", false}, {"acme/last", "1.4.3", false},
		{"acme/open", "1.9", false}, {"acme/open", "2.0.0-beta1", true}, {"acme/open", "99999", true}, {"acme/open", "20260101", true},
		{"acme/single", "3.0", true}, {"acme/single", "v3.0.0", true}, {"acme/single", "3.0.1", false}, {"acme/single", "4.0.0b1", true}, {"acme/single", "4.0.0", false},
		{"ACME/Last", "1.0", true}, {"acme/last-2", "1.0", false},
	} {
		inv := withPackages(pkg(c.name, c.version))
		matchAll(t, inv, path)
		if got := len(inv.Findings) == 1; got != c.want {
			t.Errorf("%s %s: affected = %v, want %v", c.name, c.version, got, c.want)
		} else if got && inv.Findings[0].Slug != c.name {
			t.Errorf("finding names %q, not the installed spelling %q", inv.Findings[0].Slug, c.name)
		}
	}
}

// A range can leave out its lower bound: ">1.0" starts after 1.0, pre-releases
// of 1.0 included.
func TestMatchComposerExclusiveStart(t *testing.T) {
	for _, inclusive := range []bool{true, false} {
		r := rec("GHSA-1", model.ComponentComposer, "acme/lib", model.AffectedRange{From: "1.0", FromInclusive: inclusive, To: "2.0"})
		path := writeComposer(t, r)
		for version, want := range map[string]bool{"1.0-beta1": inclusive, "1.0.0": inclusive, "1.0-p1": true, "1.0.1": true, "2.0": false} {
			inv := withPackages(pkg("acme/lib", version))
			matchAll(t, inv, path)
			if got := len(inv.Findings) == 1; got != want {
				t.Errorf("inclusive=%v, %s: affected = %v, want %v", inclusive, version, got, want)
			}
		}
	}
}

func TestMatchComposerUndetermined(t *testing.T) {
	ranged := rec("GHSA-1", model.ComponentComposer, "acme/http", span("1.0", "2.0"))
	half := rec("GHSA-2", model.ComponentComposer, "acme/half", span("1.0", "2.0"))
	half.Incomplete = true
	all := rec("GHSA-3", model.ComponentComposer, "acme/abandoned", span("", ""))
	path := writeComposer(t, ranged, half, all)
	for _, c := range []struct {
		name, version  string
		finding, undet bool
	}{
		{"acme/http", "dev-main", false, true},
		{"acme/http", "1.x-dev", false, true},
		{"acme/http", "1.0.5.1.2", false, true},
		{"acme/http", "2.0", false, false},
		{"acme/half", "1.5", true, false},
		{"acme/half", "2.5", false, true}, // the record cannot rule 2.5 out
		{"acme/abandoned", "dev-main", true, false},
		{"acme/none", "dev-main", false, false}, // no record, nothing to compare
		{"acme/abandoned", "", false, true},     // no version at all is not "every version"
	} {
		inv := withPackages(pkg(c.name, c.version))
		chk := matchAll(t, inv, writeDataset(t, nil), path)
		if got := len(inv.Findings) == 1; got != c.finding {
			t.Errorf("%s %s: finding = %v", c.name, c.version, got)
		}
		if got := len(inv.ComposerAdvisories.Undetermined) == 1; got != c.undet || (chk.Status == model.CheckPartial) != c.undet {
			t.Errorf("%s %s: undetermined = %v, check %s", c.name, c.version, got, chk.Status)
		}
		if len(inv.Advisories.Undetermined) != 0 {
			t.Errorf("%s: a package is listed under the WordPress dataset", c.name)
		}
	}
}

func TestMatchComposerGroups(t *testing.T) {
	path := writeComposer(t, rec("GHSA-1", model.ComponentComposer, "acme/http", span("1.0", "2.0")))
	dev := pkg("acme/http", "1.5")
	dev.Group = model.ComposerDevelopment
	inv := withPackages(dev)
	matchAll(t, inv, path)
	if len(inv.Findings) != 1 || deref(inv.Findings[0].ComposerGroup) != model.ComposerDevelopment {
		t.Fatalf("findings = %+v", inv.Findings)
	}
	inv = withPackages(dev, pkg("acme/http", "1.5"))
	matchAll(t, inv, path)
	if len(inv.Findings) != 1 || deref(inv.Findings[0].ComposerGroup) != model.ComposerRuntime {
		t.Fatalf("both groups: findings = %+v", inv.Findings)
	}
	// Two versions are two installed packages.
	inv = withPackages(dev, pkg("acme/http", "1.6"))
	matchAll(t, inv, path)
	if len(inv.Findings) != 2 || inv.Findings[0].InstalledVersion != "1.5" || inv.Findings[1].InstalledVersion != "1.6" {
		t.Fatalf("two versions: findings = %+v", inv.Findings)
	}
}

// Two versions of one package are two entries, in the order of findings, and one
// version in both groups is one entry.
func TestUndeterminedVersions(t *testing.T) {
	r := rec("GHSA-1", model.ComponentComposer, "acme/http", span("1.0", "2.0"))
	other := rec("GHSA-2", model.ComponentComposer, "acme/aaa", span("1.0", "2.0"))
	p := func(name, version, group string) model.ComposerPackage {
		return model.ComposerPackage{Name: name, Version: version, Group: group}
	}
	const run, dev = model.ComposerRuntime, model.ComposerDevelopment
	inv := withPackages(p("acme/http", "dev-main", dev), p("acme/http", "dev-main", run), p("acme/http", "dev-fix", dev), p("acme/http", "3.0", run), p("acme/aaa", "dev-x", run), p("acme/aaa", "dev-x", dev))
	matchAll(t, inv, writeComposer(t, r, other))
	var got []string
	for _, u := range inv.ComposerAdvisories.Undetermined {
		got = append(got, u.Slug+" "+deref(u.InstalledVersion)+" "+deref(u.ComposerGroup))
	}
	if want := []string{"acme/aaa dev-x runtime", "acme/http dev-fix development", "acme/http dev-main runtime"}; !reflect.DeepEqual(got, want) {
		t.Errorf("undetermined = %q, want %q", got, want)
	}
}

func TestMatchDatasetCombinations(t *testing.T) {
	wp := writeDataset(t, []model.AdvisoryRecord{rec("W1", model.ComponentPlugin, "forms", span("", "2.0"))})
	comp := writeComposer(t, rec("GHSA-1", model.ComponentComposer, "acme/http", span("1.0", "2.0")))
	build := func() *model.Inventory {
		inv := inventory(model.Str("6.8"), []model.Plugin{plugin("forms", "forms/forms.php", model.Str("1.0"))}, []model.Theme{})
		inv.Composer = []model.ComposerPackage{pkg("acme/http", "1.5")}
		return inv
	}

	inv := build()
	inv.SchemaVersion = model.SchemaVersion
	if c := matchAll(t, inv, wp); c.Status != model.CheckOK || inv.ComposerAdvisories != nil || inv.Extended() || len(inv.Findings) != 1 {
		t.Errorf("WordPress only: %+v, schema %s", c, inv.SchemaVersion)
	}
	inv = build()
	if c := matchAll(t, inv, comp); c.Status != model.CheckPartial || deref(c.Reason) != model.ReasonNoDataset || inv.Advisories != nil || len(inv.Findings) != 1 || !inv.Extended() {
		t.Errorf("Composer only: %+v, %+v", c, inv)
	}
	// The order of the datasets does not matter.
	first, second := build(), build()
	c := matchAll(t, first, wp, comp)
	matchAll(t, second, comp, wp)
	if c.Status != model.CheckOK || !reflect.DeepEqual(ids(first.Findings), []string{"W1", "GHSA-1"}) || !reflect.DeepEqual(first, second) {
		t.Errorf("both: %+v\n%+v\n%+v", c, first, second)
	}

	inv = build()
	for i, paths := range [][]string{{wp, wp}, {comp, comp}} {
		_, err := Match(paths, inv, Options{Now: fetched})
		var fe *FileError
		if !errors.Is(err, ErrSameCoverage) || !errors.As(err, &fe) || fe.Index != 1 || inv.Findings != nil || inv.Advisories != nil {
			t.Errorf("same coverage %d: err = %v, inventory changed: %v", i, err, inv.Findings != nil)
		}
	}
	// One damaged dataset: no half result.
	if _, err := Match([]string{wp, filepath.Join(t.TempDir(), "none.json")}, inv, Options{Now: fetched}); !errors.Is(err, ErrDatasetUnreadable) || inv.Findings != nil {
		t.Errorf("missing second dataset: err = %v", err)
	}
	// The work limit covers both datasets together.
	if c, err := Match([]string{wp, comp}, inv, Options{Now: fetched, MaxComparisons: 3}); err != nil || c.Status != model.CheckFailed || inv.Findings != nil || inv.ComposerAdvisories != nil {
		t.Errorf("limit: %+v, %v", c, err)
	}
	if h, err := ReadHeader(comp); err != nil || h.Covers != model.CoversComposer {
		t.Errorf("ReadHeader = %+v, %v", h, err)
	}
	if h, err := ReadHeader(wp); err != nil || h.Covers != model.CoversWordPress {
		t.Errorf("ReadHeader = %+v, %v", h, err)
	}
}

func TestMatchComposerStale(t *testing.T) {
	ds := composerDataset(rec("GHSA-1", model.ComponentComposer, "acme/other", span("1.0", "2.0")))
	ds.FetchedAt = fetched.Add(-30 * 24 * time.Hour).Format(time.RFC3339)
	ds.FeedUpdatedAt = nil
	var buf bytes.Buffer
	if err := Write(&buf, ds); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(t.TempDir(), "old.json")
	if err := os.WriteFile(old, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	inv := withPackages()
	c := matchAll(t, inv, writeDataset(t, nil), old)
	if c.Status != model.CheckStale || inv.Advisories.Stale || !inv.ComposerAdvisories.Stale {
		t.Errorf("check %+v, stale: WordPress %v, Composer %v", c, inv.Advisories.Stale, inv.ComposerAdvisories.Stale)
	}
}

func TestMatchComposerLockUnread(t *testing.T) {
	path := writeComposer(t)
	wp := writeDataset(t, nil)
	for reason, want := range map[string]string{
		model.ReasonNotFound:   model.CheckOK, // no composer.lock: no packages
		model.ReasonMalformed:  model.CheckPartial,
		model.ReasonNotEnabled: model.CheckPartial,
	} {
		inv := inventory(model.Str("6.8"), []model.Plugin{}, []model.Theme{})
		inv.Checks = []model.Check{{ID: model.CheckComposer, Status: model.CheckSkipped, Reason: model.Str(reason)}}
		if c := matchAll(t, inv, wp, path); c.Status != want {
			t.Errorf("%s: check %s, want %s", reason, c.Status, want)
		}
	}
}

// mergeCase is a site with woocommerce as a plugin folder and as a package.
func mergeCase(t *testing.T, name string, wp, comp model.AdvisoryRecord) *model.Inventory {
	t.Helper()
	inv := inventory(model.Str("6.8"), []model.Plugin{plugin("woocommerce", "woocommerce/woocommerce.php", model.Str("8.8.4"))},
		[]model.Theme{{Slug: "storefront", Version: model.Str("8.8.4")}})
	inv.Composer = []model.ComposerPackage{pkg(name, "8.8.4")}
	comp.Slug = model.LowerASCII(name)
	matchAll(t, inv, writeDataset(t, []model.AdvisoryRecord{wp}), writeComposer(t, comp))
	return inv
}

func TestMergeReports(t *testing.T) {
	wp := rec("W1", model.ComponentPlugin, "woocommerce", span("", "8.8.5"))
	wp.CVE = model.Str("CVE-2024-37297")
	comp := rec("GHSA-1", model.ComponentComposer, "x/x", span("8.8.0", "8.8.5"))
	comp.CVE, comp.Severity = model.Str("CVE-2024-37297"), model.SeverityHigh
	score := 7.5
	comp.CVSS = &score
	comp.FixedVersions = []string{"8.8.5"}

	for _, name := range []string{"woocommerce/woocommerce", "wpackagist-plugin/woocommerce", "Other/WooCommerce"} {
		inv := mergeCase(t, name, wp, comp)
		if len(inv.Findings) != 1 {
			t.Fatalf("%s: findings = %+v", name, inv.Findings)
		}
		f := inv.Findings[0]
		if f.ComponentType != model.ComponentPlugin || f.AdvisoryID != "W1" || f.Source != "wordfence" || f.Severity != model.SeverityHigh || *f.CVSS != 7.5 || deref(f.FixedVersion) != "8.8.5" {
			t.Errorf("%s: merged finding = %+v", name, f)
		}
		if deref(f.SeveritySource) != "osv-packagist" {
			t.Errorf("%s: severity_source = %v", name, f.SeveritySource)
		}
		if len(f.AlsoReported) != 1 || f.AlsoReported[0].Slug != name || f.AlsoReported[0].AdvisoryID != "GHSA-1" || f.AlsoReported[0].Source != "osv-packagist" {
			t.Errorf("%s: also_reported = %+v", name, f.AlsoReported)
		}
	}

	// A lower severity of the package's report does not lower the finding.
	low := comp
	low.Severity = model.SeverityLow
	if f := mergeCase(t, "woocommerce/woocommerce", wp, low).Findings[0]; f.Severity != model.SeverityMedium || f.CVSS != nil || f.AlsoReported[0].Severity != model.SeverityLow || f.SeveritySource != nil {
		t.Errorf("lower severity: %+v", f)
	}
	// The same one is the finding's own, and so is its score or the lack of one.
	same := comp
	same.Severity = wp.Severity
	if f := mergeCase(t, "woocommerce/woocommerce", wp, same).Findings[0]; f.Severity != wp.Severity || f.CVSS != nil || f.SeveritySource != nil {
		t.Errorf("same severity: %+v", f)
	}
	// Further CVE numbers count too, and none is lost.
	other := comp
	other.CVE, other.OtherCVEs = model.Str("CVE-2020-0001"), []string{"CVE-2024-37297"}
	if fs := mergeCase(t, "woocommerce/woocommerce", wp, other).Findings; len(fs) != 1 || !reflect.DeepEqual(fs[0].OtherCVEs, []string{"CVE-2020-0001"}) {
		t.Errorf("other CVE numbers: %+v", fs)
	}

	// The package and the folder can have different versions. A fix that the
	// folder already has is no fix for it.
	behind := comp
	behind.Affected, behind.FixedVersions = []model.AffectedRange{span("8.0.0", "8.1.0")}, []string{"8.1.0"}
	inv := inventory(model.Str("6.8"), []model.Plugin{plugin("woocommerce", "woocommerce/woocommerce.php", model.Str("8.8.4"))}, []model.Theme{})
	inv.Composer = []model.ComposerPackage{pkg("woocommerce/woocommerce", "8.0.1")}
	behind.Slug = "woocommerce/woocommerce"
	matchAll(t, inv, writeDataset(t, []model.AdvisoryRecord{wp}), writeComposer(t, behind))
	if len(inv.Findings) != 1 || inv.Findings[0].FixedVersion != nil || deref(inv.Findings[0].AlsoReported[0].FixedVersion) != "8.1.0" {
		t.Errorf("fix older than the installed version: %+v", inv.Findings)
	}

	noCVE := comp
	noCVE.CVE = nil
	evil := comp
	evil.Malicious = true
	for _, c := range []struct {
		name, pkg string
		comp      model.AdvisoryRecord
		as        bool // the package's finding names the plugin
	}{
		{"no common CVE number", "woocommerce/woocommerce", noCVE, true},
		{"malicious package", "woocommerce/woocommerce", evil, true},
		{"theme package", "wpackagist-theme/woocommerce", comp, false},
		{"another name", "woocommerce/action-scheduler", comp, false},
	} {
		fs := mergeCase(t, c.pkg, wp, c.comp).Findings
		if len(fs) != 2 || len(fs[0].AlsoReported) != 0 || fs[1].ComponentType != model.ComponentComposer {
			t.Errorf("%s: findings = %+v", c.name, fs)
			continue
		}
		if as := fs[1].InstalledAs; (as != nil) != c.as || (as != nil && (as.Slug != "woocommerce" || as.ComponentType != model.ComponentPlugin)) {
			t.Errorf("%s: installed_as = %+v", c.name, as)
		}
	}

	// Themes work the same way.
	theme := rec("W2", model.ComponentTheme, "storefront", span("", "8.8.5"))
	theme.CVE = wp.CVE
	if fs := mergeCase(t, "wpackagist-theme/storefront", theme, comp).Findings; len(fs) != 1 || fs[0].ComponentType != model.ComponentTheme {
		t.Errorf("theme: %+v", fs)
	}
	if fs := mergeCase(t, "wpackagist-plugin/storefront", theme, comp).Findings; len(fs) != 2 || fs[1].InstalledAs != nil {
		t.Errorf("plugin package and theme folder of one name: %+v", fs)
	}
}

func TestMergeBounded(t *testing.T) {
	wp := rec("W1", model.ComponentPlugin, "woocommerce", span("", "8.8.5"))
	wp.CVE = model.Str("CVE-2024-37297")
	var recs []model.AdvisoryRecord
	for i := 0; i < maxOtherReports+5; i++ {
		r := rec("GHSA-"+strconv.Itoa(i), model.ComponentComposer, "woocommerce/woocommerce", span("8.8.0", "8.8.5"))
		r.CVE = wp.CVE
		recs = append(recs, r)
	}
	inv := inventory(model.Str("6.8"), []model.Plugin{plugin("woocommerce", "woocommerce/woocommerce.php", model.Str("8.8.4"))}, []model.Theme{})
	inv.Composer = []model.ComposerPackage{pkg("woocommerce/woocommerce", "8.8.4")}
	matchAll(t, inv, writeDataset(t, []model.AdvisoryRecord{wp}), writeComposer(t, recs...))
	if len(inv.Findings) != 6 || len(inv.Findings[0].AlsoReported) != maxOtherReports {
		t.Errorf("%d findings, %d merged", len(inv.Findings), len(inv.Findings[0].AlsoReported))
	}
}

func TestComposerUpdateTargets(t *testing.T) {
	a := rec("GHSA-1", model.ComponentComposer, "acme/http", span("1.0", "1.2.3"))
	a.FixedVersions = []string{"1.2.3"}
	b := rec("GHSA-2", model.ComponentComposer, "acme/http", span("1.0", "1.10"))
	b.FixedVersions = []string{"1.10"}
	evil := rec("MAL-1", model.ComponentComposer, "acme/evil", span("1.0", "1.1"))
	evil.Malicious, evil.Severity, evil.FixedVersions = true, model.SeverityCritical, []string{"1.1"}
	inv := withPackages(pkg("acme/evil", "1.0"), pkg("acme/http", "1.2.0"))
	var got []UpdateTarget
	if _, err := Match([]string{writeComposer(t, a, b, evil)}, inv, Options{Now: fetched, Updates: &got}); err != nil {
		t.Fatal(err)
	}
	want := []UpdateTarget{{Component: model.ComponentRef{ComponentType: model.ComponentComposer, Slug: "acme/http"}, Installed: "1.2.0", Version: "1.10"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("targets = %+v, want %+v (none for a malicious package)", got, want)
	}
}

// The data about plugins and themes is compared with the folders only, so a
// package that should have one and has none was not compared with it.
func TestMissingSoftware(t *testing.T) {
	const run, dev = model.ComposerRuntime, model.ComposerDevelopment
	inv := &model.Inventory{
		Plugins: []model.Plugin{plugin("forms", "forms/forms.php", model.Str("1")), plugin("hello", "hello.php", model.Str("1")), plugin("storefront", "storefront/a.php", nil)},
		Themes:  []model.Theme{{Slug: "Twenty"}},
		Composer: []model.ComposerPackage{
			{Name: "acme/none", Version: "1", Group: run},
			{Name: "wpackagist-plugin/Forms", Version: "1", Group: run},
			{Name: "wpackagist-plugin/gone", Version: "1.2", Group: run},
			{Name: "wpackagist-plugin/hello-dolly", Version: "1", Group: run},
			{Name: "wpackagist-plugin/query-monitor", Version: "1", Group: dev},
			{Name: "wpackagist-theme/storefront", Version: "4", Group: run}, // the plugin of that name is another thing
			{Name: "wpackagist-theme/twenty", Version: "1", Group: run},
		},
	}
	names := func() string {
		var out []string
		for _, p := range model.MissingSoftware(inv) {
			out = append(out, p.Name)
		}
		return strings.Join(out, " ")
	}
	if got := names(); got != "wpackagist-plugin/gone wpackagist-theme/storefront" {
		t.Errorf("missing: %s", got)
	}
	inv.Plugins = nil // not read at all, which the report says in its own place
	if got := names(); got != "wpackagist-theme/storefront" {
		t.Errorf("no plugin list: %s", got)
	}
}

// Two datasets can have one source. Then the severity is from it in any case.
func TestSeverityFromTheSameSource(t *testing.T) {
	f := model.Finding{Severity: model.SeverityLow, Source: "example"}
	absorb(&f, &model.Finding{Severity: model.SeverityHigh, Source: "example"})
	if f.Severity != model.SeverityHigh || f.SeveritySource != nil {
		t.Errorf("%+v", f)
	}
	absorb(&f, &model.Finding{Severity: model.SeverityCritical, Source: "other"})
	if deref(f.SeveritySource) != "other" {
		t.Errorf("%+v", f)
	}
}

func TestManualBranchCheck(t *testing.T) {
	ranged := rec("GHSA-1", model.ComponentComposer, "acme/http", span("1.0", "2.0"))
	all := rec("GHSA-2", model.ComponentComposer, "acme/http", span("", ""))
	for _, tc := range []struct {
		version              string
		incomplete, reviewed bool
	}{
		{"dev-main", false, true},
		{"1.x-dev", false, true},
		{"dev-main", true, false},
		{"dev-", false, false},
		{"1.0.5.1.2", false, false},
		{"2.5", true, false},
	} {
		ranged.Incomplete = tc.incomplete
		inv := withPackages(pkg("acme/http", tc.version))
		c, err := Match([]string{writeDataset(t, nil), writeComposer(t, ranged, all)}, inv, Options{Now: fetched.Add(time.Hour), ComposerUnversioned: []string{"acme/http"}})
		if err != nil {
			t.Fatal(err)
		}
		refs := inv.ComposerAdvisories.Undetermined
		if len(inv.Findings) != 1 || inv.Findings[0].AdvisoryID != "GHSA-2" || len(refs) != 1 || refs[0].CheckedByHand != tc.reviewed || (c.Status == model.CheckOK) != tc.reviewed {
			t.Errorf("%+v: check %v, findings %v, unconfirmed %v", tc, c, inv.Findings, refs)
		}
	}
}

func FuzzBranchReviews(f *testing.F) {
	for _, value := range []string{"acme/http", "Acme/HTTP@2028-02-29", "acme/http@", "acme/http@2027-02-29", "acme/*", "acme/http@2028-01-01\n"} {
		f.Add(value)
	}
	f.Fuzz(func(t *testing.T, value string) {
		reviews, ok := BranchReviews([]string{value})
		if !ok {
			return
		}
		name, date, dated := strings.Cut(value, "@")
		until, found := reviews[model.LowerASCII(name)]
		if !ValidPackageName(name) || !found || len(reviews) != 1 || until != date {
			t.Fatal("invalid package review")
		}
		if dated {
			day, err := time.Parse(time.DateOnly, until)
			if err != nil || day.Format(time.DateOnly) != until {
				t.Fatal("invalid last day")
			}
		}
	})
}

func TestMergeWordPress(t *testing.T) {
	a := model.Finding{ComponentType: model.ComponentPlugin, Slug: "store", EntryID: model.Str("store.php"), InstalledVersion: "1.0", Source: "first", CVE: model.Str("CVE-2026-1000")}
	b := a
	b.Source = "second"
	b.CVE = model.Str("CVE-2026-2000")
	b.OtherCVEs = []string{*a.CVE}
	for _, tc := range []struct {
		name   string
		change func(*model.Finding, *model.Finding)
		join   bool
	}{
		{"second CVE", func(_, _ *model.Finding) {}, true},
		{"different CVE", func(_, y *model.Finding) { y.OtherCVEs = nil }, false},
		{"another entry", func(_, y *model.Finding) { y.EntryID = model.Str("other.php") }, false},
		{"malware first", func(x, _ *model.Finding) { x.Malicious = true }, false},
		{"malware second", func(_, y *model.Finding) { y.Malicious = true }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x, y := a, b
			tc.change(&x, &y)
			earlier := []model.Finding{x}
			left := mergeWordPress(earlier, []model.Finding{y})
			if (len(left) == 0) != tc.join || (len(earlier[0].AlsoReported) == 1) != tc.join {
				t.Fatalf("first %+v, left %+v", earlier, left)
			}
		})
	}
}
