package scanner

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
)

// packageDataset writes a dataset about two packages of the bedrock fixture
// and one that also is a plugin there.
func packageDataset(t *testing.T, dir string) string {
	t.Helper()
	rec := func(id, name, to string) model.AdvisoryRecord {
		return model.AdvisoryRecord{ID: id, Type: model.ComponentComposer, Slug: name, Title: "Synthetic " + id, OtherCVEs: []string{},
			Severity: model.SeverityHigh, Affected: []model.AffectedRange{{To: to}}, AffectedVersions: []string{}, FixedVersions: []string{to}}
	}
	at := sampleNow.Add(-time.Hour).Format(time.RFC3339)
	ds := &model.AdvisoryDataset{Format: model.AdvisoryDatasetFormat, Version: model.AdvisoryDatasetVersionComposer, Covers: model.CoversComposer,
		Source: "osv-packagist", FeedUpdatedAt: model.Str(at), FetchedAt: at, Attribution: "Synthetic.", Records: []model.AdvisoryRecord{
			rec("GHSA-0001", "acme/private-toolkit", "9.0.0"), rec("GHSA-0002", "squizlabs/php_codesniffer", "3.11.3"), rec("GHSA-0003", "vlucas/phpdotenv", "5.6.1"),
			rec("GHSA-0004", "wpackagist-plugin/akismet", "5.3.6"),
		}}
	var buf bytes.Buffer
	if err := advisory.Write(&buf, ds); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "packages.json")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestTwoDatasets scans the bedrock fixture with both datasets: packages are
// compared by name and version, also v5.6.1 with 5.6.1; the branch dev-main is
// undetermined; the plugin installed through Composer is linked to the plugin.
func TestTwoDatasets(t *testing.T) {
	packages := packageDataset(t, t.TempDir())
	for _, paths := range [][]string{{dataset, packages}, {packages, dataset}} {
		inv, err := Run(Options{Root: filepath.Join(sites, "bedrock"), IncludeComposer: true, AdvisoryPaths: paths, Version: "0.1.0", Now: sampleNow})
		if err != nil {
			t.Fatal(err)
		}
		if err := report.Validate(inv); err != nil {
			t.Fatal(err)
		}
		if inv.Advisories.Source != "wordfence" || inv.ComposerAdvisories.Source != "osv-packagist" || inv.ComposerAdvisories.Records != 4 {
			t.Errorf("datasets %+v %+v", inv.Advisories, inv.ComposerAdvisories)
		}
		if u := inv.ComposerAdvisories.Undetermined; len(u) != 1 || u[0].Slug != "acme/private-toolkit" {
			t.Errorf("undetermined %+v", u)
		}
		var got []string
		for _, f := range inv.Findings {
			if f.ComponentType != model.ComponentComposer {
				continue
			}
			s := f.Slug + " " + deref(f.ComposerGroup)
			if f.InstalledAs != nil {
				s += " = " + f.InstalledAs.Slug
			}
			got = append(got, s)
		}
		if s := strings.Join(got, "; "); s != "squizlabs/php_codesniffer development; wpackagist-plugin/akismet runtime = akismet" {
			t.Errorf("findings %s", s)
		}
	}
}

// TestDatasetsThatDoNotFit: nothing is scanned with datasets that overlap, or
// with a Composer dataset and no packages to compare it with.
func TestDatasetsThatDoNotFit(t *testing.T) {
	dir := t.TempDir()
	packages := packageDataset(t, dir)
	broken := filepath.Join(dir, "broken.json")
	if err := os.WriteFile(broken, []byte(`{"format":`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		paths    []string
		composer bool
		kind     Kind
		dataset  int
		text     string
	}{
		{"two for WordPress", []string{dataset, dataset}, true, KindDatasets, 0, "core, plugins and themes"},
		{"two for Composer", []string{packages, dataset, packages}, true, KindDatasets, 0, "Composer packages"},
		{"packages not read", []string{dataset, packages}, false, KindDatasets, 0, "does not read them"},
		{"the second is broken", []string{dataset, broken}, true, KindDataset, 2, ""},
		{"the first is missing", []string{filepath.Join(dir, "none.json"), packages}, true, KindDataset, 1, ""},
		{"one, broken", []string{broken}, true, KindDataset, 0, ""},
	} {
		inv, err := Run(Options{Root: filepath.Join(sites, "bedrock"), IncludeComposer: tc.composer, AdvisoryPaths: tc.paths, Now: sampleNow})
		var se *Error
		if inv != nil || !errors.As(err, &se) || se.Kind != tc.kind || se.Dataset != tc.dataset || !strings.Contains(se.Reason, tc.text) {
			t.Errorf("%s: %+v", tc.name, err)
			continue
		}
		if strings.Contains(se.Reason+strings.Join(se.Hints, ""), dir) {
			t.Errorf("%s: the message has a path: %q", tc.name, se.Reason)
		}
	}
	// Each dataset must lie outside the site, not only the first.
	site := filepath.Join(dir, "site")
	copyTree(t, filepath.Join(sites, "bedrock"), site)
	var se *Error
	if _, err := Run(Options{Root: site, IncludeComposer: true, AdvisoryPaths: []string{dataset, packageDataset(t, site)}, Now: sampleNow}); !errors.As(err, &se) || se.Field != FieldAdvisories {
		t.Errorf("a dataset inside the site: %v", err)
	}
}

// TestNoComposerDev: --no-composer-dev leaves the development packages of
// composer.lock out of the list and out of matching, and says so in a field
// of format 1.2. Without it nothing changes.
func TestNoComposerDev(t *testing.T) {
	packages := packageDataset(t, t.TempDir())
	root := filepath.Join(sites, "bedrock")
	for _, tc := range []struct {
		name  string
		paths []string
	}{{"both datasets", []string{dataset, packages}}, {"no dataset", nil}, {"WordPress only", []string{dataset}}} {
		inv, err := Run(Options{Root: root, IncludeComposer: true, NoComposerDev: true, AdvisoryPaths: tc.paths, Version: "0.1.0", Now: sampleNow})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if err := report.Validate(inv); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if inv.SchemaVersion != model.SchemaVersionAdvice || !inv.ComposerDevelopmentLeftOut {
			t.Errorf("%s: schema %s, left out %v", tc.name, inv.SchemaVersion, inv.ComposerDevelopmentLeftOut)
		}
		// The other field of 1.2 says that no core comparison ran.
		if last := inv.Checks[len(inv.Checks)-1]; inv.CoreChecksums != nil || inv.MismatchedChecksumVersion != nil ||
			last.ID != model.CheckCoreChecksums || last.Status != model.CheckSkipped || deref(last.Reason) != model.ReasonNotEnabled {
			t.Errorf("%s: core comparison %+v, check %+v", tc.name, inv.CoreChecksums, last)
		}
		if len(inv.Composer) == 0 {
			t.Errorf("%s: no packages", tc.name)
		}
		for _, p := range inv.Composer {
			if p.Group == model.ComposerDevelopment {
				t.Errorf("%s: development package listed: %s", tc.name, p.Name)
			}
		}
		for _, f := range inv.Findings {
			if deref(f.ComposerGroup) == model.ComposerDevelopment {
				t.Errorf("%s: finding about a development package: %s", tc.name, f.Slug)
			}
		}
		out, err := report.MarshalJSON(inv)
		if err != nil || !bytes.Contains(out, []byte(`"composer_development_left_out": true`)) {
			t.Errorf("%s: JSON %v\n%s", tc.name, err, out)
		}
	}
	// Without the option, a scan that writes 1.2 says false; the others do not
	// have the field.
	inv, err := Run(Options{Root: root, IncludeComposer: true, AdvisoryPaths: []string{dataset, packages}, Version: "0.1.0", Now: sampleNow})
	if err != nil {
		t.Fatal(err)
	}
	if out, _ := report.MarshalJSON(inv); inv.ComposerDevelopmentLeftOut || bytes.Contains(out, []byte("composer_development_left_out")) != inv.Advised() {
		t.Errorf("without the option: schema %s\n%s", inv.SchemaVersion, out)
	}
}
