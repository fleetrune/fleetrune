package scanner

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	acceptedfile "github.com/fleetrune/fleetrune/internal/accepted"
	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/buildinfo"
	"github.com/fleetrune/fleetrune/internal/clock/clocktest"
	"github.com/fleetrune/fleetrune/internal/fsread"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report"
	"github.com/fleetrune/fleetrune/internal/wordpress"
)

const (
	sites   = "../../testdata/sites"
	dataset = "../../testdata/advisories/sample-advisories.json"
)

// sampleNow is within the default age limit for the sample dataset.
var sampleNow = clocktest.Now()

type fixture struct {
	name          string
	core, content string
	expected      bool // testdata/sites/expected/<name>.json exists
}

var fixtures = []fixture{
	{"standard", "", "", true},
	{"bedrock", "", "", true},
	{"subdir", "wp", "content", true},
	{"hostile", "", "", true},
	{"ambiguous", "web/wp", "", false},
	{"ambiguous", ".", "", false},
}

type expectedFile struct {
	WordPress     model.WordPress         `json:"wordpress"`
	Plugins       []model.Plugin          `json:"plugins"`
	Themes        []model.Theme           `json:"themes"`
	Checks        []model.Check           `json:"checks"`
	Composer      []model.ComposerPackage `json:"composer"`
	ComposerCheck model.Check             `json:"composer_check"`
}

func loadExpected(t *testing.T, name string) expectedFile {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(sites, "expected", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var e expectedFile
	if err := json.Unmarshal(b, &e); err != nil {
		t.Fatal(err)
	}
	return e
}

// TestFixturesThroughAllPackages is the seam test of Part A: every fixture
// goes through the real fsread.Open, wordpress.Scan, composer.Scan and
// advisory.Match with the sample dataset, and the result must pass
// report.Validate and all three renderers, with and without colour.
func TestFixturesThroughAllPackages(t *testing.T) {
	for _, f := range fixtures {
		for _, composer := range []bool{false, true} {
			for _, ds := range []string{"", dataset} {
				name := fmt.Sprintf("%s/core=%q/composer=%v/dataset=%v", f.name, f.core, composer, ds != "")
				t.Run(name, func(t *testing.T) {
					var paths []string
					root := filepath.Join(sites, f.name)
					if ds != "" {
						paths = []string{ds}
					}
					// The Windows reader refuses .. even in the root argument.
					if runtime.GOOS == "windows" {
						root = mustAbs(t, root)
						if ds != "" {
							paths[0] = mustAbs(t, ds)
						}
					}
					inv, err := Run(Options{Root: root, CoreDir: f.core, ContentDir: f.content,
						IncludeComposer: composer, AdvisoryPaths: paths, Label: "Fixture " + f.name, Version: "0.3.1-dev", Now: sampleNow})
					if err != nil {
						t.Fatal(err)
					}
					checkInvariants(t, inv, composer, ds != "")
					for _, format := range []report.Format{report.FormatText, report.FormatJSON, report.FormatMarkdown} {
						for _, color := range []bool{false, true} {
							var buf bytes.Buffer
							if err := report.Render(&buf, inv, format, report.Options{Color: color, Width: 80}); err != nil {
								t.Fatalf("%s: %v", format, err)
							}
							if format != report.FormatText || !color {
								if bytes.IndexByte(buf.Bytes(), 0x1b) >= 0 {
									t.Fatalf("%s output contains ESC", format)
								}
							}
						}
					}
					var buf bytes.Buffer
					_ = report.Render(&buf, inv, report.FormatJSON, report.Options{})
					back, err := report.Decode(&buf)
					if err != nil {
						t.Fatalf("JSON does not decode strictly: %v", err)
					}
					if !reflect.DeepEqual(back, inv) {
						t.Fatal("JSON round trip changed the inventory")
					}
					if f.expected {
						compareExpected(t, inv, loadExpected(t, f.name), composer)
					}
				})
			}
		}
	}
}

func compareExpected(t *testing.T, inv *model.Inventory, e expectedFile, composer bool) {
	t.Helper()
	if !reflect.DeepEqual(inv.WordPress, e.WordPress) {
		t.Errorf("wordpress = %+v, want %+v", inv.WordPress, e.WordPress)
	}
	if !reflect.DeepEqual(inv.Plugins, e.Plugins) {
		t.Errorf("plugins differ from expected")
	}
	if !reflect.DeepEqual(inv.Themes, e.Themes) {
		t.Errorf("themes differ from expected")
	}
	if !reflect.DeepEqual(inv.Checks[:3], e.Checks) {
		t.Errorf("checks = %+v, want %+v", inv.Checks[:3], e.Checks)
	}
	if composer {
		if !reflect.DeepEqual(inv.Composer, e.Composer) || !reflect.DeepEqual(inv.Checks[3], e.ComposerCheck) {
			t.Errorf("composer = %+v %+v, want %+v %+v", inv.Composer, inv.Checks[3], e.Composer, e.ComposerCheck)
		}
	} else if inv.Composer != nil {
		t.Errorf("composer read without opt-in")
	}
}

// checkInvariants restates the rules report.Validate enforces, plus the
// scanner's own ordering contract, so a failure names the broken rule.
func checkInvariants(t *testing.T, inv *model.Inventory, composer, ds bool) {
	t.Helper()
	if err := report.Validate(inv); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	var ids []string
	partial := false
	for _, c := range inv.Checks {
		ids = append(ids, c.ID)
		if (c.Reason == nil) != (c.Status == model.CheckOK) {
			t.Errorf("check %s: status %s with reason %v", c.ID, c.Status, c.Reason)
		}
		if c.Status == model.CheckStale && c.ID != model.CheckAdvisories {
			t.Errorf("stale on %s", c.ID)
		}
		partial = partial || c.Status == model.CheckPartial || c.Status == model.CheckFailed
	}
	want := []string{"core", "plugins", "themes", "composer", "advisories"}
	if inv.Advised() {
		want = append(want, "core_checksums")
	}
	if !reflect.DeepEqual(ids, want) {
		t.Errorf("check order = %v", ids)
	}
	if (inv.Status == model.StatusPartial) != partial {
		t.Errorf("status %s, partial checks %v", inv.Status, partial)
	}
	if !composer && (inv.Checks[3].Status != model.CheckSkipped || *inv.Checks[3].Reason != model.ReasonNotEnabled) {
		t.Errorf("composer check = %+v", inv.Checks[3])
	}
	if !ds {
		if inv.Advisories != nil || inv.Findings != nil || inv.Checks[4].Status != model.CheckSkipped || *inv.Checks[4].Reason != model.ReasonNoDataset {
			t.Errorf("no dataset: advisories %v findings %v check %+v", inv.Advisories, inv.Findings, inv.Checks[4])
		}
		return
	}
	if inv.Advisories == nil || inv.Findings == nil || inv.Advisories.Undetermined == nil {
		t.Fatal("dataset: advisories, findings and undetermined must be non-nil")
	}
	for _, f := range inv.Findings {
		if f.ComponentType == model.ComponentCore && (f.Slug != "wordpress" || f.EntryID != nil) {
			t.Errorf("core finding %+v", f)
		}
		if f.ComponentType != model.ComponentPlugin && f.EntryID != nil {
			t.Errorf("entry_id on %s finding", f.ComponentType)
		}
	}
}

// TestStandardWithSampleDataset pins the findings the sample dataset was
// written to produce against the standard fixture.
func TestStandardWithSampleDataset(t *testing.T) {
	inv, err := Run(Options{Root: filepath.Join(sites, "standard"), AdvisoryPaths: []string{dataset}, Now: sampleNow})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range inv.Findings {
		got = append(got, fmt.Sprintf("%s/%s/%s/%s/%s", f.ComponentType, f.Slug, deref(f.EntryID), f.Severity, f.Confidence))
	}
	want := []string{
		"core/wordpress//medium/slug_and_version",
		"core/wordpress//medium/slug_and_version", // fixed on several branches
		"plugin/acme-premium/acme-premium/acme-premium.php/critical/low",
		"plugin/agency-tools/agency-tools/agency-tools-cli.php/high/slug_and_version",
		"plugin/agency-tools/agency-tools/agency-tools.php/high/slug_and_version",
		"theme/agency-base//low/slug_and_version",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("findings:\n got %v\nwant %v", got, want)
	}
	if len(inv.Advisories.Undetermined) != 1 || inv.Advisories.Undetermined[0].Slug != "cache-control" {
		t.Fatalf("undetermined = %+v", inv.Advisories.Undetermined)
	}
	if c := inv.Checks[4]; c.Status != model.CheckPartial || *c.Reason != model.ReasonUndetermined || inv.Status != model.StatusPartial {
		t.Fatalf("advisories check = %+v, status %s", c, inv.Status)
	}
	// The multi-branch record names the fix on the installed 6.7 branch.
	for _, f := range inv.Findings {
		if strings.HasSuffix(f.AdvisoryID, "15") && (f.FixedVersion == nil || *f.FixedVersion != "6.7.2") {
			t.Errorf("multi-branch fixed_version = %v, want 6.7.2", deref(f.FixedVersion))
		}
	}
	if !strings.Contains(inv.Advisories.Attribution, "Defiant") || inv.Advisories.Records != 15 {
		t.Fatalf("advisories = %+v", inv.Advisories)
	}

	// Stale: same scan 30 days later.
	inv, err = Run(Options{Root: filepath.Join(sites, "bedrock"), AdvisoryPaths: []string{dataset}, Now: sampleNow.Add(30 * 24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if c := inv.Checks[4]; c.Status != model.CheckStale || *c.Reason != model.ReasonStaleDataset || inv.Status != model.StatusComplete {
		t.Fatalf("stale: check %+v status %s", c, inv.Status)
	}
	// A larger --max-advisory-age makes it current again.
	inv, _ = Run(Options{Root: filepath.Join(sites, "bedrock"), AdvisoryPaths: []string{dataset}, Now: sampleNow.Add(30 * 24 * time.Hour), MaxAdvisoryAge: 40 * 24 * time.Hour})
	if c := inv.Checks[4]; c.Status != model.CheckOK {
		t.Fatalf("max age: %+v", c)
	}
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func TestRunErrors(t *testing.T) {
	tmp := t.TempDir()
	inside := filepath.Join(sites, "standard", "wp-content", "advisories.json")
	link := filepath.Join(tmp, "link.json")
	if err := os.Symlink(mustAbs(t, filepath.Join(sites, "standard", "index.php")), link); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(tmp, "bad.json")
	os.WriteFile(bad, []byte(`{"format":"fleetrune-advisories","version":"1.0"}`), 0o600)
	badCVE := filepath.Join(tmp, "cve.json")
	raw, _ := os.ReadFile(dataset)
	os.WriteFile(badCVE, bytes.Replace(raw, []byte(`"CVE-2026-90005"`), []byte(`"CVE-26-1"`), 1), 0o600)

	cases := []struct {
		name  string
		opts  Options
		kind  Kind
		field string
		cause error
	}{
		{"no root", Options{}, KindUsage, FieldRoot, nil},
		{"label control", Options{Root: "x", Label: "a\x1bb"}, KindUsage, FieldLabel, nil},
		{"label bidi", Options{Root: "x", Label: "a\u202eb"}, KindUsage, FieldLabel, nil},
		{"label long", Options{Root: "x", Label: strings.Repeat("ö", 101)}, KindUsage, FieldLabel, nil},
		{"core abs", Options{Root: "x", CoreDir: "/etc"}, KindUsage, FieldCoreDir, nil},
		{"core dotdot", Options{Root: "x", CoreDir: "../x"}, KindUsage, FieldCoreDir, nil},
		{"content dotdot inner", Options{Root: "x", ContentDir: "web/../../x"}, KindUsage, FieldContentDir, nil},
		{"content backslash", Options{Root: "x", ContentDir: `web\app`}, KindUsage, FieldContentDir, nil},
		{"negative age", Options{Root: "x", MaxAdvisoryAge: -time.Hour}, KindUsage, FieldMaxAge, nil},
		{"dataset inside root", Options{Root: filepath.Join(sites, "standard"), AdvisoryPaths: []string{inside}}, KindUsage, FieldAdvisories, nil},
		{"dataset symlink into root", Options{Root: filepath.Join(sites, "standard"), AdvisoryPaths: []string{link}}, KindUsage, FieldAdvisories, nil},
		{"dataset missing", Options{Root: filepath.Join(sites, "standard"), AdvisoryPaths: []string{filepath.Join(tmp, "none.json")}}, KindDataset, "", advisory.ErrDatasetUnreadable},
		{"dataset invalid", Options{Root: filepath.Join(sites, "standard"), AdvisoryPaths: []string{bad}}, KindDataset, "", advisory.ErrDatasetInvalid},
		{"dataset bad cve", Options{Root: filepath.Join(sites, "standard"), AdvisoryPaths: []string{badCVE}}, KindDataset, "", advisory.ErrDatasetInvalid},
		{"root missing", Options{Root: filepath.Join(tmp, "nope")}, KindRootNotFound, "", fsread.ErrNotExist},
		{"root is file", Options{Root: dataset}, KindRootNotFound, "", fsread.ErrSpecial},
		{"root slash", Options{Root: "/"}, KindUnsafeRoot, "", fsread.ErrUnsafePath},
		{"ambiguous", Options{Root: filepath.Join(sites, "ambiguous")}, KindAmbiguous, "", wordpress.ErrAmbiguousLayout},
		{"ambiguous content only", Options{Root: filepath.Join(sites, "ambiguous"), ContentDir: "wp-content"}, KindAmbiguous, "", wordpress.ErrAmbiguousLayout},
		{"not wordpress", Options{Root: filepath.Join(sites, "not-wordpress")}, KindUnsupported, "", wordpress.ErrUnsupportedLayout},
		{"not wordpress override", Options{Root: filepath.Join(sites, "not-wordpress"), CoreDir: "web/wp"}, KindUnsupported, "", wordpress.ErrUnsupportedLayout},
		{"subdir auto", Options{Root: filepath.Join(sites, "subdir")}, KindUnsupported, "", wordpress.ErrUnsupportedLayout},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			inv, err := Run(c.opts)
			var se *Error
			if inv != nil || !errors.As(err, &se) {
				t.Fatalf("inv=%v err=%v", inv != nil, err)
			}
			if se.Kind != c.kind || se.Field != c.field || (c.cause != nil && !errors.Is(err, c.cause)) {
				t.Fatalf("got kind %d field %q (%v), want %d %q", se.Kind, se.Field, err, c.kind, c.field)
			}
			for _, leak := range []string{tmp, "\x1b", "\u202e", "/etc", "FLEETRUNE_CANARY"} {
				if strings.Contains(err.Error(), leak) {
					t.Fatalf("error text leaks %q: %v", leak, err)
				}
			}
		})
	}
}

func TestRunRootSymlinkAndHome(t *testing.T) {
	tmp := t.TempDir()
	link := filepath.Join(tmp, "current")
	if err := os.Symlink(mustAbs(t, filepath.Join(sites, "standard")), link); err != nil {
		t.Fatal(err)
	}
	inv, err := Run(Options{Root: link, Now: sampleNow})
	if err != nil || inv.WordPress.Version == nil || *inv.WordPress.Version != "6.7.1" {
		t.Fatalf("symlinked root: %v", err)
	}
	if home, err := os.UserHomeDir(); err == nil {
		var se *Error
		if _, err := Run(Options{Root: home}); !errors.As(err, &se) || se.Kind != KindUnsafeRoot {
			t.Fatalf("home: %v", err)
		}
	}
}

func mustAbs(t *testing.T, p string) string {
	t.Helper()
	a, err := filepath.Abs(p)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestCollectedAtAndVersion(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 30, 45, 999, time.FixedZone("EET", 2*3600))
	inv, err := Run(Options{Root: filepath.Join(sites, "standard"), Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if inv.CollectedAt != "2026-12-15T10:30:45Z" || inv.ScannerVersion != buildinfo.Version || inv.Label != nil {
		t.Fatalf("collected_at %s version %s label %v", inv.CollectedAt, inv.ScannerVersion, inv.Label)
	}
}

func TestDeadline(t *testing.T) {
	old := deadline
	defer func() { deadline = old }()
	deadline = func() time.Time { return time.Now().Add(-time.Second) }
	_, err := Run(Options{Root: filepath.Join(sites, "standard")})
	var se *Error
	if !errors.As(err, &se) || se.Kind != KindRootUnreadable {
		t.Fatalf("expired deadline at open: %v", err)
	}
}

// TestCapComponents covers the combined policy.MaxComponents limit: Composer
// is trimmed last and its check becomes partial.
func TestCapComponents(t *testing.T) {
	inv := &model.Inventory{Plugins: make([]model.Plugin, policy.MaxComponents-10), Themes: make([]model.Theme, 5)}
	pkgs := make([]model.ComposerPackage, 20)
	for i := range pkgs {
		pkgs[i] = model.ComposerPackage{Name: fmt.Sprintf("v/p%02d", i), Version: "1.0", Group: model.ComposerRuntime}
	}
	ok := model.Check{ID: model.CheckComposer, Status: model.CheckOK}
	got, c := capComponents(inv, pkgs, ok)
	if len(got) != 5 || got[4].Name != "v/p04" || c.Status != model.CheckPartial || *c.Reason != model.ReasonLimitReached {
		t.Fatalf("trim: %d %+v", len(got), c)
	}
	malformed := model.Check{ID: model.CheckComposer, Status: model.CheckPartial, Reason: model.Str(model.ReasonMalformed)}
	if _, c := capComponents(inv, pkgs, malformed); *c.Reason != model.ReasonMultipleReasons {
		t.Fatalf("multiple: %+v", c)
	}
	limited := model.Check{ID: model.CheckComposer, Status: model.CheckPartial, Reason: model.Str(model.ReasonLimitReached)}
	if _, c := capComponents(inv, pkgs, limited); *c.Reason != model.ReasonLimitReached {
		t.Fatalf("already limited: %+v", c)
	}
	if got, c := capComponents(inv, pkgs[:5], ok); len(got) != 5 || c.Status != model.CheckOK {
		t.Fatalf("fits: %d %+v", len(got), c)
	}
	failed := model.Check{ID: model.CheckComposer, Status: model.CheckFailed, Reason: model.Str(model.ReasonNotFound)}
	if got, c := capComponents(inv, nil, failed); got != nil || !reflect.DeepEqual(c, failed) {
		t.Fatalf("failed: %v %+v", got, c)
	}
	full := &model.Inventory{Plugins: make([]model.Plugin, policy.MaxComponents)}
	if got, c := capComponents(full, pkgs, ok); got == nil || len(got) != 0 || c.Status != model.CheckPartial {
		t.Fatalf("no room: %v %+v", got, c)
	}
}

// TestCapComponentsEndToEnd builds a real tree with plugins near the limit
// and a lockfile, and checks the final inventory stays within the limit.
func TestCapComponentsEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("creates thousands of files")
	}
	root := t.TempDir()
	mk := func(rel, body string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mk("wp-includes/version.php", "<?php\n$wp_version = '6.7.1';\n")
	// Single-file plugins use one directory entry each, so 4,990 of them
	// stay within the 10,000-entry budget.
	n := policy.MaxComponents - 10
	for i := 0; i < n; i++ {
		mk(fmt.Sprintf("wp-content/plugins/p%04d.php", i), "<?php\n/*\nPlugin Name: P\nVersion: 1.0\n*/\n")
	}
	mk("wp-content/themes/t/style.css", "/*\nTheme Name: T\nVersion: 1.0\n*/\n")
	var pk []string
	for i := 0; i < 30; i++ {
		pk = append(pk, fmt.Sprintf(`{"name":"v/p%02d","version":"1.0.%d"}`, i, i))
	}
	mk("composer.lock", `{"packages":[`+strings.Join(pk, ",")+`],"packages-dev":[]}`)
	inv, err := Run(Options{Root: root, IncludeComposer: true})
	if err != nil {
		t.Fatal(err)
	}
	total := len(inv.Plugins) + len(inv.Themes) + len(inv.Composer)
	if len(inv.Plugins) != n || total != policy.MaxComponents || inv.Checks[3].Status != model.CheckPartial ||
		*inv.Checks[3].Reason != model.ReasonLimitReached || inv.Status != model.StatusPartial {
		t.Fatalf("plugins %d themes %d composer %d check %+v", len(inv.Plugins), len(inv.Themes), len(inv.Composer), inv.Checks[3])
	}
}

// TestEntryIDLengthBothSides: a directory plugin whose "<dir>/<file>" is
// longer than policy.MaxIdentifierLen is skipped by the parser and refused
// by the validator; exactly the limit is accepted by both.
func TestEntryIDLengthBothSides(t *testing.T) {
	dir := strings.Repeat("d", 100)
	fileOK := strings.Repeat("f", policy.MaxIdentifierLen-len(dir)-1-len(".php")) + ".php"
	fileLong := "x" + fileOK
	fs := &fsread.MemFS{Files: map[string]string{
		"wp-includes/version.php":                    "<?php $wp_version = '6.7.1';",
		"wp-content/plugins/" + dir + "/" + fileOK:   "<?php /* Plugin Name: A */",
		"wp-content/plugins/" + dir + "/" + fileLong: "<?php /* Plugin Name: B */",
		"wp-content/themes/t/style.css":              "/* Theme Name: T */",
	}}
	res, err := wordpress.Scan(fs, wordpress.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Plugins) != 1 || len(res.Plugins[0].EntryID) != policy.MaxIdentifierLen || *res.Checks[1].Reason != model.ReasonUnsafeEntry {
		t.Fatalf("plugins %+v check %+v", res.Plugins, res.Checks[1])
	}
	inv := minimalInventory()
	inv.Plugins = res.Plugins
	if err := report.Validate(inv); err != nil {
		t.Fatalf("limit-length entry_id refused: %v", err)
	}
	inv.Plugins[0].EntryID = dir + "/" + fileLong
	if err := report.Validate(inv); err == nil {
		t.Fatal("over-limit entry_id accepted")
	}
}

func TestPlanOpensNothing(t *testing.T) {
	p := Plan(Options{Root: "/definitely/not/here", IncludeComposer: true, AdvisoryPaths: []string{"/definitely/not/here/a.json"}})
	if len(p.Candidates) != 2 || p.Candidates[0].Requires != "wp-includes/version.php" || p.Candidates[1].Requires != "web/wp/wp-includes/version.php" {
		t.Fatalf("candidates = %+v", p.Candidates)
	}
	if p.Composer == nil || p.Composer.MaxBytes != policy.MaxComposerLockBytes || len(p.Advisories) != 1 || !p.Advisories[0].InsideRoot {
		t.Fatalf("plan = %+v", p)
	}
	if got := p.Candidates[1].Reads[2].Pattern; got != "web/app/plugins/*.php" {
		t.Fatalf("bedrock pattern %q", got)
	}
	p = Plan(Options{Root: "x", CoreDir: "wp", ContentDir: "content"})
	if len(p.Candidates) != 1 || p.Candidates[0].Reads[0].Pattern != "wp/wp-includes/version.php" || p.Candidates[0].Reads[10].Pattern != "content/themes/*/style.css" || p.Candidates[0].Reads[8].Pattern != "content/mu-plugins/*/*.php" {
		t.Fatalf("custom plan = %+v", p.Candidates)
	}
	p = Plan(Options{Root: "x", CoreDir: "wp"})
	if p.Candidates[0].ContentDir != "wp/wp-content" {
		t.Fatalf("core-only content = %s", p.Candidates[0].ContentDir)
	}
}

// TestDatasetInsideRootByIdentity: the dataset-inside-root check compares
// file identity: a symlink into the root and, on case-insensitive
// filesystems, another letter case of the root are both refused.
func TestDatasetInsideRootByIdentity(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "Site")
	copyTree(t, filepath.Join(sites, "standard"), root)
	data, err := os.ReadFile(dataset)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "wp-content", "ds.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(filepath.Join(root, "wp-content"), link); err != nil {
		t.Fatal(err)
	}
	paths := []string{filepath.Join(link, "ds.json")}
	upper := filepath.Join(base, "SITE")
	if _, err := os.Stat(upper); err == nil { // case-insensitive filesystem
		paths = append(paths, filepath.Join(upper, "wp-content", "ds.json"))
	}
	for _, p := range paths {
		_, err := Run(Options{Root: root, AdvisoryPaths: []string{p}, Now: sampleNow})
		var se *Error
		if !errors.As(err, &se) || se.Kind != KindUsage || se.Field != FieldAdvisories {
			t.Errorf("%s: err = %v, want the inside-root refusal", p, err)
		}
	}
}

// TestDatasetSymlink: --advisories may be a symbolic link (advisories.json
// -> advisories-2026-12-15.json); the location rule is applied to the file
// the link names, never to the link itself.
func TestDatasetSymlink(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "site")
	copyTree(t, filepath.Join(sites, "standard"), root)
	data, err := os.ReadFile(dataset)
	if err != nil {
		t.Fatal(err)
	}
	write := func(p string) string {
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	link := func(name, target string) string {
		p := filepath.Join(base, name)
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	dated := write(filepath.Join(base, "advisories-2026-12-15.json"))
	inside := write(filepath.Join(root, "wp-content", "ds.json"))
	link("b.json", "a.json")
	for _, c := range []struct {
		name, path string
		kind       Kind // 0: accepted
		field      string
		reason     string
	}{
		{"link to the dataset", link("advisories.json", filepath.Base(dated)), 0, "", ""},
		{"link to a link", link("latest.json", "advisories.json"), 0, "", ""},
		{"link into the site", link("evil.json", inside), KindUsage, FieldAdvisories, "outside the scan directory"},
		{"dangling", link("gone.json", "nope.json"), KindDataset, "", "could not be read"},
		{"loop", link("a.json", "b.json"), KindDataset, "", "symbolic links"},
	} {
		inv, err := Run(Options{Root: root, AdvisoryPaths: []string{c.path}, Now: sampleNow})
		if c.kind == 0 {
			if err != nil || inv.Advisories == nil || inv.Advisories.Records == 0 {
				t.Errorf("%s: err %v, want a vulnerability check", c.name, err)
			}
			continue
		}
		var se *Error
		if !errors.As(err, &se) || se.Kind != c.kind || se.Field != c.field || !strings.Contains(se.Reason, c.reason) {
			t.Errorf("%s: err = %#v, want kind %d %q", c.name, err, c.kind, c.reason)
		}
	}
}

func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestAcceptedFailsClosed: Run never scans with a file that was named but not
// read, or that lies inside the site.
func TestAcceptedFailsClosed(t *testing.T) {
	site := filepath.Join(t.TempDir(), "site")
	if err := os.CopyFS(site, os.DirFS(filepath.Join(sites, "standard"))); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(site, "accepted.json")
	if err := os.WriteFile(inside, []byte(`{"format":"fleetrune-accepted","version":"1.0","accepted":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := acceptedfile.Load(inside, nil, sampleNow)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		opts  Options
		kind  Kind
		field string
	}{
		"not read":        {Options{AdvisoryPaths: []string{dataset}, AcceptedPath: inside}, KindFatal, ""},
		"no path":         {Options{AdvisoryPaths: []string{dataset}, Accepted: file}, KindFatal, ""},
		"no dataset":      {Options{AcceptedPath: inside, Accepted: file}, KindUsage, FieldAccepted},
		"inside the site": {Options{AdvisoryPaths: []string{dataset}, AcceptedPath: inside, Accepted: file}, KindUsage, FieldAccepted},
	} {
		c.opts.Root, c.opts.Now = site, sampleNow
		inv, err := Run(c.opts)
		var se *Error
		if inv != nil || !errors.As(err, &se) || se.Kind != c.kind || se.Field != c.field {
			t.Errorf("%s: %v, %v", name, inv != nil, err)
		}
	}
}

func TestFutureDataWithUncheckedRecords(t *testing.T) {
	inv, err := Run(Options{Root: mustAbs(t, filepath.Join(sites, "standard")), AdvisoryPaths: []string{mustAbs(t, dataset)}, Version: "0.3.1-dev", Now: sampleNow.Add(-5 * 24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if inv.SchemaVersion != "1.0" || !inv.Advisories.Stale || len(inv.Advisories.Undetermined) == 0 || inv.Status != "partial" {
		t.Errorf("want the partial inventory with the original clock warning, got %s: %+v", inv.SchemaVersion, inv.Advisories)
	}
}
