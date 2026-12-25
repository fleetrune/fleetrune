package upload

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report"
)

// sample returns a synthetic report with a label, a custom plugin, Composer
// packages and one finding, as `fleetrune scan --format=json` writes it.
func sample(t testing.TB, edit func(*model.Inventory)) []byte {
	t.Helper()
	s := model.Str
	none := []model.SkippedCount{}
	inv := &model.Inventory{
		SchemaVersion: "1.0", ScannerVersion: "0.1.2", CollectedAt: "2026-12-15T09:00:00Z",
		Label: s("Example Shop"), Status: model.StatusComplete,
		WordPress: model.WordPress{Layout: model.LayoutBedrock, Version: s("6.7.1")},
		Plugins: []model.Plugin{
			{Slug: "contact-form-7", EntryID: "contact-form-7/wp-contact-form-7.php", Kind: model.PluginStandard, Version: s("5.3.1"), OriginHint: model.OriginUnknown},
			{Slug: "example-booking", EntryID: "example-booking/booking.php", Kind: model.PluginStandard, Version: s("1.0"), OriginHint: model.OriginCustomUpdateSource},
		},
		Themes:   []model.Theme{{Slug: "storefront", Version: s("4.1.0")}},
		Composer: []model.ComposerPackage{{Name: "example/private-lib", Version: "1.2.3", Group: model.ComposerRuntime}},
		Advisories: &model.AdvisoryMeta{Source: "wordfence", FetchedAt: "2026-12-15T06:00:00Z", Records: 15,
			Attribution: "composer: \"label\" {[", Undetermined: []model.ComponentRef{}},
		Findings: []model.Finding{{ComponentType: "plugin", Slug: "contact-form-7", EntryID: s("contact-form-7/wp-contact-form-7.php"),
			InstalledVersion: "5.3.1", AdvisoryID: "made-up-1", Title: "Made-up problem", Severity: "high", Source: "wordfence", Confidence: "slug_and_version"}},
		Checks: []model.Check{
			{ID: "core", Status: "ok", Skipped: none}, {ID: "plugins", Status: "ok", Skipped: none}, {ID: "themes", Status: "ok", Skipped: none},
			{ID: "composer", Status: "ok", Skipped: none}, {ID: "advisories", Status: "ok", Skipped: none},
		},
	}
	if edit != nil {
		edit(inv)
	}
	if err := report.Validate(inv); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	b, err := report.MarshalJSON(inv)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func decode(t *testing.T, b []byte) *model.Inventory {
	t.Helper()
	inv, err := report.Decode(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("the redacted report is not valid: %v\n%s", err, b)
	}
	return inv
}

func TestRedactNothingKeepsEveryByte(t *testing.T) {
	// Not FleetRune's own spacing: what is sent is the file, not a rewrite.
	in := bytes.ReplaceAll(sample(t, nil), []byte("  "), []byte(" \t "))
	out, _, err := Redact(in, Removal{})
	if err != nil || !bytes.Equal(in, out) {
		t.Fatalf("bytes changed (err %v)", err)
	}
}

func TestRedact(t *testing.T) {
	in := sample(t, nil)
	out, inv, err := Redact(in, Removal{Label: true, Composer: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{"Example Shop", "example/private-lib"} {
		if bytes.Contains(out, []byte(gone)) {
			t.Errorf("%q is still in the report", gone)
		}
	}
	got, want := decode(t, out), decode(t, in)
	want.Label, want.Composer = nil, nil
	// As if the scan had not been asked for Composer packages.
	want.Checks[3] = model.Check{ID: "composer", Status: "skipped", Reason: model.Str("not_enabled"), Skipped: []model.SkippedCount{}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("more changed than asked:\n got %+v\nwant %+v", got, want)
	}
	if !reflect.DeepEqual(got, inv) {
		t.Error("the returned inventory is not the one in the returned bytes")
	}
	// Findings, plugins and everything else stay, and the result is the same
	// every time: the service recognises a repeated report by its bytes.
	again, _, _ := Redact(in, Removal{Label: true, Composer: true})
	if !bytes.Equal(out, again) || len(got.Findings) != 1 || len(got.Plugins) != 2 {
		t.Error("not deterministic, or findings or plugins were lost")
	}
}

// A Composer check that had a problem keeps saying so: removing the list
// must not turn a partial report into a complete one.
func TestRedactKeepsProblems(t *testing.T) {
	in := sample(t, func(inv *model.Inventory) {
		inv.Status = model.StatusPartial
		inv.Checks[3].Status, inv.Checks[3].Reason = "partial", model.Str("malformed")
	})
	out, _, err := Redact(in, Removal{Composer: true})
	if err != nil {
		t.Fatal(err)
	}
	got := decode(t, out)
	if got.Composer != nil || got.Status != "partial" || got.Checks[3].Status != "partial" || *got.Checks[3].Reason != "malformed" {
		t.Errorf("status %s, composer check %+v", got.Status, got.Checks[3])
	}
}

// With nothing to remove, the reason why there is no list is kept.
func TestRedactNothingThere(t *testing.T) {
	in := sample(t, func(inv *model.Inventory) {
		inv.Label, inv.Composer = nil, nil
		inv.Checks[3].Status, inv.Checks[3].Reason = "skipped", model.Str("not_found")
	})
	out, _, err := Redact(in, Removal{Label: true, Composer: true})
	if err != nil || !bytes.Equal(in, out) {
		t.Errorf("changed a report with nothing to remove (err %v)", err)
	}
}

func TestRedactRefuses(t *testing.T) {
	good := string(sample(t, nil))
	for name, in := range map[string]string{
		"not JSON":        "<html>",
		"empty":           "",
		"trailing data":   good + "{}",
		"duplicate label": strings.Replace(good, `"status"`, `"label": null, "status"`, 1),
		"unknown field":   strings.Replace(good, `"status"`, `"password": "x", "status"`, 1),
		"newer format":    strings.Replace(good, `"1.0"`, `"1.4"`, 1),
	} {
		if out, _, err := Redact([]byte(in), Removal{Label: true}); err == nil || out != nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, _, err := Redact([]byte(strings.Repeat(" ", 9<<20)), Removal{}); !errors.Is(err, report.ErrTooLarge) {
		t.Errorf("9 MiB: %v", err)
	}
}

// The reasons of accepted findings stay when something else is removed.
func TestRedactFormat11(t *testing.T) {
	in := sample(t, func(inv *model.Inventory) {
		inv.Extend()
		inv.AcceptedFile = true
		inv.Findings[0].Accepted = &model.Acceptance{Reason: `"label": "composer"`, Expires: "2027-03-31"}
	})
	out, inv, err := Redact(in, Removal{Label: true, Composer: true})
	if err != nil || inv.Label != nil || inv.Composer != nil || inv.Findings[0].Accepted == nil || !bytes.Contains(out, []byte(`"reason": "\"label\": \"composer\""`)) {
		t.Errorf("err %v\n%s", err, out)
	}
}

func TestRedactReasons(t *testing.T) {
	in := sample(t, func(inv *model.Inventory) {
		inv.Extend()
		inv.AcceptedFile = true
		f := inv.Findings[0]
		for i := range 4 {
			f.AdvisoryID = "made-up-" + string(rune('a'+i))
			inv.Findings = append(inv.Findings, f)
		}
		inv.Findings[0].Accepted = &model.Acceptance{Reason: "Ask \"Maija\" \\ the <admin>", Expires: "2027-03-31"}
		inv.Findings[2].ExpiredAcceptance = &model.Acceptance{Reason: "accepted", Expires: "2026-12-14"}
		inv.Findings[4].Accepted = &model.Acceptance{Reason: "x", Expires: "2026-12-15"}
	})
	want := decode(t, in)
	for _, a := range []*model.Acceptance{want.Findings[0].Accepted, want.Findings[2].ExpiredAcceptance, want.Findings[4].Accepted} {
		a.Reason = ""
	}
	out, inv, err := Redact(in, Removal{Reasons: true})
	if err != nil || !reflect.DeepEqual(inv, want) || !reflect.DeepEqual(decode(t, out), want) || bytes.Contains(out, []byte("Maija")) {
		t.Fatalf("err %v\n%s", err, out)
	}
	if again, _, err := Redact(out, Removal{Reasons: true}); err != nil || !bytes.Equal(again, out) {
		t.Errorf("a second time gives something else (err %v)", err)
	}
	// Together with the others, whose places in the file are before and after.
	all, inv, err := Redact(in, Removal{Label: true, Composer: true, Reasons: true})
	if err != nil || inv.Label != nil || inv.Composer != nil || !reflect.DeepEqual(inv.Findings, want.Findings) {
		t.Errorf("err %v\n%s", err, all)
	}
	if out, _, err := Redact(sample(t, nil), Removal{Reasons: true}); err != nil || !bytes.Equal(out, sample(t, nil)) {
		t.Errorf("changed a report without reasons (err %v)", err)
	}
	// One that is null already stays as it is, and the others go.
	mixed := bytes.Replace(in, []byte(`"reason": "accepted"`), []byte(`"reason": null`), 1)
	if got, inv, err := Redact(mixed, Removal{Reasons: true}); err != nil || !bytes.Equal(got, out) || !reflect.DeepEqual(inv, want) {
		t.Errorf("with one left out before: err %v\n%s", err, got)
	}
	// null can be longer than the reason was.
	in = append(in, bytes.Repeat([]byte(" "), policy.MaxOutputBytes-len(in))...)
	if _, _, err := Redact(in, Removal{}); err != nil {
		t.Fatal(err)
	}
	short := bytes.Replace(in, []byte(`"Ask \"Maija\" \\ the <admin>"`), []byte(`"x"`), 1)
	short = bytes.Replace(short, []byte(`"reason": "accepted"`), []byte(`"reason": "y"`), 1)
	short = append(short, bytes.Repeat([]byte(" "), policy.MaxOutputBytes-len(short))...)
	if _, _, err := Redact(short, Removal{Reasons: true}); !errors.Is(err, report.ErrTooLarge) {
		t.Errorf("over the limit: %v", err)
	}
}

// composerSample is the report of a scan with a dataset for each kind of
// component, the list of known exploited vulnerabilities and an accepted file:
// findings about packages first, in the middle and last, one that names a
// package beside the plugin, and an acceptance of each kind.
func composerSample(t testing.TB, edit func(*model.Inventory)) []byte {
	return sample(t, func(inv *model.Inventory) {
		s := model.Str
		inv.ComposerAdvisories = &model.AdvisoryMeta{Source: "osv-packagist", FetchedAt: "2026-12-15T06:00:00Z", Records: 9, Attribution: "made-up source",
			Undetermined: []model.ComponentRef{{ComponentType: "composer", Slug: "example/branch-lib", InstalledVersion: s("dev-main"), ComposerGroup: s("development")}}}
		inv.KnownExploited = &model.ExploitedMeta{Source: "cisa-kev", ReleasedAt: "2026-12-14T12:00:00Z", FetchedAt: "2026-12-15T06:00:00Z", Entries: 5}
		inv.AcceptedFile, inv.Status = true, model.StatusPartial
		inv.Checks[4].Status, inv.Checks[4].Reason = "partial", s("undetermined")
		inv.Composer = append(inv.Composer, model.ComposerPackage{Name: "example/branch-lib", Version: "dev-main", Group: model.ComposerDevelopment},
			model.ComposerPackage{Name: "example/contact-form-7", Version: "5.3.1", Group: model.ComposerRuntime},
			model.ComposerPackage{Name: "wpackagist-plugin/example-gone", Version: "1.0", Group: model.ComposerRuntime})
		plugin := inv.Findings[0]
		pkg := model.Finding{ComponentType: "composer", Slug: "example/private-lib", InstalledVersion: "1.2.3", AdvisoryID: "GHSA-made-up", Title: "Problem in private-lib",
			Severity: "high", Source: "osv-packagist", Confidence: "slug_and_version", ComposerGroup: s("runtime")}
		keep := &model.Acceptance{Reason: "About private-lib: \"],[\" }", Expires: "2027-03-31"}
		old := &model.Acceptance{Reason: "Waiting", Expires: "2026-11-30"}
		marked := &model.Exploited{CVE: "CVE-2026-10001", DateAdded: "2026-12-01"}
		a, b, c, d := pkg, pkg, pkg, pkg
		a.Accepted, b.ExpiredAcceptance = keep, old
		c.CVE, c.KnownExploited, c.SuspendedAcceptance = s("CVE-2026-10001"), marked, keep
		merged, suspended := plugin, plugin
		merged.AdvisoryID, merged.Accepted = "made-up-2", &model.Acceptance{Reason: keep.Reason, Expires: keep.Expires, AcceptExploited: true}
		merged.AlsoReported = []model.OtherReport{{ComponentType: "composer", Slug: "example/contact-form-7", ComposerGroup: s("runtime"), InstalledVersion: "5.3.1",
			AdvisoryID: "GHSA-made-up-2", Severity: "critical", Source: "osv-packagist"}}
		merged.Severity, merged.CVSS, merged.SeveritySource = "critical", nil, s("osv-packagist")
		// What may have come from the package's report, and stays.
		merged.CVE, merged.OtherCVEs, merged.KnownExploited = s("CVE-2026-10001"), []string{"CVE-2026-10002"}, marked
		suspended.AdvisoryID, suspended.CVE, suspended.KnownExploited, suspended.SuspendedAcceptance = "made-up-3", s("CVE-2026-10001"), marked, keep
		inv.Findings = []model.Finding{a, b, plugin, c, merged, suspended, d}
		inv.Extend()
		if edit != nil {
			edit(inv)
		}
	})
}

// Without Composer packages, nothing in the report names one, and the rest is
// as it was.
func TestRedactComposerFindings(t *testing.T) {
	in := composerSample(t, nil)
	out, inv, err := Redact(in, Removal{Composer: true})
	if err != nil {
		t.Fatal(err)
	}
	if f := inv.Findings[1]; f.KnownExploited == nil || len(f.OtherCVEs) != 1 {
		t.Errorf("the plugin's finding looks less urgent than it is: %+v", f)
	}
	if f := inv.Findings[1]; f.Severity != "critical" || f.SeveritySource == nil || *f.SeveritySource != "osv-packagist" || bytes.Count(out, []byte("osv-packagist")) != 1 {
		t.Errorf("the source of the severity is lost: %+v", f)
	}
	if inv.MissingSoftware == nil || *inv.MissingSoftware != 1 {
		t.Errorf("nobody learns that a plugin was not found: %v", inv.MissingSoftware)
	}
	for _, gone := range []string{"example/", "example-gone", "wpackagist", "GHSA-", "dev-main", `"composer_group": "`} {
		if bytes.Contains(out, []byte(gone)) {
			t.Errorf("%q is still in the report", gone)
		}
	}
	want := decode(t, in)
	want.Composer, want.ComposerAdvisories = nil, nil
	want.Findings = []model.Finding{want.Findings[2], want.Findings[4], want.Findings[5]}
	want.Findings[1].AlsoReported = []model.OtherReport{}
	// The only problem was a package without a comparable version.
	want.Checks[3].Status, want.Checks[3].Reason = "skipped", model.Str("not_enabled")
	want.Checks[4].Status, want.Checks[4].Reason = "ok", nil
	want.Status = "complete"
	if got := decode(t, out); !reflect.DeepEqual(got, want) || !reflect.DeepEqual(inv, want) {
		t.Errorf("got\n%s", out)
	}
	if again, _, err := Redact(out, Removal{Composer: true}); err != nil || !bytes.Equal(again, out) {
		t.Errorf("a second time gives something else (err %v)", err)
	}
	// Every combination of findings to leave out gives valid JSON.
	all := decode(t, in).Findings
	for mask := range 1 << len(all) {
		in := composerSample(t, func(inv *model.Inventory) {
			inv.Findings = []model.Finding{}
			for i, f := range all {
				if mask>>i&1 == 1 {
					inv.Findings = append(inv.Findings, f)
				}
			}
		})
		kept := 0
		for _, i := range []int{2, 4, 5} {
			kept += mask >> i & 1
		}
		for _, r := range []Removal{{Composer: true}, {Composer: true, Reasons: true, Label: true}} {
			if _, inv, err := Redact(in, r); err != nil || inv.Findings == nil || len(inv.Findings) != kept {
				t.Fatalf("findings %b: err %v", mask, err)
			}
		}
	}
}

// The advisories check says what a scan without Composer packages would say.
// What the report cannot tell apart stays a problem.
func TestRedactComposerCheck(t *testing.T) {
	type M = model.Inventory
	core := model.ComponentRef{ComponentType: "core", Slug: "wordpress"}
	check := func(inv *M, status, reason string) {
		inv.Checks[4].Status, inv.Checks[4].Reason = status, model.Str(reason)
		if inv.Status = "complete"; status != "stale" {
			inv.Status = "partial"
		}
	}
	for name, c := range map[string]struct {
		edit                   func(*M)
		status, reason, report string
	}{
		"stale packages": {func(inv *M) {
			inv.ComposerAdvisories.Stale, inv.ComposerAdvisories.Undetermined = true, []model.ComponentRef{}
			check(inv, "stale", "stale_dataset")
		}, "ok", "", "complete"},
		"stale plugins": {func(inv *M) {
			inv.Advisories.Stale, inv.ComposerAdvisories.Undetermined = true, []model.ComponentRef{}
			check(inv, "stale", "stale_dataset")
		}, "stale", "stale_dataset", "complete"},
		"stale plugins, unknown package": {func(inv *M) { inv.Advisories.Stale = true; check(inv, "partial", "multiple") }, "stale", "stale_dataset", "complete"},
		"unknown core":                   {func(inv *M) { inv.Advisories.Undetermined = []model.ComponentRef{core} }, "partial", "undetermined", "partial"},
		"unknown core, stale packages": {func(inv *M) {
			inv.Advisories.Undetermined, inv.ComposerAdvisories.Stale = []model.ComponentRef{core}, true
			check(inv, "partial", "multiple")
		}, "partial", "undetermined", "partial"},
		"stale plugins, unknown core": {func(inv *M) {
			inv.Advisories.Undetermined, inv.Advisories.Stale = []model.ComponentRef{core}, true
			check(inv, "partial", "multiple")
		}, "partial", "multiple", "partial"},
		"no themes": {func(inv *M) {
			inv.Themes, inv.MissingSoftware = nil, nil
			inv.Checks[2].Status, inv.Checks[2].Reason = "failed", model.Str("unreadable")
		}, "partial", "undetermined", "partial"},
		// Findings were cut off, and nobody knows which.
		"too many findings":       {func(inv *M) { check(inv, "partial", "limit_reached") }, "partial", "limit_reached", "partial"},
		"a reason from elsewhere": {func(inv *M) { check(inv, "partial", "malformed") }, "partial", "malformed", "partial"},
	} {
		_, inv, err := Redact(composerSample(t, c.edit), Removal{Composer: true})
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		got := ""
		if r := inv.Checks[4].Reason; r != nil {
			got = *r
		}
		if inv.Checks[4].Status != c.status || got != c.reason || inv.Status != c.report || inv.Advisories == nil {
			t.Errorf("%s: %s report, check %s %s; want %s, %s %s", name, inv.Status, inv.Checks[4].Status, got, c.report, c.status, c.reason)
		}
	}
	// "multiple" can hide that findings were cut off. FleetRune writes no file
	// as large as this one would be, so it is not a whole report. A finding that
	// several advisories report counts once for each, as in internal/advisory.
	merged := make([]model.Finding, policy.MaxFindings/2)
	for i := range merged {
		merged[i].AlsoReported = make([]model.OtherReport, 1)
	}
	for name, fs := range map[string][]model.Finding{"findings": make([]model.Finding, policy.MaxFindings), "merged findings": merged} {
		reason := model.Str("multiple")
		c := advisoriesWithoutComposer(&M{Advisories: &model.AdvisoryMeta{}, Plugins: []model.Plugin{}, Themes: []model.Theme{}, Findings: fs},
			model.Check{ID: "advisories", Status: "partial", Reason: reason})
		if c.Status != "partial" || c.Reason == nil || *c.Reason != "limit_reached" || *reason != "multiple" {
			t.Errorf("as many %s as fit: %+v", name, c)
		}
	}
}

// When only Composer packages were checked, the report without them was not
// checked at all. An empty list of findings would say that it is clear.
func TestRedactOnlyComposerChecked(t *testing.T) {
	for _, reason := range []string{"no_dataset", "multiple"} {
		in := composerSample(t, func(inv *model.Inventory) {
			inv.Advisories = nil
			fs := inv.Findings
			inv.Findings = []model.Finding{fs[0], fs[1], fs[3], fs[6]}
			inv.Checks[4].Reason = model.Str(reason)
		})
		out, inv, err := Redact(in, Removal{Composer: true, Reasons: true})
		if err != nil {
			t.Fatal(err)
		}
		if c := inv.Checks[4]; inv.Findings != nil || inv.Advisories != nil || inv.ComposerAdvisories != nil || c.Status != "skipped" || *c.Reason != "no_dataset" || inv.Status != "complete" {
			t.Errorf("%s: %s", reason, out)
		}
	}
}

// A site without a composer.lock has no package to leave out.
func TestRedactNoComposerLock(t *testing.T) {
	in := composerSample(t, func(inv *model.Inventory) {
		inv.Composer, inv.ComposerAdvisories.Undetermined = nil, []model.ComponentRef{}
		inv.Checks[3].Status, inv.Checks[3].Reason = "skipped", model.Str("not_found")
		inv.Checks[4].Status, inv.Checks[4].Reason, inv.Status = "ok", nil, "complete"
		inv.Findings = inv.Findings[2:3]
	})
	if out, _, err := Redact(in, Removal{Composer: true}); err != nil || !bytes.Equal(in, out) {
		t.Errorf("changed a report without packages (err %v)", err)
	}
}

// An acceptance that is suspended keeps its reason in the report too.
func TestRedactSuspendedReason(t *testing.T) {
	in := composerSample(t, func(inv *model.Inventory) { inv.Findings = inv.Findings[5:6] })
	if !HasReasons(decode(t, in)) {
		t.Fatal("the reason is not seen")
	}
	out, inv, err := Redact(in, Removal{Reasons: true})
	if err != nil || bytes.Contains(out, []byte("private-lib:")) || inv.Findings[0].SuspendedAcceptance.Reason != "" || inv.Findings[0].KnownExploited == nil {
		t.Errorf("err %v\n%s", err, out)
	}
}

// A report without any reason needs no decision, also when findings are
// accepted. Somebody's own text is a reason whatever it says, such as the
// sentence that an earlier build wrote in place of one.
func TestHasReasons(t *testing.T) {
	const own = "The reason was left out of this upload."
	in := composerSample(t, func(inv *model.Inventory) {
		inv.Findings[5].SuspendedAcceptance = &model.Acceptance{Reason: own, Expires: "2027-03-31"}
	})
	out, inv, err := Redact(in, Removal{Reasons: true})
	if err != nil || HasReasons(inv) || HasReasons(decode(t, out)) || bytes.Contains(out, []byte(own)) {
		t.Errorf("err %v\n%s", err, out)
	}
	if inv := decode(t, in); !HasReasons(&model.Inventory{Findings: inv.Findings[5:6]}) {
		t.Error("a person's own text does not count as a reason")
	}
	for _, f := range inv.Findings {
		if f.Accepted != nil && f.Accepted.Expires == "" {
			t.Errorf("the acceptance is gone: %+v", f)
		}
	}
}

// --remove-reasons keeps what the entry covers.
func TestRedactReasonsKeepsTheRest(t *testing.T) {
	in := composerSample(t, func(inv *model.Inventory) {
		inv.Findings = inv.Findings[4:5]
		inv.Findings[0].Accepted = &model.Acceptance{Reason: "x", Expires: "2027-03-31", AcceptExploited: true}
	})
	_, inv, err := Redact(in, Removal{Reasons: true})
	if err != nil || *inv.Findings[0].Accepted != (model.Acceptance{Expires: "2027-03-31", AcceptExploited: true}) {
		t.Errorf("err %v: %+v", err, inv.Findings[0].Accepted)
	}
}

// A format that the decoder learns is not sent before the preview describes it.
func TestRedactUnknownFormat(t *testing.T) {
	defer func(k []string) { knownSchemas = k }(knownSchemas)
	knownSchemas = []string{"1.1"}
	if out, _, err := Redact(sample(t, nil), Removal{}); !errors.Is(err, ErrSchema) || out != nil {
		t.Errorf("accepted (err %v)", err)
	}
}

// advisedSample is sample after a scan with --accepted and
// testdata/advisories/sample-update-advice.json, by a FleetRune that writes
// format 1.2: the highest fix of woocommerce 9.4.2, 9.4.3, is vulnerable itself,
// so update_to is null and update_advice says "9.4.4, not 9.4.3". edit runs
// last.
func advisedSample(t testing.TB, edit func(*model.Inventory)) []byte {
	return sample(t, func(inv *model.Inventory) {
		inv.ScannerVersion, inv.AcceptedFile = "0.4.0", true
		inv.Plugins = append(inv.Plugins, model.Plugin{Slug: "woocommerce", EntryID: "woocommerce/woocommerce.php", Kind: model.PluginStandard,
			Version: model.Str("9.4.2"), OriginHint: model.OriginUnknown})
		mine := inv.Findings
		var targets []advisory.UpdateTarget
		c, err := advisory.Match([]string{"../../testdata/advisories/sample-update-advice.json"}, inv,
			advisory.Options{Now: time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC), MaxAge: 3650 * 24 * time.Hour, Updates: &targets})
		if err != nil || c.Status != model.CheckOK || len(inv.Findings) != 1 {
			t.Fatalf("match: %v, %+v, %d findings", err, c, len(inv.Findings))
		}
		inv.Checks[4] = c
		inv.Findings = append(mine, inv.Findings...)
		inv.Extend()
		advisory.SetUpdates(inv, targets)
		if edit != nil {
			edit(inv)
		}
	})
}

// wooAdvice is what the scan says about woocommerce in advisedSample.
var wooAdvice = &model.UpdateAdvice{Version: "9.4.4", InsteadOf: model.Str("9.4.3"), State: model.AdviceClean}

// Format 1.2 is sent. Every option leaves update_advice as it is: it holds
// version numbers and a state, names nothing that an option leaves out, and the
// result is still a valid report of format 1.2.
func TestRedactFormat12(t *testing.T) {
	in := advisedSample(t, func(inv *model.Inventory) {
		inv.Findings[0].Accepted = &model.Acceptance{Reason: "Ask Maija", Expires: "2027-03-31"}
	})
	orig := decode(t, in)
	if f := orig.Findings[1]; orig.SchemaVersion != "1.2" || f.UpdateTo != nil || !reflect.DeepEqual(f.UpdateAdvice, wooAdvice) || orig.Findings[0].UpdateAdvice != nil {
		t.Fatalf("not the fixture this test is about:\n%s", in)
	}
	if out, _, err := Redact(in, Removal{}); err != nil || !bytes.Equal(in, out) {
		t.Fatalf("bytes changed (err %v)", err)
	}
	for name, c := range map[string]struct {
		r    Removal
		edit func(*model.Inventory)
	}{
		"label":   {Removal{Label: true}, func(inv *model.Inventory) { inv.Label = nil }},
		"reasons": {Removal{Reasons: true}, func(inv *model.Inventory) { inv.Findings[0].Accepted.Reason = "" }},
		"composer": {Removal{Composer: true}, func(inv *model.Inventory) {
			inv.Composer = nil
			inv.Checks[3] = model.Check{ID: "composer", Status: "skipped", Reason: model.Str("not_enabled"), Skipped: []model.SkippedCount{}}
		}},
	} {
		out, inv, err := Redact(in, c.r)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want := decode(t, in)
		c.edit(want)
		if got := decode(t, out); !reflect.DeepEqual(got, want) || !reflect.DeepEqual(inv, want) || got.SchemaVersion != "1.2" {
			t.Errorf("%s: more or less changed than asked:\n%s", name, out)
		}
		if !bytes.Contains(out, []byte(`"update_advice": {
        "version": "9.4.4",
        "instead_of": "9.4.3",
        "state": "clean"
      },`)) {
			t.Errorf("%s: the advice changed:\n%s", name, out)
		}
	}
	all, inv, err := Redact(in, Removal{Label: true, Composer: true, Reasons: true})
	if err != nil || inv.SchemaVersion != "1.2" || !reflect.DeepEqual(inv.Findings[1].UpdateAdvice, wooAdvice) || bytes.Contains(all, []byte("Maija")) {
		t.Errorf("all options: err %v\n%s", err, all)
	}
}

// advisedPackages is composerSample in format 1.2: each finding about
// example/private-lib, and with plugin true each about contact-form-7, has a
// fix and update_advice.
func advisedPackages(t testing.TB, plugin bool) []byte {
	return composerSample(t, func(inv *model.Inventory) {
		inv.ScannerVersion = "0.4.0"
		inv.Extend12()
		for i := range inv.Findings {
			f := &inv.Findings[i]
			switch {
			case f.ComponentType == model.ComponentComposer:
				f.FixedVersion = model.Str("1.2.4")
				f.UpdateAdvice = &model.UpdateAdvice{Version: "1.2.5", InsteadOf: model.Str("1.2.4"), State: model.AdviceClean}
			case plugin:
				f.FixedVersion = model.Str("5.3.2")
				f.UpdateAdvice = &model.UpdateAdvice{Version: "5.3.3", InsteadOf: model.Str("5.3.2"), State: model.AdviceUnfixed}
			}
		}
	})
}

// Without Composer packages, their findings go with their advice. A finding
// about a plugin keeps its own, also when a package's report was merged into
// it: it names no package, and the version to update the plugin to is the
// same. The report stays 1.2 and valid when no advice is left that 1.1 could not
// hold: the format may say more than the findings need, never less.
func TestRedactFormat12Composer(t *testing.T) {
	for _, plugin := range []bool{true, false} {
		in := advisedPackages(t, plugin)
		for _, r := range []Removal{{Composer: true}, {Composer: true, Reasons: true, Label: true}} {
			out, inv, err := Redact(in, r)
			if err != nil {
				t.Fatalf("plugin advice %v, %+v: %v", plugin, r, err)
			}
			if got := decode(t, out); got.SchemaVersion != "1.2" || !reflect.DeepEqual(got, inv) || len(got.Findings) != 3 {
				t.Errorf("plugin advice %v, %+v:\n%s", plugin, r, out)
			}
			for _, gone := range []string{`"1.2.4"`, `"1.2.5"`} {
				if bytes.Contains(out, []byte(gone)) {
					t.Errorf("plugin advice %v: %s is still in the report", plugin, gone)
				}
			}
			for _, f := range inv.Findings {
				if plugin != (f.UpdateAdvice != nil && f.UpdateAdvice.Version == "5.3.3" && f.UpdateAdvice.State == model.AdviceUnfixed) {
					t.Errorf("plugin advice %v: %+v", plugin, f.UpdateAdvice)
				}
			}
			if again, _, err := Redact(out, r); err != nil || !bytes.Equal(again, out) {
				t.Errorf("a second time gives something else (err %v)", err)
			}
		}
		// Only the removed findings differ.
		out, _, _ := Redact(in, Removal{Composer: true})
		want := decode(t, in)
		want.Composer, want.ComposerAdvisories = nil, nil
		want.Findings = []model.Finding{want.Findings[2], want.Findings[4], want.Findings[5]}
		want.Findings[1].AlsoReported = []model.OtherReport{}
		want.Checks[3].Status, want.Checks[3].Reason = "skipped", model.Str("not_enabled")
		want.Checks[4].Status, want.Checks[4].Reason = "ok", nil
		want.Status = "complete"
		if got := decode(t, out); !reflect.DeepEqual(got, want) {
			t.Errorf("plugin advice %v: got\n%s", plugin, out)
		}
		// Including them sends every byte.
		if out, _, err := Redact(in, Removal{}); err != nil || !bytes.Equal(out, in) {
			t.Errorf("plugin advice %v: changed without a removal (err %v)", plugin, err)
		}
	}
}

// checkedSample is sample from a scan with --include-composer,
// --no-composer-dev and --core-checksums by a FleetRune that writes format 1.2:
// one core file differs, one is missing, one is outside the read rules.
// With mismatch, the checksum file was for another release instead, so
// nothing was compared. edit runs last.
func checkedSample(t testing.TB, mismatch bool, edit func(*model.Inventory)) []byte {
	return sample(t, func(inv *model.Inventory) {
		inv.ScannerVersion = "0.4.0"
		inv.Extend12()
		inv.ComposerDevelopmentLeftOut = true
		c := &inv.Checks[5]
		if mismatch {
			c.Status, c.Reason = model.CheckPartial, model.Str(model.ReasonVersionMismatch)
			inv.MismatchedChecksumVersion, inv.Status = model.Str("6.6.2"), model.StatusPartial
		} else {
			c.Status, c.Reason = model.CheckOK, nil
			inv.CoreChecksums = &model.CoreChecksums{Version: "6.7.1", Files: 4, Compared: 2, Different: 1, Missing: 1, NotCompared: 1,
				DifferentPaths: []string{"wp-includes/plugin.php"}, MissingPaths: []string{"wp-admin/about.php"},
				NotComparedPaths: []string{}, TooLargePaths: []string{}, NotReadPaths: []string{}, AllExamined: true, PathSet: strings.Repeat("ab", 32)}
		}
		if edit != nil {
			edit(inv)
		}
	})
}

// raw returns the bytes of the top-level values of a report, by name.
func raw(t *testing.T, b []byte) map[string]string {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for k, v := range m {
		out[k] = string(v)
	}
	return out
}

// Every field of the final format 1.2 is sent as it is: the core comparison,
// its path lists and the release of a checksum file for another version are
// public names and numbers, and no option is about them. --remove-composer
// treats composer_development_left_out like the Composer check: when the check
// reads as in a scan without --include-composer, so does the field, which
// such a scan has false. The format stays 1.2, with the sixth check.
func TestRedactFinal12(t *testing.T) {
	for _, mismatch := range []bool{false, true} {
		in := checkedSample(t, mismatch, nil)
		orig := decode(t, in)
		if !orig.ComposerDevelopmentLeftOut || mismatch != (orig.CoreChecksums == nil) || mismatch != (orig.MismatchedChecksumVersion != nil) {
			t.Fatalf("not the fixture this test is about:\n%s", in)
		}
		if out, _, err := Redact(in, Removal{}); err != nil || !bytes.Equal(in, out) {
			t.Fatalf("mismatch %v: bytes changed (err %v)", mismatch, err)
		}
		for name, c := range map[string]struct {
			r    Removal
			edit func(*model.Inventory)
		}{
			"label":   {Removal{Label: true}, func(inv *model.Inventory) { inv.Label = nil }},
			"reasons": {Removal{Reasons: true}, func(*model.Inventory) {}},
			"composer": {Removal{Composer: true}, func(inv *model.Inventory) {
				inv.Composer, inv.ComposerDevelopmentLeftOut = nil, false
				inv.Checks[3] = model.Check{ID: "composer", Status: "skipped", Reason: model.Str("not_enabled"), Skipped: []model.SkippedCount{}}
			}},
			"all": {Removal{Label: true, Composer: true, Reasons: true}, func(inv *model.Inventory) {
				inv.Label, inv.Composer, inv.ComposerDevelopmentLeftOut = nil, nil, false
				inv.Checks[3] = model.Check{ID: "composer", Status: "skipped", Reason: model.Str("not_enabled"), Skipped: []model.SkippedCount{}}
			}},
		} {
			out, inv, err := Redact(in, c.r)
			if err != nil {
				t.Fatalf("mismatch %v, %s: %v", mismatch, name, err)
			}
			want := decode(t, in)
			c.edit(want)
			if got := decode(t, out); !reflect.DeepEqual(got, want) || !reflect.DeepEqual(inv, want) || got.SchemaVersion != "1.2" {
				t.Errorf("mismatch %v, %s: more or less changed than asked:\n%s", mismatch, name, out)
			}
			before, after := raw(t, in), raw(t, out)
			for _, k := range []string{"core_checksums", "mismatched_checksum_version", "schema_version", "status"} {
				if before[k] != after[k] {
					t.Errorf("mismatch %v, %s: %s changed from %s to %s", mismatch, name, k, before[k], after[k])
				}
			}
			if !strings.Contains(after["checks"], `"id": "core_checksums"`) {
				t.Errorf("mismatch %v, %s: the sixth check is gone:\n%s", mismatch, name, out)
			}
			if again, _, err := Redact(out, c.r); err != nil || !bytes.Equal(again, out) {
				t.Errorf("mismatch %v, %s: a second time gives something else (err %v)", mismatch, name, err)
			}
		}
	}
}

// A Composer check that had a problem stays as it is without the list, and so
// does composer_development_left_out: it says how that check ran.
func TestRedactDevelopmentLeftOutWithAProblem(t *testing.T) {
	in := checkedSample(t, false, func(inv *model.Inventory) {
		inv.Checks[3] = model.Check{ID: "composer", Status: "partial", Reason: model.Str("malformed"), Skipped: []model.SkippedCount{}}
		inv.Status = model.StatusPartial
	})
	out, inv, err := Redact(in, Removal{Composer: true})
	if err != nil || inv.Composer != nil || !inv.ComposerDevelopmentLeftOut || inv.Checks[3].Status != "partial" || inv.Status != model.StatusPartial {
		t.Fatalf("err %v\n%s", err, out)
	}
	if !bytes.Contains(out, []byte(`"composer_development_left_out": true`)) {
		t.Errorf("the field changed:\n%s", out)
	}
}

// Nothing that the format does not have gets through, also not inside the
// new objects: the report is decoded strictly before anything is sent.
func TestRedactUnknownFieldIn12(t *testing.T) {
	in := string(checkedSample(t, false, nil))
	for name, bad := range map[string]string{
		"in core_checksums": strings.Replace(in, `"core_checksums": {`, `"core_checksums": {"site_path": "/home/acme/public_html", `, 1),
		"at the top":        strings.Replace(in, `"core_checksums": {`, `"core_files": [], "core_checksums": {`, 1),
		"a site path":       strings.Replace(in, `"wp-includes/plugin.php"`, `"wp-content/uploads/acme-invoices.php"`, 1),
	} {
		if bad == in {
			t.Fatalf("%s: the fixture did not change", name)
		}
		for _, r := range []Removal{{}, {Label: true, Composer: true, Reasons: true}} {
			if out, _, err := Redact([]byte(bad), r); err == nil || out != nil {
				t.Errorf("%s, %+v: accepted", name, r)
			}
		}
	}
}

// A format newer than every one this program knows is refused as newer, not
// as invalid: an older reader fails on its first unknown field, and that would
// send the user looking for a broken file.
func TestRedactNewerFormat(t *testing.T) {
	v12 := string(advisedSample(t, nil))
	v10 := string(sample(t, nil))
	for name, in := range map[string]string{
		"1.5":            strings.Replace(v12, `"schema_version": "1.2"`, `"schema_version": "1.5"`, 1),
		"1.5, 1.0 body":  strings.Replace(v10, `"schema_version": "1.0"`, `"schema_version": "1.5"`, 1),
		"1.10":           strings.Replace(v12, `"schema_version": "1.2"`, `"schema_version": "1.10"`, 1),
		"2.0":            strings.Replace(v12, `"schema_version": "1.2"`, `"schema_version": "2.0"`, 1),
		"escaped 1.5":    strings.Replace(v12, `"schema_version": "1.2"`, `"schema_version": "1\u002e5"`, 1),
		"1.5 with a key": strings.Replace(v12, `"schema_version": "1.2"`, `"schema_version": "1.5", "new": {"x": [1]}`, 1),
	} {
		if out, inv, err := Redact([]byte(in), Removal{Label: true}); !errors.Is(err, ErrSchema) || out != nil || inv != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// What is not a newer version stays invalid.
	for name, in := range map[string]string{
		"0.9":       strings.Replace(v10, `"schema_version": "1.0"`, `"schema_version": "0.9"`, 1),
		"1.3.0":     strings.Replace(v12, `"schema_version": "1.2"`, `"schema_version": "1.3.0"`, 1),
		"01.3":      strings.Replace(v12, `"schema_version": "1.2"`, `"schema_version": "01.3"`, 1),
		"a number":  strings.Replace(v12, `"schema_version": "1.2"`, `"schema_version": 1.3`, 1),
		"not JSON":  strings.Replace(v12, `"schema_version": "1.2"`, `"schema_version": "1.5",,`, 1),
		"no object": `"1.5"`,
	} {
		if _, _, err := Redact([]byte(in), Removal{}); err == nil || errors.Is(err, ErrSchema) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The size limit comes first.
	big := strings.Replace(v12, `"schema_version": "1.2"`, `"schema_version": "1.5"`, 1) + strings.Repeat(" ", policy.MaxOutputBytes)
	if _, _, err := Redact([]byte(big), Removal{}); !errors.Is(err, report.ErrTooLarge) {
		t.Errorf("9 MiB: %v", err)
	}
}

// If the editing had a bug, the check after it must refuse the result: one
// that still holds the value, one that lost a finding, one that is not valid.
func TestRedactChecksItsOwnResult(t *testing.T) {
	defer func() { applyEdits = apply }()
	in := sample(t, nil)
	fewer := sample(t, func(inv *model.Inventory) { inv.Label, inv.Findings = nil, []model.Finding{} })
	for name, wrong := range map[string][]byte{"unchanged": in, "a finding lost": fewer, "cut": in[:len(in)/2], "empty": nil} {
		applyEdits = func([]byte, []edit) []byte { return wrong }
		if out, inv, err := Redact(in, Removal{Label: true}); !errors.Is(err, errRedact) || out != nil || inv != nil {
			t.Errorf("%s: accepted (err %v)", name, err)
		}
	}
}

func FuzzRedact(f *testing.F) {
	f.Add([]byte(`{"label":"x"}`), true, true, true)
	f.Add(composerSample(f, nil), true, true, true)
	f.Add(advisedSample(f, nil), true, true, true)
	f.Add(advisedSample(f, func(inv *model.Inventory) {
		inv.Extend13()
		inv.Client = "north"
		inv.Plugins[0].Active, inv.Themes[0].Active = new(false), new(true)
	}), true, true, true)
	f.Add(composerSample(f, func(inv *model.Inventory) {
		inv.ScannerVersion = "0.6.0"
		inv.Extend14()
		inv.Client = "north"
		inv.WPCLI = &model.WPCLIMeta{File: "private.json", ExportedAt: inv.CollectedAt}
		inv.AdditionalAdvisories = []model.AdvisoryMeta{{Source: "local", FetchedAt: "2026-12-14T00:00:00Z", Records: 1, Attribution: "x", Undetermined: []model.ComponentRef{}}}
		inv.Findings[4].AlsoReported = append(inv.Findings[4].AlsoReported, model.OtherReport{ComponentType: "plugin", Slug: "contact-form-7", InstalledVersion: "5.3.1",
			AdvisoryID: "LOCAL-1", Severity: "medium", Source: "local"})
	}), true, true, true)
	f.Add(advisedPackages(f, true), true, true, true)
	f.Add(checkedSample(f, false, nil), true, true, true)
	f.Add(checkedSample(f, true, nil), true, true, true)
	f.Fuzz(func(t *testing.T, in []byte, label, composer, reasons bool) {
		// The client ID goes with the label, so that the seeds keep their form.
		out, inv, err := Redact(in, Removal{Label: label, Client: label, Composer: composer, Reasons: reasons})
		if err != nil {
			if errors.Is(err, errRedact) {
				t.Fatal("a valid report that cannot be redacted")
			}
			return
		}
		got := decode(t, out)
		if got.SchemaVersion != decode(t, in).SchemaVersion || label && got.Client != "" || !reflect.DeepEqual(got, inv) || label && got.Label != nil || composer && got.Composer != nil {
			t.Fatal("redaction incomplete")
		}
		for _, f := range got.Findings {
			if composer && (f.ComponentType == model.ComponentComposer || f.ReportedByComposer()) {
				t.Fatal("a package is left")
			}
			for _, a := range []*model.Acceptance{f.Accepted, f.ExpiredAcceptance, f.SuspendedAcceptance} {
				if reasons && a != nil && a.Reason != "" {
					t.Fatal("a reason is left")
				}
			}
		}
	})
}

func TestRedactRematch(t *testing.T) {
	in := composerSample(t, func(inv *model.Inventory) {
		inv.Extend12()
		inv.MatchedBy = "0.3.1-dev"
		inv.Rematched, inv.MatchedAt, inv.CollectionStale = true, "2026-12-25T10:00:00Z", true
		inv.Checks[4].Reason = model.Str(model.ReasonMultipleReasons)
	})
	_, got, err := Redact(in, Removal{Composer: true})
	if err != nil || !got.Rematched || got.MatchedBy != "0.3.1-dev" || got.MatchedAt != "2026-12-25T10:00:00Z" || !got.CollectionStale || got.Status != model.StatusPartial || *got.Checks[4].Reason != model.ReasonStaleCollection {
		t.Fatalf("lost age or comparison: %+v %v", got, err)
	}
}

func TestRedactInconsistentScan(t *testing.T) {
	good := advisedSample(t, nil)
	for _, tc := range []struct{ from, to, field string }{
		{"0.4.0", "0.1.0", "scanner_version"},
		{"2026-12-15T00:00:00Z", "2026-12-17T06:00:00Z", "advisories.fetched_at"},
	} {
		doc := bytes.Replace(good, []byte(tc.from), []byte(tc.to), 1)
		if out, _, err := Redact(doc, Removal{Composer: true}); err == nil || !strings.Contains(err.Error(), tc.field) || out != nil {
			t.Errorf("%s: %v", tc.field, err)
		}
	}
}

// The client ID is sent as it is, unless --remove-client leaves it out. Then
// the member goes with one comma and the space before it, whatever its
// spelling and place, and the format stays 1.3.
func TestRedactClient(t *testing.T) {
	original := strings.Replace(string(advisedSample(t, nil)), `"schema_version": "1.2"`, `"schema_version": "1.3"`, 1)
	end := strings.TrimSuffix(strings.TrimSpace(original), "}")
	label := func(before string) string { return strings.Replace(original, ",\n  \"label\":", before+`"label":`, 1) }
	for _, c := range []struct{ data, without string }{
		{strings.Replace(original, "{", `{"client":"private-team",`, 1), original},
		{strings.Replace(original, `"label":`, `"clie\u006et":"private-team","label":`, 1), label(",")},
		{end + `,"client":"private-team"}`, strings.TrimSpace(end) + `}`},
		{strings.Replace(original, `"label":`, `"client" : "private-team" ,"label":`, 1), label(" ,")},
	} {
		for _, label := range []bool{false, true} {
			out, inv, err := Redact([]byte(c.data), Removal{Label: label})
			if err != nil || inv.Client != "private-team" || inv.SchemaVersion != "1.3" || !label && string(out) != c.data {
				t.Fatalf("client not sent as it is: %v\n%s", err, out)
			}
			out, inv, err = Redact([]byte(c.data), Removal{Label: label, Client: true})
			if err != nil || strings.Contains(string(out), "private-team") || inv.Client != "" || inv.SchemaVersion != "1.3" || label == (inv.Label != nil) {
				t.Fatalf("client in upload or error: %v\n%s", err, out)
			}
			if !label && string(out) != c.without {
				t.Errorf("more than the client changed:\n%s", out)
			}
		}
	}
	// Nothing to remove: every byte stays.
	out, _, err := Redact([]byte(original), Removal{Client: true})
	if err != nil || string(out) != original {
		t.Fatalf("%v\n%s", err, out)
	}
}

// siteSample is advisedSample in format 1.3 or 1.4, with a client ID and
// known states, and in 1.4 a saved WP-CLI list and coverage.
func siteSample(t *testing.T, version string, edit func(*model.Inventory)) []byte {
	return advisedSample(t, func(inv *model.Inventory) {
		inv.ScannerVersion = "0.6.0"
		inv.Extend13()
		inv.Client = "private-team"
		inv.Plugins[0].Active, inv.Plugins[1].Active, inv.Themes[0].Active = new(false), new(true), new(true)
		if version == model.SchemaVersionCoverage {
			inv.Extend14()
			inv.WPCLI = &model.WPCLIMeta{File: "private-list.json", ExportedAt: "2026-12-15T08:00:00Z", Unmatched: 1, Warning: model.Str(model.WPCLIUnmatched)}
			inv.PluginCoverage = &model.PluginCoverage{Plugins: []string{"example-booking"}, Themes: []string{"storefront"}}
		}
		if edit != nil {
			edit(inv)
		}
	})
}

// Formats 1.3 and 1.4 are sent with their own version and every field. Each
// removal does what it does to the same report in 1.2, and nothing else.
func TestRedactSendsFormats13And14(t *testing.T) {
	removals := []Removal{{}, {Label: true}, {Client: true}, {Reasons: true}, {Composer: true}, {Label: true, Client: true, Composer: true, Reasons: true}}
	for _, version := range []string{model.SchemaVersionSite, model.SchemaVersionCoverage} {
		in := siteSample(t, version, nil)
		original := decode(t, in)
		for _, r := range removals {
			out, got, err := Redact(in, r)
			if err != nil {
				t.Fatalf("%s %+v: %v", version, r, err)
			}
			if r == (Removal{}) && !bytes.Equal(out, in) {
				t.Errorf("%s: bytes changed without a removal", version)
			}
			// The same removal from the same report in 1.2.
			old := *original
			old.SchemaVersion, old.Client, old.WPCLI, old.PluginCoverage = model.SchemaVersionAdvice, "", nil, nil
			old.Plugins, old.Themes = slicesWithoutActivation(original.Plugins), themesWithoutActivation(original.Themes)
			oldBytes, err := report.MarshalJSON(&old)
			if err != nil {
				t.Fatal(err)
			}
			_, want, err := Redact(oldBytes, Removal{Label: r.Label, Composer: r.Composer, Reasons: r.Reasons})
			if err != nil {
				t.Fatal(err)
			}
			want.SchemaVersion, want.WPCLI, want.PluginCoverage = version, original.WPCLI, original.PluginCoverage
			want.Plugins, want.Themes = original.Plugins, original.Themes
			if !r.Client {
				want.Client = original.Client
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s %+v: not the removal of 1.2:\n%s", version, r, out)
			}
			for _, kept := range []string{`"schema_version": "` + version + `"`, `"active": false`, `"active": true`} {
				if !bytes.Contains(out, []byte(kept)) {
					t.Errorf("%s %+v: lacks %s", version, r, kept)
				}
			}
			if version == model.SchemaVersionCoverage && (!bytes.Contains(out, []byte(`"private-list.json"`)) || !bytes.Contains(out, []byte(`"plugin_coverage"`))) {
				t.Errorf("%s %+v: list details or coverage left out:\n%s", version, r, out)
			}
			if bytes.Contains(out, []byte("private-team")) == r.Client {
				t.Errorf("%s %+v: client ID", version, r)
			}
		}
	}
}

func slicesWithoutActivation(in []model.Plugin) []model.Plugin {
	out := slices.Clone(in)
	for i := range out {
		out[i].Active = nil
	}
	return out
}

func themesWithoutActivation(in []model.Theme) []model.Theme {
	out := slices.Clone(in)
	for i := range out {
		out[i].Active = nil
	}
	return out
}

// The fields of 1.4 are sent wherever they are and however their keys are
// spelled. Only --remove-client takes one of them away.
func TestRedact14(t *testing.T) {
	original := strings.Replace(string(advisedSample(t, nil)), `"schema_version": "1.2"`, `"schema_version": "1.4"`, 1)
	local := `"client":"north","wp_cli":{"file":"private.json","exported_at":"2026-12-01T10:00:00Z","unmatched":1,"warning":"unmatched","stale":true},"plugin_coverage":{"plugins":[],"themes":[]}`
	client, lists, _ := strings.Cut(local, ",")
	escaped := strings.Replace(lists, "wp_cli", `wp_\u0063li`, 1)
	for _, c := range []struct{ doc, without string }{
		{strings.Replace(strings.Replace(original, "{", "{"+client+",", 1), "\n}", ","+escaped+"\n}", 1), strings.Replace(original, "\n}", ","+escaped+"\n}", 1)},
		{strings.Replace(original, "{", "{"+local+",", 1), strings.Replace(original, "{", "{"+lists+",", 1)},
		{strings.Replace(original, `"schema_version": "1.4",`, `"schema_version": "1.4",`+local+",", 1), strings.Replace(original, `"schema_version": "1.4",`, `"schema_version": "1.4",`+lists+",", 1)},
		{strings.Replace(original, "\n}", ","+local+"\n}", 1), strings.Replace(original, "\n}", ","+lists+"\n}", 1)},
	} {
		out, inv, err := Redact([]byte(c.doc), Removal{})
		if err != nil || inv.SchemaVersion != "1.4" || inv.Client != "north" || inv.WPCLI == nil || inv.PluginCoverage == nil || string(out) != c.doc {
			t.Errorf("1.4 not sent as it is: %v\n%s", err, out)
		}
		out, inv, err = Redact([]byte(c.doc), Removal{Client: true})
		if err != nil || inv.SchemaVersion != "1.4" || inv.Client != "" || inv.WPCLI == nil || string(out) != c.without {
			t.Errorf("remove the client of 1.4: %v\n%s", err, out)
		}
	}
}

// A branch checked by hand is sent with its mark and end date. Without the
// packages it goes with their dataset, and the advisory check says only how
// the other components went.
func TestRedactBranchReview(t *testing.T) {
	for _, stale := range []bool{false, true} {
		in := composerSample(t, func(inv *model.Inventory) {
			inv.ScannerVersion = "0.6.0"
			inv.Extend14()
			inv.Client = "north"
			inv.PluginCoverage = &model.PluginCoverage{Plugins: []string{"example-booking"}, Themes: []string{}}
			inv.WPCLI = &model.WPCLIMeta{File: "private.json", ExportedAt: inv.CollectedAt}
			inv.Status = model.StatusComplete
			inv.Checks[4].Status, inv.Checks[4].Reason = "ok", nil
			if stale {
				inv.Advisories.Stale = true
				inv.Checks[4].Status, inv.Checks[4].Reason = "stale", model.Str("stale_dataset")
			}
			r := &inv.ComposerAdvisories.Undetermined[0]
			r.CheckedByHand = true
			r.Details = []model.UncheckedAdvisory{{AdvisoryID: "test", Severity: "high", Affected: []model.AffectedRange{}, AffectedVersions: []string{"1.0"}, FixedVersions: []string{}}}
		})
		dated := bytes.Replace(in, []byte(`"checked_by_hand": true`), []byte(`"checked_by_hand": true, "until": "2027-01-01"`), 1)
		for _, data := range [][]byte{in, dated, bytes.Replace(in, []byte(`"checked_by_hand": true,`), []byte(`"checked_by_\u0068and": true,`), 1)} {
			out, inv, err := Redact(data, Removal{Label: true})
			if err != nil || inv.SchemaVersion != "1.4" || !inv.HasBranchReview() || inv.Client != "north" || inv.WPCLI == nil || inv.PluginCoverage == nil {
				t.Fatalf("branch review not sent: %v\n%s", err, out)
			}
			if bytes.Equal(data, dated) && inv.ComposerAdvisories.Undetermined[0].Until != "2027-01-01" {
				t.Fatalf("end date not sent:\n%s", out)
			}
			if inv.Status != model.StatusComplete || !reflect.DeepEqual(inv.Checks, decode(t, data).Checks) {
				t.Fatalf("checks changed:\n%s", out)
			}
			out, inv, err = Redact(data, Removal{Composer: true})
			if err != nil || inv.SchemaVersion != "1.4" || inv.ComposerAdvisories != nil || inv.HasBranchReview() || inv.Status != model.StatusComplete ||
				bytes.Contains(out, []byte("checked_by")) || bytes.Contains(out, []byte(`"until"`)) || inv.Client != "north" || inv.WPCLI == nil {
				t.Fatalf("remove Composer: %v\n%s", err, out)
			}
			want := model.Check{ID: "advisories", Status: "ok", Skipped: []model.SkippedCount{}}
			if stale {
				want.Status, want.Reason = "stale", model.Str("stale_dataset")
			}
			if !reflect.DeepEqual(inv.Checks[4], want) {
				t.Fatalf("advisory check %+v", inv.Checks[4])
			}
		}
	}
}

// severalDatasets is composerSample in format 1.4 with a second WordPress
// dataset. Its report of the plugin's vulnerability is in also_reported next
// to the package's.
func severalDatasets(t *testing.T, edit func(*model.Inventory)) []byte {
	return composerSample(t, func(inv *model.Inventory) {
		inv.ScannerVersion = "0.6.0"
		inv.Extend14()
		inv.AdditionalAdvisories = []model.AdvisoryMeta{{Source: "local", FetchedAt: "2026-12-14T00:00:00Z", Records: 1, Attribution: "Local notices.", Undetermined: []model.ComponentRef{}}}
		merged := &inv.Findings[4]
		merged.AlsoReported = append(merged.AlsoReported, model.OtherReport{ComponentType: "plugin", Slug: "contact-form-7", InstalledVersion: "5.3.1",
			AdvisoryID: "LOCAL-1", Severity: "medium", Source: "local"})
		if edit != nil {
			edit(inv)
		}
	})
}

// Several WordPress datasets are sent as they are, with the reports of each.
// Without Composer packages only the reports of packages go, and the advisory
// check counts every WordPress dataset.
func TestRedactSeveralDatasets(t *testing.T) {
	staleLocal := func(inv *model.Inventory) {
		inv.AdditionalAdvisories[0].Stale = true
		inv.Checks[4].Reason = model.Str(model.ReasonMultipleReasons)
	}
	uncheckedLocal := func(inv *model.Inventory) {
		inv.AdditionalAdvisories[0].Undetermined = []model.ComponentRef{{ComponentType: "plugin", Slug: "example-booking", EntryID: model.Str("example-booking/booking.php")}}
	}
	ratedLocally := func(inv *model.Inventory) {
		inv.Findings[4].AlsoReported[1].Severity, inv.Findings[4].SeveritySource = "critical", model.Str("local")
	}
	for name, c := range map[string]struct {
		edit         func(*model.Inventory)
		check        model.Check
		status       string
		ratingSource *string
	}{
		"ok":                {nil, model.Check{ID: "advisories", Status: "ok"}, model.StatusComplete, nil},
		"stale":             {staleLocal, model.Check{ID: "advisories", Status: "stale", Reason: model.Str("stale_dataset")}, model.StatusComplete, nil},
		"to check by hand":  {uncheckedLocal, model.Check{ID: "advisories", Status: "partial", Reason: model.Str("undetermined")}, model.StatusPartial, nil},
		"rated by the file": {ratedLocally, model.Check{ID: "advisories", Status: "ok"}, model.StatusComplete, model.Str("local")},
	} {
		in := severalDatasets(t, c.edit)
		out, inv, err := Redact(in, Removal{})
		if err != nil || !bytes.Equal(out, in) || len(inv.AdditionalAdvisories) != 1 || len(inv.Findings[4].AlsoReported) != 2 {
			t.Fatalf("%s: not sent as it is: %v", name, err)
		}
		out, inv, err = Redact(in, Removal{Composer: true, Reasons: true})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		c.check.Skipped = []model.SkippedCount{}
		merged := inv.Findings[1]
		if inv.SchemaVersion != "1.4" || len(inv.AdditionalAdvisories) != 1 || inv.Advisories.Source != "wordfence" || len(inv.Findings) != 3 ||
			len(merged.AlsoReported) != 1 || merged.AlsoReported[0].Source != "local" || merged.Severity != "critical" || !reflect.DeepEqual(merged.SeveritySource, c.ratingSource) ||
			!reflect.DeepEqual(inv.Checks[4], c.check) || inv.Status != c.status || bytes.Contains(out, []byte("osv-packagist")) {
			t.Errorf("%s: %+v %s\n%s", name, merged, inv.Status, out)
		}
	}
}
