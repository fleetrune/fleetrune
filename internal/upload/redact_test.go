package upload

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report"
)

// sample returns a synthetic report with a label, a custom plugin, Composer
// packages and one finding, as `fleetrune scan --format=json` writes it.
func sample(t *testing.T, edit func(*model.Inventory)) []byte {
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
		"newer format":    strings.Replace(good, `"1.0"`, `"1.2"`, 1),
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
		a.Reason = ReasonRemoved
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
	// The sentence can be longer than the reason was.
	in = append(in, bytes.Repeat([]byte(" "), policy.MaxOutputBytes-len(in))...)
	if _, _, err := Redact(in, Removal{}); err != nil {
		t.Fatal(err)
	}
	short := bytes.Replace(in, []byte(`"Ask \"Maija\" \\ the <admin>"`), []byte(`"x"`), 1)
	short = append(short, bytes.Repeat([]byte(" "), policy.MaxOutputBytes-len(short))...)
	if _, _, err := Redact(short, Removal{Reasons: true}); !errors.Is(err, report.ErrTooLarge) {
		t.Errorf("over the limit: %v", err)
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
	f.Fuzz(func(t *testing.T, in []byte, label, composer, reasons bool) {
		out, inv, err := Redact(in, Removal{Label: label, Composer: composer, Reasons: reasons})
		if err != nil {
			return
		}
		got := decode(t, out)
		if !reflect.DeepEqual(got, inv) || label && got.Label != nil || composer && got.Composer != nil {
			t.Fatal("redaction incomplete")
		}
		for _, f := range got.Findings {
			for _, a := range []*model.Acceptance{f.Accepted, f.ExpiredAcceptance} {
				if reasons && a != nil && a.Reason != ReasonRemoved {
					t.Fatal("a reason is left")
				}
			}
		}
	})
}
