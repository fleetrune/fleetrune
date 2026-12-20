package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/schemas"
)

// TestAdviceInTheJSON: a scan whose update_to cannot say what it found writes
// format 1.2, with the same advice on each finding of a component that an update
// clears, and none on the others.
func TestAdviceInTheJSON(t *testing.T) {
	inv := advisedSite()
	if inv.SchemaVersion != model.SchemaVersionAdvice {
		t.Fatalf("schema version %s", inv.SchemaVersion)
	}
	say := func(a *model.UpdateAdvice) string {
		if a == nil {
			return "-"
		}
		s := a.Version + " " + a.State
		if a.InsteadOf != nil {
			s += " not " + *a.InsteadOf
		}
		return s
	}
	var got []string
	for _, f := range inv.Findings {
		got = append(got, f.Slug+":"+deref(f.UpdateTo)+":"+say(f.UpdateAdvice))
	}
	want := []string{
		"akismet::5.3.1 none_known",
		"contact-form-7:5.3.2:5.3.2 clean",
		"gravityforms::2.7.5 clean not 2.7.4",
		"woocommerce::8.2.1 unfixed",
		"woocommerce::-", // no fix
		"storefront::-",  // informational
		"wordpress-seo::21.7 uncertain not 21.6",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	js := string(render(t, inv, FormatJSON, Options{}))
	for _, s := range []string{`"schema_version": "1.2"`, `"update_advice": {
        "version": "2.7.5",
        "instead_of": "2.7.4",
        "state": "clean"
      },`, `"update_advice": null`} {
		if !strings.Contains(js, s) {
			t.Errorf("the JSON lacks %s:\n%s", s, js)
		}
	}
}

// TestAdviceOnlyWhenNeeded: a scan writes the oldest format that can hold its
// result. When update_to says it all, that is 1.1, and a scan without the
// options of 1.1 stays 1.0 whatever the advice.
func TestAdviceOnlyWhenNeeded(t *testing.T) {
	inv := withAcceptances()
	if inv.SchemaVersion != model.SchemaVersionExtended || strings.Contains(string(render(t, inv, FormatJSON, Options{})), "update_advice") {
		t.Errorf("only confirmed targets: format %s", inv.SchemaVersion)
	}
	plain := completeWithFindings()
	advisory.SetUpdates(plain, advisedTargets)
	for _, f := range plain.Findings {
		if f.UpdateAdvice != nil {
			t.Errorf("1.0: %s has advice", f.Slug)
		}
	}
	if plain.SchemaVersion != model.SchemaVersion {
		t.Errorf("a scan without --accepted, --exploited and a Composer dataset wrote %s", plain.SchemaVersion)
	}
	// Extend keeps 1.2.
	inv = advisedSite()
	inv.Extend()
	if inv.SchemaVersion != model.SchemaVersionAdvice {
		t.Errorf("Extend made it %s", inv.SchemaVersion)
	}
}

// TestSavedAdviceSaysWhatScanSaid: report on the saved JSON says what the scan
// printed, in both formats.
func TestSavedAdviceSaysWhatScanSaid(t *testing.T) {
	inv := advisedSite()
	saved, err := Decode(bytes.NewReader(render(t, inv, FormatJSON, Options{})))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []Format{FormatText, FormatMarkdown} {
		scan := string(render(t, inv, f, Options{Updates: advisedTargets}))
		report := string(render(t, saved, f, Options{}))
		if scan != report {
			t.Errorf("%s: the report differs from the scan\n--- scan ---\n%s\n--- report ---\n%s", f, scan, report)
		}
		flat := squash(strings.ReplaceAll(report, `\`, ""))
		for _, s := range []string{"2.7.5, not 2.7.4", "at least 8.2.1", "at least 21.7, not 21.6", "later than 5.3.1", " 5.3.2",
			`The version after "not" fixes a finding here`, `Where it says "later than"`, "may still have a known vulnerability"} {
			if !strings.Contains(flat, s) {
				t.Errorf("%s: no %q in\n%s", f, s, report)
			}
		}
	}
}

// TestAdviceOfOldPrograms: a build that does not say its version can be one of
// 0.2.0, so its answer is not used, as update_to is not.
func TestAdviceOfOldPrograms(t *testing.T) {
	inv := advisedSite()
	inv.ScannerVersion = "dev"
	saved, err := Decode(bytes.NewReader(render(t, inv, FormatJSON, Options{})))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range saved.Findings {
		if f.UpdateTo != nil || f.UpdateAdvice != nil {
			t.Errorf("%s: %v %v", f.Slug, f.UpdateTo, f.UpdateAdvice)
		}
	}
	if s := squash(string(render(t, saved, FormatText, Options{}))); !strings.Contains(s, "at least 2.7.4") || strings.Contains(s, "2.7.5") {
		t.Errorf("%s", s)
	}
}

// adviceCases are changes to advisedSite that make it invalid. Its findings are
// akismet (0), contact-form-7 (1), gravityforms (2), woocommerce (3; 4 without a
// fix), storefront (5, informational) and wordpress-seo (6).
func adviceCases() []acceptanceCase {
	advice := func(i int, set func(*model.UpdateAdvice)) func(*model.Inventory) {
		return func(inv *model.Inventory) {
			a := *inv.Findings[i].UpdateAdvice
			set(&a)
			inv.Findings[i].UpdateAdvice = &a
		}
	}
	again := func(set func(*model.Finding)) func(*model.Inventory) {
		return func(inv *model.Inventory) {
			f := inv.Findings[2]
			f.AdvisoryID = "6c1f0a2e-0099"
			set(&f)
			inv.Findings = append(inv.Findings, f)
		}
	}
	return []acceptanceCase{
		{"advice in 1.1", "findings[0].update_advice", false, func(i *model.Inventory) { i.SchemaVersion = model.SchemaVersionExtended }},
		{"advice in 1.0", "findings[0].update_advice", false, func(i *model.Inventory) {
			i.SchemaVersion, i.AcceptedFile = model.SchemaVersion, false
			for j := range i.Findings {
				i.Findings[j].UpdateTo = nil
			}
		}},
		{"unknown state", "findings[2].update_advice.state", false, advice(2, func(a *model.UpdateAdvice) { a.State = "safe" })},
		{"version grammar", "findings[2].update_advice.version", false, advice(2, func(a *model.UpdateAdvice) { a.Version = "new" })},
		{"instead_of grammar", "findings[2].update_advice.instead_of", false, advice(2, func(a *model.UpdateAdvice) { a.InsteadOf = ptr("2.7 beta") })},
		{"advice without a fix", "findings[4].update_advice", true, func(i *model.Inventory) { i.Findings[4].UpdateAdvice = i.Findings[3].UpdateAdvice }},
		{"advice for a notice", "findings[5].update_advice", true, func(i *model.Inventory) {
			i.Findings[5].UpdateAdvice = &model.UpdateAdvice{Version: "4.1.1", State: model.AdviceClean}
		}},
		{"advice on one of two findings", "findings[7].update_advice", true, again(func(f *model.Finding) { f.UpdateAdvice = nil })},
		{"two answers for one component", "findings[7].update_advice", true, again(func(f *model.Finding) {
			f.UpdateAdvice = &model.UpdateAdvice{Version: "2.7.6", InsteadOf: ptr("2.7.4"), State: model.AdviceClean}
		})},
		{"update_to without advice", "findings[1].update_advice", true, func(i *model.Inventory) { i.Findings[1].UpdateAdvice = nil }},
		{"update_to and another answer", "findings[1].update_advice", true, advice(1, func(a *model.UpdateAdvice) { a.State = model.AdviceUnfixed })},
		{"instead_of is not the highest fix", "findings[2].update_advice.instead_of", true, advice(2, func(a *model.UpdateAdvice) { a.InsteadOf = ptr("2.7.3.1") })},
		{"another version without instead_of", "findings[2].update_advice.version", true, advice(2, func(a *model.UpdateAdvice) { a.InsteadOf = nil })},
		{"instead of itself", "findings[2].update_advice.version", true, advice(2, func(a *model.UpdateAdvice) { a.Version = "2.7.4" })},
		{"earlier than the highest fix", "findings[2].update_advice.version", true, advice(2, func(a *model.UpdateAdvice) { a.Version = "2.7.3" })},
		{"none known, and a version instead", "findings[2].update_advice.state", false, advice(2, func(a *model.UpdateAdvice) { a.State = model.AdviceNoneKnown })},
		{"none known with another version", "findings[0].update_advice.version", true, advice(0, func(a *model.UpdateAdvice) { a.Version = "5.3.2" })},
	}
}

func TestValidateAdvice(t *testing.T) {
	root := loadSchema(t)
	if err := Validate(advisedSite()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range adviceCases() {
		inv := advisedSite()
		tc.m(inv)
		var ve *ValidationError
		if err := Validate(inv); !errors.As(err, &ve) || ve.Path != tc.path {
			t.Errorf("%s: got %v, want an error at %q", tc.name, err, tc.path)
		}
		b, err := json.Marshal(inv)
		if err != nil {
			t.Fatal(err)
		}
		if got := schemaValidate(t, root, b) != nil; got == tc.codeOnly {
			t.Errorf("%s: rejected by the schema = %v, code-only rule = %v", tc.name, got, tc.codeOnly)
		}
	}
}

// TestAdviceVersions: only 1.2 has update_advice, and it is always there.
func TestAdviceVersions(t *testing.T) {
	root := loadSchema(t)
	v11 := string(render(t, withAcceptances(), FormatJSON, Options{}))
	v12 := string(render(t, advisedSite(), FormatJSON, Options{}))
	for name, tc := range map[string]struct {
		doc string
		ok  bool
	}{
		"1.2":                          {v12, true},
		"1.2 fields in a 1.1 file":     {strings.Replace(v12, `"schema_version": "1.2"`, `"schema_version": "1.1"`, 1), false},
		"1.2 file without its field":   {strings.Replace(v11, `"schema_version": "1.1"`, `"schema_version": "1.2"`, 1), false},
		"1.2 fields in a 1.0 file":     {strings.Replace(v12, `"schema_version": "1.2"`, `"schema_version": "1.0"`, 1), false},
		"1.5":                          {strings.Replace(v12, `"schema_version": "1.2"`, `"schema_version": "1.5"`, 1), false},
		"advice with an unknown field": {strings.Replace(v12, `"state": "clean"`, `"state": "clean", "why": "x"`, 1), false},
		"advice without its state": {strings.Replace(v12, `,
        "state": "clean"`, "", 1), false},
		"escaped 1.2": {strings.Replace(v12, `"schema_version": "1.2"`, `"schema_version": "1\u002e2"`, 1), false},
	} {
		if _, err := Decode(strings.NewReader(tc.doc)); (err == nil) != tc.ok {
			t.Errorf("%s: Decode: %v", name, err)
		}
		if name == "escaped 1.2" {
			continue // the schema sees the decoded string
		}
		if err := schemaValidate(t, root, []byte(tc.doc)); (err == nil) != tc.ok {
			t.Errorf("%s: schema: %v", name, err)
		}
	}
}

// TestNewerVersion: a file of a later version is refused with a message that
// names its version and says to update FleetRune, not with the first field
// this program does not know.
func TestNewerVersion(t *testing.T) {
	v12 := string(render(t, advisedSite(), FormatJSON, Options{}))
	for _, v := range []string{"1.5", "1.10", "2.0"} {
		doc := strings.Replace(v12, `"schema_version": "1.2"`, `"schema_version": "`+v+`", "new_field": 1`, 1)
		_, err := Decode(strings.NewReader(doc))
		var ve *ValidationError
		want := "schema_version: " + v + " is newer than this FleetRune reads (up to 1.4); update FleetRune"
		if !errors.As(err, &ve) || ve.Error() != want {
			t.Errorf("%s: %v", v, err)
		}
	}
	for _, v := range []string{"0.9", "1.1.1", "x", "1.02"} {
		doc := strings.Replace(v12, `"schema_version": "1.2"`, `"schema_version": "`+v+`"`, 1)
		if _, err := Decode(strings.NewReader(doc)); err == nil || strings.Contains(err.Error(), "newer") {
			t.Errorf("%s: %v", v, err)
		}
	}
}

// FleetRune 0.4.0 reads through 1.2. It reports a newer version before
// checking the first field it does not know.
func TestNewerVersionFor040(t *testing.T) {
	versions := model.SchemaVersions
	defer func() { model.SchemaVersions = versions }()
	model.SchemaVersions = enumOf(at(parseSchema(t, schemas.InventoryV12), "properties/schema_version"))
	_, err := Decode(strings.NewReader(`{"schema_version":"1.3","client":"north"}`))
	if err == nil || err.Error() != "schema_version: 1.3 is newer than this FleetRune reads (up to 1.2); update FleetRune" {
		t.Fatal(err)
	}
}

// FleetRune 0.5.0 reads through 1.3. It reports a newer version before
// checking the first field it does not know.
func TestNewerVersionFor050(t *testing.T) {
	versions := model.SchemaVersions
	defer func() { model.SchemaVersions = versions }()
	model.SchemaVersions = enumOf(at(parseSchema(t, schemas.InventoryV13), "properties/schema_version"))
	_, err := Decode(strings.NewReader(`{"schema_version":"1.4","wp_cli":{}}`))
	if err == nil || err.Error() != "schema_version: 1.4 is newer than this FleetRune reads (up to 1.3); update FleetRune" {
		t.Fatal(err)
	}
}
