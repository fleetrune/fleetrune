package accepted

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

// now is the day of every test: 15 December 2026, so dates up to 2027-12-15
// are allowed.
var now = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

const good = `{"advisory_id": "adv-1", "component_type": "plugin", "slug": "forms", "reason": "No fix exists", "expires": "2027-06-30"}`

func doc(entries ...string) string {
	return `{"format": "fleetrune-accepted", "version": "1.0", "accepted": [` + strings.Join(entries, ",\n") + `]}`
}

// with changes fields of good: "reason", `"x"` sets one, "" removes it.
func with(pairs ...string) string {
	order := []string{"advisory_id", "component_type", "slug", "reason", "expires", "labels", "accept_exploited"}
	v := map[string]string{"advisory_id": `"adv-1"`, "component_type": `"plugin"`, "slug": `"forms"`, "reason": `"No fix exists"`, "expires": `"2027-06-30"`}
	for i := 0; i < len(pairs); i += 2 {
		v[pairs[i]] = pairs[i+1]
	}
	var parts []string
	for _, k := range order {
		if v[k] != "" {
			parts = append(parts, fmt.Sprintf("%q: %s", k, v[k]))
		}
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

func mustParse(t testing.TB, s string) *File {
	t.Helper()
	f, err := Parse([]byte(s), now)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return f
}

func TestParseAccepts(t *testing.T) {
	for name, s := range map[string]string{
		"empty list":          doc(),
		"one entry":           doc(good),
		"whitespace after":    doc(good) + "\n\n",
		"core":                doc(with("component_type", `"core"`, "slug", `"wordpress"`)),
		"composer":            doc(with("component_type", `"composer"`, "slug", `"acme/forms"`, "advisory_id", `"GHSA-aaaa-bbbb-cccc"`)),
		"nested theme":        doc(with("component_type", `"theme"`, "slug", `"group/theme"`)),
		"expired long ago":    doc(with("expires", `"2020-01-01"`)),
		"exactly 12 months":   doc(with("expires", `"2027-12-15"`)),
		"labels":              doc(with("labels", `["acme", "Bäckerei Müller"]`)),
		"longest reason":      doc(with("reason", `"`+strings.Repeat("ä", policy.MaxReasonLen)+`"`)),
		"markup in reason":    doc(with("reason", `"<b>x</b> | [a](javascript:1) =1+1"`)),
		"disjoint labels":     doc(with("labels", `["a"]`), with("labels", `["b"]`)),
		"labels by case":      doc(with("labels", `["acme"]`), with("labels", `["Acme"]`)),
		"other advisory":      doc(good, with("advisory_id", `"adv-2"`)),
		"same slug as theme":  doc(good, with("component_type", `"theme"`)),
		"advisory id by case": doc(good, with("advisory_id", `"ADV-1"`)),
	} {
		if _, err := Parse([]byte(s), now); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestParseRejects: every defect is an error that names the entry and the
// field, and never repeats what the file says.
func TestParseRejects(t *testing.T) {
	long := strings.Repeat("x", policy.MaxReasonLen+1)
	for _, tc := range []struct{ name, in, want string }{
		{"empty", "", "not valid JSON"},
		{"truncated", doc(good)[:60], "not valid JSON"},
		{"comment", "{\n  // why\n  \"format\": 1}", "not valid JSON (line 2)"},
		{"trailing comma", "{\"format\": \"fleetrune-accepted\",\n\"version\": \"1.0\",\n\"accepted\": [],\n}", "not valid JSON (line 4)"},
		{"byte order mark", "\xef\xbb\xbf" + doc(good), "byte order mark"},
		{"UTF-16", "\xff\xfe{\x00}\x00", "not UTF-8"},
		{"bad UTF-8", doc(with("reason", "\"a\xffb\"")), "not UTF-8"},
		{"list from 0.1", `[{"advisory_id": "x", "until": "2027-01-01"}]`, "must be a JSON object"},
		{"null", "null", "must be a JSON object"},
		{"inventory", `{"schema_version": "1.0"}`, "not an accepted vulnerabilities file"},
		{"dataset", `{"format": "fleetrune-advisories", "version": "1.0"}`, "not an accepted vulnerabilities file"},
		{"newer version", strings.Replace(doc(), "1.0", "2.0", 1), "version this FleetRune cannot read"},
		{"version number", strings.Replace(doc(), `"1.0"`, "1.0", 1), "version: must be a string"},
		{"second document", doc() + "\n" + doc(), "not valid JSON: there is more text after the end of the document (line 2)"},
		{"text after the end", doc(good) + " x", "not valid JSON: there is more text after the end of the document (line 1)"},
		{"deep nesting", strings.Repeat("[", 20000) + strings.Repeat("]", 20000), "nested too deeply"},
		{"deep nesting in a field", doc(with("reason", strings.Repeat(`{"a":`, 20000)+"1"+strings.Repeat("}", 20000))), "nested too deeply"},
		{"no list", `{"format": "fleetrune-accepted", "version": "1.0"}`, "accepted: missing required field"},
		{"null list", `{"format": "fleetrune-accepted", "version": "1.0", "accepted": null}`, "accepted: must be a list"},
		{"unknown top field", strings.Replace(doc(), "{", `{"note": "x", `, 1), `unknown field "note"`},
		{"duplicate top field", strings.Replace(doc(), "{", `{"accepted": [], `, 1), "accepted: duplicate field"},
		{"capital letters", strings.Replace(doc(good), "reason", "Reason", 1), `entry 1: unknown field "Reason"`},
		{"null entry", doc(good, "null"), "entry 2: must not be null"},
		{"entry is text", doc(`"adv-1"`), "entry 1: must be an object"},
		{"unknown field", doc(good, with("advisory_id", `"b"`, "expires", `"2027-01-01", "until": "x"`)), `entry 2: unknown field "until"`},
		{"duplicate field", doc(with("reason", `"a", "reason": "b"`)), "entry 1: reason: duplicate field"},
		{"no advisory", doc(with("advisory_id", "")), "entry 1: advisory_id: missing required field"},
		{"no type", doc(with("component_type", "")), "entry 1: component_type: missing required field"},
		{"no slug", doc(with("slug", "")), "entry 1: slug: missing required field"},
		{"no reason", doc(with("reason", "")), "entry 1: reason: missing required field"},
		{"no expiry", doc(with("expires", "")), "entry 1: expires: missing required field"},
		{"null expiry", doc(with("expires", "null")), "entry 1: expires: must not be null"},
		{"exploited as text", doc(with("accept_exploited", `"yes"`)), "entry 1: accept_exploited: must be"},
		{"null exploited", doc(with("accept_exploited", "null")), "entry 1: accept_exploited: must not be null"},
		{"null labels", doc(with("labels", "null")), "entry 1: labels: must not be null; leave the field out"},
		{"empty labels", doc(with("labels", "[]")), "labels: is empty"},
		{"label is text", doc(with("labels", `"acme"`)), "entry 1: labels: must be an array"},
		{"null label", doc(with("labels", "[null]")), "entry 1: labels[0]: must not be null"},
		{"label with escape", doc(with("labels", `["a\u001b[31m"]`)), "labels: label 1 must be"},
		{"empty label", doc(with("labels", `["a", ""]`)), "labels: label 2 must be"},
		{"label twice", doc(with("labels", `["a", "a"]`)), "labels: names the same label twice"},
		{"other type", doc(with("component_type", `"library"`)), "component_type: must be core, plugin, theme or composer"},
		{"composer name", doc(with("component_type", `"composer"`)), "entry 1: slug: is not a valid slug"},
		{"package twice", doc(with("component_type", `"composer"`, "slug", `"acme/forms"`), with("component_type", `"composer"`, "slug", `"Acme/Forms"`)), "entries 1 and 2 are for the same advisory"},
		{"core slug", doc(with("component_type", `"core"`)), `entry 1: slug: must be "wordpress"`},
		{"slug wildcard", doc(with("slug", `"forms*"`)), "entry 1: slug: wildcards are not supported"},
		{"slug traversal", doc(with("slug", `"../etc"`)), "entry 1: slug: is not a valid slug"},
		{"plugin file as slug", doc(with("slug", `"forms/forms.php"`)), "entry 1: slug: is not a valid slug"},
		{"advisory wildcard", doc(with("advisory_id", `"*"`)), "entry 1 (plugin forms): advisory_id: wildcards are not supported"},
		{"advisory with space", doc(with("advisory_id", `"adv 1"`)), "advisory_id: is not a valid advisory ID"},
		{"empty reason", doc(with("reason", `""`)), "entry 1 (plugin forms): reason: must be 1 to 500"},
		{"blank reason", doc(with("reason", `"  "`)), "reason: must be 1 to 500"},
		{"long reason", doc(with("reason", `"`+long+`"`)), "reason: must be 1 to 500"},
		{"two lines", doc(with("reason", `"a\nb"`)), "reason: must be 1 to 500"},
		{"escape", doc(with("reason", `"a\u001b[2Jb"`)), "reason: must be 1 to 500"},
		{"right-to-left override", doc(with("reason", "\"a\u202eb\"")), "reason: must be 1 to 500"},
		{"Hangul filler", doc(with("reason", "\"\u3164\u3164\"")), "reason: must be 1 to 500"},
		{"zero width", doc(with("reason", "\"a\u200bb\"")), "reason: must be 1 to 500"},
		{"date order", doc(with("expires", `"30-06-2027"`)), "expires: must be a calendar date written YYYY-MM-DD"},
		{"date with time", doc(with("expires", `"2027-06-30T00:00:00Z"`)), "expires: must be a calendar date"},
		{"no such day", doc(with("expires", `"2027-02-30"`)), "expires: must be a calendar date"},
		{"never", doc(with("expires", `"never"`)), "expires: must be a calendar date"},
		{"a day too far", doc(with("expires", `"2027-12-16"`)), "more than 12 months ahead; today the latest date is 2027-12-15"},
		{"far future", doc(with("expires", `"9999-12-31"`)), "more than 12 months ahead"},
		{"duplicate", doc(with("advisory_id", `"z"`), good, good), "entries 2 and 3 are for the same advisory and component (plugin forms)"},
		{"duplicate, other date", doc(good, with("expires", `"2020-01-01"`)), "entries 1 and 2"},
		{"everywhere, then labelled", doc(good, with("labels", `["a"]`)), "entries 1 and 2"},
		{"labelled, then everywhere", doc(with("labels", `["b"]`), with("labels", `["a"]`), good), "entries 1 and 3"},
		{"shared label", doc(with("labels", `["a", "b"]`), with("labels", `["c", "b"]`)), "entries 1 and 2"},
		{"too many entries", doc(strings.Split(strings.Repeat(strings.ReplaceAll(good, `"No fix exists"`, `"x"`)+"\n", policy.MaxAcceptedEntries+1), "\n")[:policy.MaxAcceptedEntries+1]...), "more than 5,000 entries"},
		{"too large", strings.Repeat(" ", policy.MaxAcceptedBytes+1), "larger than 1 MiB"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := Parse([]byte(tc.in), now)
			var e *Error
			if !errors.As(err, &e) || f != nil {
				t.Fatalf("got %v, %v; want an *Error and no file", f, err)
			}
			if !strings.Contains(e.Reason, tc.want) {
				t.Errorf("error %q does not contain %q", e.Reason, tc.want)
			}
			for _, r := range e.Reason + strings.Join(e.Hints, "") {
				if r < 0x20 || r > 0x7e {
					t.Errorf("unexpected character %U in %q", r, e.Reason)
				}
			}
		})
	}
}

func TestParseHints(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{`[]`, "accepted-gate.jq"},
		{doc(with("expires", "", "labels", `["a"], "until": "2027-01-01"`)), "expires"},
		{doc(with("labels", `["a"], "cve": "CVE-2020-1"`)), "advisory_id"},
		{doc(with("labels", `["a"], "severity": "medium"`)), "one entry per finding"},
		{doc(with("slug", `"*"`)), "one entry per advisory"},
		{`{"a": 1,}`, "no comma"},
		{doc() + doc(), "one object"},
	} {
		_, err := Parse([]byte(tc.in), now)
		var e *Error
		if !errors.As(err, &e) || !strings.Contains(strings.Join(e.Hints, " "), tc.want) {
			t.Errorf("%s: %+v, want a hint with %q", tc.in, e, tc.want)
		}
	}
}

// TestParseHintsFit: the hint about commas and comments is only for a syntax
// error that it can explain.
func TestParseHintsFit(t *testing.T) {
	for name, in := range map[string]string{"second document": doc() + doc(), "deep nesting": strings.Repeat("[", 20000)} {
		_, err := Parse([]byte(in), now)
		var e *Error
		if !errors.As(err, &e) || strings.Contains(strings.Join(e.Hints, " "), "comma") {
			t.Errorf("%s: %+v", name, e)
		}
	}
}

// TestExpiryLimitInUTC: the 12 months start at the UTC day of now.
func TestExpiryLimitInUTC(t *testing.T) {
	last, tooFar := doc(with("expires", `"2027-12-15"`)), doc(with("expires", `"2027-12-16"`))
	for _, at := range []time.Time{
		time.Date(2026, 12, 16, 1, 0, 0, 0, time.FixedZone("", 3*3600)),   // still the 15th in UTC
		time.Date(2026, 12, 14, 22, 0, 0, 0, time.FixedZone("", -3*3600)), // already the 15th
	} {
		if _, err := Parse([]byte(last), at); err != nil {
			t.Errorf("%s: %v", at, err)
		}
		if _, err := Parse([]byte(tooFar), at); err == nil {
			t.Errorf("%s: a day more than 12 months ahead was allowed", at)
		}
	}
}

func inventory(label string, fs ...model.Finding) *model.Inventory {
	i := &model.Inventory{SchemaVersion: model.SchemaVersion, CollectedAt: "2026-12-15T10:00:00Z", Status: model.StatusComplete, Findings: append([]model.Finding{}, fs...)}
	if label != "" {
		i.Label = &label
	}
	return i
}

func finding(typ, slug, id string) model.Finding {
	return model.Finding{ComponentType: typ, Slug: slug, AdvisoryID: id, InstalledVersion: "1.0", Severity: model.SeverityMedium}
}

// TestApplyMatch: an entry covers exactly its advisory and component; an
// almost equal one leaves the finding counting.
func TestApplyMatch(t *testing.T) {
	for name, tc := range map[string]struct {
		entry, label string
		f            model.Finding
		want         bool
	}{
		"match":                        {good, "", finding("plugin", "forms", "adv-1"), true},
		"match, labelled scan":         {good, "acme", finding("plugin", "forms", "adv-1"), true},
		"other advisory":               {good, "", finding("plugin", "forms", "adv-2"), false},
		"advisory ID in other case":    {good, "", finding("plugin", "forms", "ADV-1"), false},
		"other slug":                   {good, "", finding("plugin", "forms-pro", "adv-1"), false},
		"slug in other case":           {good, "", finding("plugin", "Forms", "adv-1"), false},
		"theme with the slug":          {good, "", finding("theme", "forms", "adv-1"), false},
		"label":                        {with("labels", `["x", "acme"]`), "acme", finding("plugin", "forms", "adv-1"), true},
		"other label":                  {with("labels", `["x"]`), "acme", finding("plugin", "forms", "adv-1"), false},
		"label in other case":          {with("labels", `["Acme"]`), "acme", finding("plugin", "forms", "adv-1"), false},
		"label with a space":           {with("labels", `["acme "]`), "acme", finding("plugin", "forms", "adv-1"), false},
		"label without the space":      {with("labels", `["a cme"]`), "acme", finding("plugin", "forms", "adv-1"), false},
		"label entry, unlabelled scan": {with("labels", `["acme"]`), "", finding("plugin", "forms", "adv-1"), false},
	} {
		inv := inventory(tc.label, tc.f)
		mustParse(t, doc(tc.entry)).Apply(inv)
		f := inv.Findings[0]
		if (f.Accepted != nil) != tc.want || f.ExpiredAcceptance != nil {
			t.Errorf("%s: accepted %+v, expired %+v", name, f.Accepted, f.ExpiredAcceptance)
		}
		if !inv.Extended() || !inv.AcceptedFile {
			t.Errorf("%s: schema version %s", name, inv.SchemaVersion)
		}
	}
}

// TestApplyComposer: package names are case-insensitive, and a vulnerability
// both datasets report is accepted under either name.
func TestApplyComposer(t *testing.T) {
	entry := func(typ, slug, id, reason, expires string) string {
		return with("component_type", `"`+typ+`"`, "slug", `"`+slug+`"`, "advisory_id", `"`+id+`"`, "reason", `"`+reason+`"`, "expires", `"`+expires+`"`)
	}
	ownOld, own := entry("plugin", "forms", "adv-1", "own", "2026-01-01"), entry("plugin", "forms", "adv-1", "own", "2027-01-01")
	pkgOld, pkg := entry("composer", "Acme/forms", "GHSA-1", "package", "2026-01-01"), entry("composer", "acme/forms", "GHSA-1", "package", "2027-01-01")
	merged := func() model.Finding {
		f := finding("plugin", "forms", "adv-1")
		f.AlsoReported = []model.OtherReport{{ComponentType: "composer", Slug: "acme/Forms", AdvisoryID: "GHSA-1"}}
		return f
	}
	for _, tc := range []struct {
		name, file        string
		f                 model.Finding
		accepted, expired string
	}{
		{"package", doc(pkg), finding("composer", "Acme/Forms", "GHSA-1"), "package", ""},
		{"package, other advisory", doc(pkg), finding("composer", "acme/forms", "GHSA-2"), "", ""},
		{"plugin with the advisory", doc(pkg), finding("plugin", "forms", "GHSA-1"), "", ""},
		{"merged, own entry", doc(own), merged(), "own", ""},
		{"merged, package entry", doc(pkg), merged(), "package", ""},
		{"merged, both", doc(pkg, own), merged(), "own", ""},
		{"merged, own expired", doc(ownOld, pkg), merged(), "package", ""},
		{"merged, package expired", doc(own, pkgOld), merged(), "own", ""},
		{"merged, both expired", doc(pkgOld, ownOld), merged(), "", "own"},
	} {
		inv := inventory("", tc.f)
		file := mustParse(t, tc.file)
		file.Apply(inv)
		reason := func(a *model.Acceptance) string {
			if a == nil {
				return ""
			}
			return a.Reason
		}
		if a, x := reason(inv.Findings[0].Accepted), reason(inv.Findings[0].ExpiredAcceptance); a != tc.accepted || x != tc.expired {
			t.Errorf("%s: accepted %q, expired %q", tc.name, a, x)
		}
		if w := file.Warnings(true); (len(w) == 0) != (tc.accepted+tc.expired != "") {
			t.Errorf("%s: warnings %q", tc.name, w)
		}
	}
}

// TestApplyDayBoundary: the entry's last day counts in full, in UTC.
func TestApplyDayBoundary(t *testing.T) {
	for at, accepted := range map[string]bool{
		"2027-06-29T12:00:00Z": true,
		"2027-06-30T00:00:00Z": true,
		"2027-06-30T23:59:59Z": true,
		"2027-07-01T00:00:00Z": false,
		"2028-01-01T00:00:00Z": false,
	} {
		inv := inventory("", finding("plugin", "forms", "adv-1"))
		inv.CollectedAt = at
		mustParse(t, doc(good)).Apply(inv)
		f, want := inv.Findings[0], &model.Acceptance{Reason: "No fix exists", Expires: "2027-06-30"}
		got, other := f.Accepted, f.ExpiredAcceptance
		if !accepted {
			got, other = other, got
		}
		if !reflect.DeepEqual(got, want) || other != nil {
			t.Errorf("%s: accepted %+v, expired %+v", at, f.Accepted, f.ExpiredAcceptance)
		}
	}
}

// TestApplyChangesNothingElse: the rest of the inventory, and every field of
// a finding, is as it was.
func TestApplyChangesNothingElse(t *testing.T) {
	make := func() *model.Inventory {
		inv := inventory("acme", finding("plugin", "forms", "adv-1"), finding("core", "wordpress", "adv-9"))
		inv.Status = model.StatusPartial
		inv.Advisories = &model.AdvisoryMeta{Source: "s", Undetermined: []model.ComponentRef{{ComponentType: "plugin", Slug: "forms"}}}
		inv.Checks = []model.Check{{ID: model.CheckAdvisories, Status: model.CheckPartial}}
		return inv
	}
	got, want := make(), make()
	mustParse(t, doc(good)).Apply(got)
	if got.Findings[0].Accepted == nil {
		t.Fatal("not accepted")
	}
	got.Findings[0].Accepted = nil
	want.Extend()
	want.AcceptedFile = true
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

func TestWarnings(t *testing.T) {
	cve := finding("plugin", "forms", "adv-1")
	cve.CVE = model.Str("CVE-2020-1")
	for _, tc := range []struct {
		name   string
		file   string
		sites  []*model.Inventory
		single bool
		want   []string // one substring per expected warning
	}{
		{"all used", doc(good), []*model.Inventory{inventory("", finding("plugin", "forms", "adv-1"))}, true, nil},
		{"unused", doc(good, with("advisory_id", `"adv-2"`)), []*model.Inventory{inventory("", finding("plugin", "forms", "adv-1"))}, true,
			[]string{"matched nothing: entry 2 (plugin forms, adv-2)"}},
		{"used on one of two sites", doc(good), []*model.Inventory{inventory("a"), inventory("b", finding("plugin", "forms", "adv-1"))}, false, nil},
		{"unused on both", doc(good), []*model.Inventory{inventory("a"), inventory("b")}, false, []string{"entry 1 (plugin forms, adv-1)"}},
		{"CVE as advisory ID", doc(with("advisory_id", `"CVE-2020-1"`)), []*model.Inventory{inventory("", cve)}, true,
			[]string{"use advisory_id adv-1 instead of the CVE number"}},
		{"labelled entry, unlabelled scan", doc(with("labels", `["a"]`)), []*model.Inventory{inventory("", cve)}, true, []string{"this scan has no --label"}},
		{"entry for another site", doc(with("labels", `["b"]`)), []*model.Inventory{inventory("a")}, true, nil},
		{"finding accepted elsewhere only", doc(with("labels", `["b"]`)), []*model.Inventory{inventory("a", cve)}, true, []string{"limited to other site labels"}},
		{"label of no site", doc(with("labels", `["typo"]`)), []*model.Inventory{inventory("a", cve), inventory("b")}, false, []string{"no site here has its label"}},
		{"expired is used", doc(with("expires", `"2020-01-01"`)), []*model.Inventory{inventory("", cve)}, true, nil},
	} {
		f := mustParse(t, tc.file)
		for _, s := range tc.sites {
			f.Apply(s)
		}
		got := f.Warnings(tc.single)
		if len(got) != len(tc.want) {
			t.Errorf("%s: warnings %q, want %q", tc.name, got, tc.want)
			continue
		}
		for i := range got {
			if !strings.Contains(got[i], tc.want[i]) || strings.Contains(got[i], "do not remove") {
				t.Errorf("%s: warning %q, want %q", tc.name, got[i], tc.want[i])
			}
		}
	}

	f := mustParse(t, doc(good))
	f.Apply(inventory(""))
	f.Incomplete()
	if w := f.Warnings(true); len(w) != 1 || !strings.Contains(w[0], "do not remove") {
		t.Errorf("after an incomplete run: %q", w)
	}

	var many []string
	for i := range 30 {
		many = append(many, with("advisory_id", fmt.Sprintf(`"adv-%d"`, i)))
	}
	f = mustParse(t, doc(many...))
	f.Apply(inventory(""))
	if w := f.Warnings(true); len(w) != 1 || !strings.Contains(w[0], "entry 20 (") || strings.Contains(w[0], "entry 21 (") || !strings.Contains(w[0], "10 more") {
		t.Errorf("30 unused entries: %q", w)
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	site, other := filepath.Join(dir, "site"), filepath.Join(dir, "other")
	for _, d := range []string{filepath.Join(site, "sub"), other} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, s string) string {
		if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	out := write(filepath.Join(dir, "accepted.json"), doc(good))
	in := write(filepath.Join(site, "sub", "accepted.json"), doc(good))
	toIn, toOut, inSiteToOut := filepath.Join(dir, "to-in"), filepath.Join(dir, "to-out"), filepath.Join(site, "to-out")
	for link, target := range map[string]string{toIn: in, toOut: out, inSiteToOut: out} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	roots := []string{other, site}
	for _, p := range []string{out, toOut, inSiteToOut} {
		f, err := Load(p, roots, now)
		if err != nil || f.Len() != 1 {
			t.Errorf("%s: %v", filepath.Base(p), err)
			continue
		}
		if f.CheckOutside(site) != nil || f.CheckOutside(dir) == nil {
			t.Errorf("%s: CheckOutside is wrong", filepath.Base(p))
		}
	}
	for _, p := range []string{in, toIn, filepath.Join(site, "missing.json")} {
		_, err := Load(p, roots, now)
		var ie *InsideError
		if !errors.As(err, &ie) || ie.Root != 1 {
			t.Errorf("%s: %v, want an InsideError for root 1", filepath.Base(p), err)
		}
	}
	for p, want := range map[string]string{
		filepath.Join(dir, "missing.json"): "not found",
		dir:                                "not a regular file",
		write(filepath.Join(dir, "big.json"), strings.Repeat(" ", policy.MaxAcceptedBytes+1)): "larger than 1 MiB",
		write(filepath.Join(dir, "bad.json"), "{"):                                            "not valid JSON",
	} {
		_, err := Load(p, roots, now)
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), dir) {
			t.Errorf("%s: %v, want %q", filepath.Base(p), err, want)
		}
	}
}

// FuzzParse: no input panics or is accepted with a broken rule, and messages
// never carry control characters or text of the file.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"", "{}", "[]", doc(), doc(good), doc(good, with("labels", `["a"]`, "advisory_id", `"b"`)),
		doc(with("reason", "\"\\u001b[31m\u202e\"")), doc(with("expires", `"9999-99-99"`)), doc(with("labels", "[[[]]]")),
		doc(good, good), strings.Repeat("[", 20000), `{"format": "fleetrune-accepted", "version": "1.0", "accepted": [{"\u001b[2J": 1}]}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		file, err := Parse(data, now)
		if err != nil {
			var e *Error
			if file != nil || !errors.As(err, &e) {
				t.Fatalf("file %v with error %T", file, err)
			}
			for _, r := range e.Reason + strings.Join(e.Hints, "") {
				if r < 0x20 || r > 0x7e {
					t.Fatalf("character %U in the message %q", r, e.Reason)
				}
			}
			return
		}
		inv := inventory("acme")
		for _, e := range file.entries {
			if strings.TrimSpace(e.Reason) == "" || strings.ContainsFunc(e.Reason, func(r rune) bool { return r < 0x20 || r == 0x7f || r == 0x202e }) {
				t.Fatalf("reason accepted: %q", e.Reason)
			}
			if len(e.Expires) != 10 || e.Expires > "2027-12-15" {
				t.Fatalf("date accepted: %q", e.Expires)
			}
			inv.Findings = append(inv.Findings, finding(e.ComponentType, e.Slug, e.AdvisoryID))
		}
		n := len(inv.Findings)
		file.Apply(inv)
		if len(inv.Findings) != n {
			t.Fatal("a finding disappeared")
		}
		for _, fd := range inv.Findings {
			if a := fd.Accepted; a != nil && a.Expires < "2026-12-15" {
				t.Fatalf("accepted after its last day: %+v", a)
			}
		}
		for _, w := range append(file.Warnings(true), file.Warnings(false)...) {
			if strings.ContainsFunc(w, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
				t.Fatalf("warning %q", w)
			}
		}
	})
}

// TestWarningComposerNotChecked: an entry about a Composer package that
// matched nothing because no scan of the run checked Composer packages says
// so, instead of suggesting that it can go.
func TestWarningComposerNotChecked(t *testing.T) {
	pkg := with("component_type", `"composer"`, "slug", `"acme/forms"`, "advisory_id", `"GHSA-aaaa-bbbb-cccc"`)
	f := mustParse(t, doc(pkg, good))
	f.Apply(inventory("", finding("plugin", "forms", "adv-1")))
	w := f.Warnings(true)
	if len(w) != 1 || !strings.Contains(w[0], "entry 1 (composer acme/forms, GHSA-aaaa-bbbb-cccc; Composer packages were not checked: scan with --include-composer and a Composer dataset)") {
		t.Errorf("not checked: %q", w)
	}
	checked := inventory("")
	checked.ComposerAdvisories = &model.AdvisoryMeta{}
	f = mustParse(t, doc(pkg))
	f.Apply(checked)
	if w := f.Warnings(true); len(w) != 1 || strings.Contains(w[0], "not checked") {
		t.Errorf("checked: %q", w)
	}
}
