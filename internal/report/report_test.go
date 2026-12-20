package report

import (
	"bytes"
	"errors"
	"flag"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report/textfmt"
)

var update = flag.Bool("update", false, "rewrite golden files")

type variant struct {
	ext    string
	format Format
	opts   Options
}

var variants = []variant{
	{"txt", FormatText, Options{Updates: confirmedUpdates}},
	{"color.txt", FormatText, Options{Color: true, Updates: confirmedUpdates}},
	{"md", FormatMarkdown, Options{Updates: confirmedUpdates}},
	{"json", FormatJSON, Options{}},
}

func render(t testing.TB, inv *model.Inventory, f Format, o Options) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := Render(&buf, inv, f, o); err != nil {
		t.Fatalf("Render(%s): %v", f, err)
	}
	return buf.Bytes()
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", "golden", name)
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("missing golden file %s (run go test -update): %v", path, err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs from golden file (run go test -update to accept)\n--- got ---\n%s", path, got)
	}
}

func TestGolden(t *testing.T) {
	for _, c := range cases {
		for _, v := range variants {
			t.Run(c.name+"."+v.ext, func(t *testing.T) {
				golden(t, c.name+"."+v.ext, render(t, c.inv(), v.format, v.opts))
			})
		}
	}
}

func TestLocalLowConfidence(t *testing.T) {
	inv := completeWithFindings()
	inv.Advisories.Source = "local"
	for i := range inv.Findings {
		inv.Findings[i].Source = "local"
	}
	for _, format := range []Format{FormatText, FormatMarkdown} {
		out := strings.Join(strings.Fields(string(render(t, inv, format, Options{}))), " ")
		if !strings.Contains(out, "Low confidence:") || !strings.Contains(out, "Check the installed plugin against your local advisory") || strings.Contains(out, "may be a premium") {
			t.Errorf("%s: missing local confidence note", format)
		}
	}
}

func TestNarrowWidth(t *testing.T) {
	got := render(t, completeWithFindings(), FormatText, Options{Width: 72})
	golden(t, "complete-findings.w72.txt", got)
	for _, l := range strings.Split(string(got), "\n") {
		// Advisory URLs are printed whole on a line of their own.
		if w := textfmt.Width(l); w > 72 && !strings.HasPrefix(strings.TrimSpace(l), "https://") {
			t.Errorf("line wider than 72 (%d): %q", w, l)
		}
	}
}

func TestLinesFitWidth(t *testing.T) {
	for _, c := range cases {
		for _, w := range []int{0, 80, 120} {
			out := render(t, c.inv(), FormatText, Options{Width: w})
			limit := Options{Width: w}.EffectiveWidth()
			for _, l := range strings.Split(string(out), "\n") {
				if textfmt.Width(l) > limit && !strings.HasPrefix(strings.TrimSpace(l), "https://") {
					t.Errorf("%s width %d: line too wide: %q", c.name, limit, l)
				}
			}
		}
	}
}

var sgrRe = regexp.MustCompile("\x1b\\[[0-9;]*m")

func TestHostileStringsNeverReachOutput(t *testing.T) {
	inv := hostile()
	for _, v := range variants {
		out := render(t, inv, v.format, v.opts)
		if v.opts.Color {
			out = sgrRe.ReplaceAll(out, nil)
		}
		for i, b := range out {
			if b == 0x1b || b == 0x07 || b == 0x00 || b == 0x7f || (b < 0x20 && b != '\n') {
				t.Fatalf("%s: control byte 0x%02x at offset %d", v.ext, b, i)
			}
		}
		if !utf8.Valid(out) {
			t.Errorf("%s: invalid UTF-8", v.ext)
		}
		if v.format == FormatJSON {
			continue // JSON carries the escaped original, by design
		}
		for _, r := range string(out) {
			if r >= 0x80 && r <= 0x9f || r == '\u202e' || r == '\u2066' || r == '\u200b' {
				t.Fatalf("%s: forbidden rune %U in output", v.ext, r)
			}
		}
	}
	md := string(render(t, inv, FormatMarkdown, Options{}))
	for _, raw := range []string{"<script>", "<b>", "[link](https", "`tick`", "](javascript"} {
		for i := strings.Index(md, raw); i >= 0; i = strings.Index(md[i+1:], raw) + i + 1 {
			if i == 0 || md[i-1] != '\\' {
				t.Errorf("markdown contains unescaped %q", raw)
				break
			}
			if !strings.Contains(md[i+1:], raw) {
				break
			}
		}
	}
	// Every table row must have the same number of unescaped pipes as the
	// header separator line, so no cell broke out of its column.
	for _, l := range strings.Split(md, "\n") {
		if strings.HasPrefix(l, "| ") && strings.Contains(l, "Unrestricted") {
			if n := strings.Count(l, "|") - strings.Count(l, `\|`); n != 8 {
				t.Errorf("row has %d cell separators: %q", n, l)
			}
		}
	}
	if !strings.Contains(md, "(<https://example.test/a?b=(c)&d=[e]>)") {
		t.Errorf("reference link not rendered in angle-bracket form")
	}
}

func TestColorOffHasNoEscapes(t *testing.T) {
	for _, c := range cases {
		for _, f := range []Format{FormatText, FormatMarkdown, FormatJSON} {
			if bytes.IndexByte(render(t, c.inv(), f, Options{}), 0x1b) >= 0 {
				t.Errorf("%s/%s: escape byte with colour off", c.name, f)
			}
		}
	}
}

func TestJSONShape(t *testing.T) {
	out := render(t, completeNoDataset(), FormatJSON, Options{})
	s := string(out)
	if !strings.HasSuffix(s, "}\n") || strings.Count(s, "\n}\n") != 1 {
		t.Errorf("want exactly one document with a trailing newline")
	}
	if !strings.Contains(s, "\n  \"schema_version\": \"1.0\",") {
		t.Errorf("want two-space indentation")
	}
	if !strings.Contains(s, `"findings": null`) || !strings.Contains(s, `"advisories": null`) {
		t.Errorf("nil slices and pointers must serialize as null")
	}
	empty := string(render(t, emptySite(), FormatJSON, Options{}))
	if !strings.Contains(empty, `"plugins": []`) || !strings.Contains(empty, `"findings": []`) {
		t.Errorf("empty slices must serialize as []")
	}
	h := string(render(t, hostile(), FormatJSON, Options{}))
	if !strings.Contains(h, "<script>") || strings.Contains(h, "\\u003c") {
		t.Errorf("HTML escaping must be off")
	}
}

func TestRoundTrip(t *testing.T) {
	for _, c := range cases {
		inv := c.inv()
		out := render(t, inv, FormatJSON, Options{})
		got, err := Decode(bytes.NewReader(out))
		if err != nil {
			t.Fatalf("%s: Decode: %v", c.name, err)
		}
		if !reflect.DeepEqual(got, inv) {
			t.Errorf("%s: round trip changed the inventory", c.name)
		}
		again := render(t, got, FormatJSON, Options{})
		if !bytes.Equal(out, again) {
			t.Errorf("%s: JSON output is not deterministic", c.name)
		}
	}
}

func TestRenderRefusesInvalid(t *testing.T) {
	inv := completeWithFindings()
	inv.Plugins[0].Version = ptr("1.0; rm -rf /")
	for _, f := range []Format{FormatText, FormatJSON, FormatMarkdown} {
		var buf bytes.Buffer
		err := Render(&buf, inv, f, Options{})
		if err == nil || buf.Len() != 0 {
			t.Errorf("%s: want error and no output, got %v and %d bytes", f, err, buf.Len())
		}
	}
	if err := Render(&bytes.Buffer{}, completeWithFindings(), Format("xml"), Options{}); err == nil {
		t.Error("unknown format accepted")
	}
}

func TestOutputLimit(t *testing.T) {
	inv := emptySite()
	// Titles are the largest free text; 20000 findings of 300 characters
	// each exceed 8 MiB once indented.
	title := strings.Repeat("x", policy.MaxTitleLen)
	for i := 0; i < policy.MaxFindings; i++ {
		inv.Findings = append(inv.Findings, finding(model.ComponentCore, "wordpress", "6.7.1", "id-"+strconv.Itoa(i), model.SeverityLow, "", title))
	}
	if err := Render(&bytes.Buffer{}, inv, FormatJSON, Options{}); !errors.Is(err, ErrOutputTooLarge) {
		t.Fatalf("want ErrOutputTooLarge, got %v", err)
	}
}

func TestParseFormat(t *testing.T) {
	for in, want := range map[string]Format{"": FormatText, "text": FormatText, "json": FormatJSON, "markdown": FormatMarkdown, "md": FormatMarkdown} {
		if got, err := ParseFormat(in); err != nil || got != want {
			t.Errorf("ParseFormat(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := ParseFormat("JSON\x1b"); err == nil || strings.Contains(err.Error(), "\x1b") {
		t.Errorf("bad format: %v", err)
	}
}

type validateCase struct {
	name string
	path string
	m    func(*model.Inventory)
}

func validateCases() []validateCase {
	return []validateCase{
		{"nil checks", "checks", func(i *model.Inventory) { i.Checks = nil }},
		{"schema version", "schema_version", func(i *model.Inventory) { i.SchemaVersion = "2.0" }},
		{"scanner version", "scanner_version", func(i *model.Inventory) { i.ScannerVersion = "0.1 beta" }},
		{"collected_at offset", "collected_at", func(i *model.Inventory) { i.CollectedAt = "2026-12-15T10:00:00+02:00" }},
		{"collected_at calendar", "collected_at", func(i *model.Inventory) { i.CollectedAt = "2026-02-30T10:00:00Z" }},
		{"label control", "label", func(i *model.Inventory) { i.Label = ptr("a\x1b[31m") }},
		{"label bidi", "label", func(i *model.Inventory) { i.Label = ptr("abc\u202edef") }},
		{"label zero width", "label", func(i *model.Inventory) { i.Label = ptr("a\u200bb") }},
		{"label empty", "label", func(i *model.Inventory) { i.Label = ptr("") }},
		{"label long", "label", func(i *model.Inventory) { i.Label = ptr(strings.Repeat("ä", 101)) }},
		{"label invalid utf8", "label", func(i *model.Inventory) { i.Label = ptr("a\xffb") }},
		{"status", "status", func(i *model.Inventory) { i.Status = "done" }},
		{"status inconsistent", "status", func(i *model.Inventory) { i.Status = model.StatusPartial }},
		{"layout", "wordpress.layout", func(i *model.Inventory) { i.WordPress.Layout = "multisite" }},
		{"core version", "wordpress.version", func(i *model.Inventory) { i.WordPress.Version = ptr("six") }},
		{"plugin slug dot", "plugins[0].slug", func(i *model.Inventory) { i.Plugins[0].Slug = ".hidden" }},
		{"plugin slug slash", "plugins[0].slug", func(i *model.Inventory) { i.Plugins[0].Slug = "a/b" }},
		{"plugin slug long", "plugins[0].slug", func(i *model.Inventory) { i.Plugins[0].Slug = strings.Repeat("a", 201) }},
		{"plugin entry traversal", "plugins[1].entry_id", func(i *model.Inventory) { i.Plugins[1].EntryID = "../../etc/passwd" }},
		{"plugin entry absolute", "plugins[1].entry_id", func(i *model.Inventory) { i.Plugins[1].EntryID = "/etc/passwd" }},
		{"plugin entry deep", "plugins[1].entry_id", func(i *model.Inventory) { i.Plugins[1].EntryID = "a/b/c.php" }},
		{"plugin kind", "plugins[2].kind", func(i *model.Inventory) { i.Plugins[2].Kind = "dropin" }},
		{"plugin version space", "plugins[2].version", func(i *model.Inventory) { i.Plugins[2].Version = ptr("1.0 beta") }},
		{"plugin version long", "plugins[2].version", func(i *model.Inventory) { i.Plugins[2].Version = ptr("1" + strings.Repeat(".0", 32)) }},
		{"plugin requires php", "plugins[2].requires_php", func(i *model.Inventory) { i.Plugins[2].RequiresPHP = ptr(">=7") }},
		{"plugin requires wp", "plugins[2].requires_wordpress", func(i *model.Inventory) { i.Plugins[2].RequiresWordPress = ptr("latest") }},
		{"plugin origin", "plugins[3].origin_hint", func(i *model.Inventory) { i.Plugins[3].OriginHint = "wordpress.org" }},
		{"plugin active", "plugins[3].active", func(i *model.Inventory) { i.Plugins[3].Active = ptr(true) }},
		{"theme slug two slashes", "themes[0].slug", func(i *model.Inventory) { i.Themes[0].Slug = "a/b/c" }},
		{"theme parent", "themes[1].parent", func(i *model.Inventory) { i.Themes[1].Parent = ptr("-x") }},
		{"theme version", "themes[1].version", func(i *model.Inventory) { i.Themes[1].Version = ptr("") }},
		{"theme active", "themes[2].active", func(i *model.Inventory) { i.Themes[2].Active = ptr(false) }},
		{"composer name", "composer[0].name", func(i *model.Inventory) {
			i.Composer = []model.ComposerPackage{{Name: "noslash", Version: "1.0", Group: model.ComposerRuntime}}
		}},
		{"composer group", "composer[0].group", func(i *model.Inventory) {
			i.Composer = []model.ComposerPackage{{Name: "a/b", Version: "1.0", Group: "dev"}}
		}},
		{"composer version", "composer[0].version", func(i *model.Inventory) {
			i.Composer = []model.ComposerPackage{{Name: "a/b", Version: "dev-main#abc", Group: model.ComposerRuntime}}
		}},
		{"too many components", "", func(i *model.Inventory) {
			for n := 0; n < policy.MaxComponents; n++ {
				i.Composer = append(i.Composer, model.ComposerPackage{Name: "a/b", Version: "1", Group: model.ComposerRuntime})
			}
		}},
		{"findings without advisories", "findings", func(i *model.Inventory) { i.Advisories = nil }},
		{"advisories without findings", "findings", func(i *model.Inventory) { i.Findings = nil }},
		{"advisory source", "advisories.source", func(i *model.Inventory) { i.Advisories.Source = "word fence" }},
		{"advisory fetched", "advisories.fetched_at", func(i *model.Inventory) { i.Advisories.FetchedAt = "yesterday" }},
		{"advisory feed time", "advisories.feed_updated_at", func(i *model.Inventory) { i.Advisories.FeedUpdatedAt = ptr("2026-12-15") }},
		{"advisory records", "advisories.records", func(i *model.Inventory) { i.Advisories.Records = -1 }},
		{"advisory records max", "advisories.records", func(i *model.Inventory) { i.Advisories.Records = policy.MaxAdvisoryRecords + 1 }},
		{"attribution long", "advisories.attribution", func(i *model.Inventory) { i.Advisories.Attribution = strings.Repeat("a", policy.MaxAttributionLen+1) }},
		{"attribution utf8", "advisories.attribution", func(i *model.Inventory) { i.Advisories.Attribution = "\xc3" }},
		{"undetermined nil", "advisories.undetermined", func(i *model.Inventory) { i.Advisories.Undetermined = nil }},
		{"undetermined core slug", "advisories.undetermined[0].slug", func(i *model.Inventory) {
			i.Advisories.Undetermined[0] = model.ComponentRef{ComponentType: model.ComponentCore, Slug: "core"}
		}},
		{"undetermined theme entry", "advisories.undetermined[0].entry_id", func(i *model.Inventory) {
			i.Advisories.Undetermined[0] = model.ComponentRef{ComponentType: model.ComponentTheme, Slug: "x", EntryID: ptr("x/x.php")}
		}},
		{"finding type", "findings[0].component_type", func(i *model.Inventory) { i.Findings[0].ComponentType = "composer" }},
		{"finding installed", "findings[0].installed_version", func(i *model.Inventory) { i.Findings[0].InstalledVersion = "" }},
		{"finding advisory id", "findings[0].advisory_id", func(i *model.Inventory) { i.Findings[0].AdvisoryID = "a b" }},
		{"finding title long", "findings[0].title", func(i *model.Inventory) { i.Findings[0].Title = strings.Repeat("é", 301) }},
		{"finding cve", "findings[0].cve", func(i *model.Inventory) { i.Findings[0].CVE = ptr("CVE-20-1") }},
		{"finding severity", "findings[0].severity", func(i *model.Inventory) { i.Findings[0].Severity = "severe" }},
		{"finding cvss", "findings[0].cvss", func(i *model.Inventory) { i.Findings[0].CVSS = ptr(10.1) }},
		{"finding cvss negative", "findings[0].cvss", func(i *model.Inventory) { i.Findings[0].CVSS = ptr(-0.1) }},
		{"finding fixed", "findings[0].fixed_version", func(i *model.Inventory) { i.Findings[0].FixedVersion = ptr("n/a") }},
		{"finding source", "findings[0].source", func(i *model.Inventory) { i.Findings[0].Source = "" }},
		{"finding reference http", "findings[0].reference", func(i *model.Inventory) { i.Findings[0].Reference = "http://example.test/" }},
		{"finding reference js", "findings[0].reference", func(i *model.Inventory) { i.Findings[0].Reference = "javascript:alert(1)" }},
		{"finding reference space", "findings[0].reference", func(i *model.Inventory) { i.Findings[0].Reference = "https://a.test/x y" }},
		{"finding reference pipe", "findings[0].reference", func(i *model.Inventory) { i.Findings[0].Reference = "https://a.test/x|y" }},
		{"finding reference angle", "findings[0].reference", func(i *model.Inventory) { i.Findings[0].Reference = "https://a.test/x>y" }},
		{"finding confidence", "findings[0].confidence", func(i *model.Inventory) { i.Findings[0].Confidence = "high" }},
		{"too many findings", "findings", func(i *model.Inventory) {
			i.Findings = make([]model.Finding, policy.MaxFindings+1)
		}},
		{"check id", "checks[0].id", func(i *model.Inventory) { i.Checks[0].ID = "php" }},
		{"check duplicate", "checks[1].id", func(i *model.Inventory) { i.Checks[1].ID = model.CheckCore }},
		{"check status", "checks[0].status", func(i *model.Inventory) { i.Checks[0].Status = "warn" }},
		{"check stale non-advisory", "checks[0].status", func(i *model.Inventory) {
			i.Checks[0] = model.Check{ID: model.CheckCore, Status: model.CheckStale, Reason: ptr(model.ReasonStaleDataset), Skipped: []model.SkippedCount{}}
		}},
		{"check reason", "checks[0].reason", func(i *model.Inventory) { i.Checks[0].Reason = ptr("oops") }},
		{"check ok with reason", "checks[0].reason", func(i *model.Inventory) { i.Checks[0].Reason = ptr(model.ReasonMalformed) }},
		{"check partial without reason", "checks[0].reason", func(i *model.Inventory) { i.Checks[0].Status = model.CheckPartial }},
		{"too many checks", "checks", func(i *model.Inventory) { i.Checks = append(i.Checks, i.Checks[0]) }},
		{"no checks", "checks", func(i *model.Inventory) { i.Checks = []model.Check{} }},
		{"missing check", "checks", func(i *model.Inventory) { i.Checks = i.Checks[:4] }},
		{"checks out of order", "checks[3].id", func(i *model.Inventory) { i.Checks[3], i.Checks[4] = i.Checks[4], i.Checks[3] }},
		{"check skipped nil", "checks[1].skipped", func(i *model.Inventory) { i.Checks[1].Skipped = nil }},
		{"check skipped reason", "checks[1].skipped[0].reason", func(i *model.Inventory) {
			i.Checks[1] = model.Check{ID: model.CheckPlugins, Status: model.CheckPartial, Reason: ptr(model.ReasonMalformed),
				Skipped: []model.SkippedCount{{Reason: model.ReasonMalformed, Count: 1}}}
			i.Status = model.StatusPartial
		}},
		{"check skipped count", "checks[1].skipped[0].count", func(i *model.Inventory) {
			i.Checks[1] = model.Check{ID: model.CheckPlugins, Status: model.CheckPartial, Reason: ptr(model.ReasonSymlinkSkipped),
				Skipped: []model.SkippedCount{{Reason: model.ReasonSymlinkSkipped, Count: 0}}}
			i.Status = model.StatusPartial
		}},
		{"check skipped duplicate", "checks[1].skipped[1].reason", func(i *model.Inventory) {
			i.Checks[1] = model.Check{ID: model.CheckPlugins, Status: model.CheckPartial, Reason: ptr(model.ReasonSymlinkSkipped),
				Skipped: []model.SkippedCount{{Reason: model.ReasonSymlinkSkipped, Count: 1}, {Reason: model.ReasonSymlinkSkipped, Count: 1}}}
			i.Status = model.StatusPartial
		}},
		{"finding orphan", "findings[0]", func(i *model.Inventory) { i.Findings[0].Slug = "not-installed" }},
		{"finding version mismatch", "findings[0].installed_version", func(i *model.Inventory) { i.Findings[0].InstalledVersion = "9.9" }},
		{"undetermined orphan", "advisories.undetermined[0]", func(i *model.Inventory) { i.Advisories.Undetermined[0].Slug = "gone" }},
	}
}

func TestValidate(t *testing.T) {
	tests := validateCases()
	if err := Validate(completeWithFindings()); err != nil {
		t.Fatalf("fixture invalid: %v", err)
	}
	if err := Validate(nil); err == nil {
		t.Fatal("nil inventory accepted")
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			inv := completeWithFindings()
			tc.m(inv)
			err := Validate(inv)
			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("want *ValidationError, got %v", err)
			}
			if ve.Path != tc.path {
				t.Errorf("path = %q, want %q (%v)", ve.Path, tc.path, err)
			}
		})
	}
}

func TestValidateAccepts(t *testing.T) {
	for name, m := range map[string]func(*model.Inventory){
		"nested theme":         func(i *model.Inventory) { i.Themes[0].Slug = "group/theme"; i.Findings[4].Slug = "group/theme" },
		"underscore slug":      func(i *model.Inventory) { i.Plugins[0].Slug = "_s" },
		"label unicode":        func(i *model.Inventory) { i.Label = ptr("Ääkkönen Oy — 東京") },
		"label 100 runes":      func(i *model.Inventory) { i.Label = ptr(strings.Repeat("ö", 100)) },
		"empty reference":      func(i *model.Inventory) { i.Findings[0].Reference = "" },
		"prerelease version":   func(i *model.Inventory) { i.Plugins[0].Version = ptr("2.0.0-beta.1+build~5") },
		"fractional timestamp": func(i *model.Inventory) { i.CollectedAt = "2026-12-15T10:00:00.123456789Z" },
		"cvss bounds":          func(i *model.Inventory) { i.Findings[0].CVSS = ptr(0.0); i.Findings[1].CVSS = ptr(10.0) },
		"scanner dev":          func(i *model.Inventory) { i.ScannerVersion = "dev" },
		"title controls":       func(i *model.Inventory) { i.Findings[0].Title = "a\x1b[31mb" },

		// Lengths are code points, as in the dataset reader and the schema.
		"attribution max runes": func(i *model.Inventory) {
			i.Advisories.Attribution = strings.Repeat("ö", policy.MaxAttributionLen)
		},
		"advisory id max": func(i *model.Inventory) { i.Findings[0].AdvisoryID = strings.Repeat("i", policy.MaxAdvisoryIDLen) },
	} {
		inv := completeWithFindings()
		m(inv)
		if err := Validate(inv); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestValidationErrorDoesNotEchoValue(t *testing.T) {
	inv := completeWithFindings()
	secret := "SECRET-TOKEN-\x1b[31m"
	inv.Plugins[0].Version = &secret
	err := Validate(inv)
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("error echoes value: %v", err)
	}
	if err.Error() != "plugins[0].version: invalid version" {
		t.Errorf("unexpected message %q", err.Error())
	}
}

func TestDecodeStrict(t *testing.T) {
	good := string(render(t, completeWithFindings(), FormatJSON, Options{}))
	tests := []struct {
		name, in, want string
	}{
		{"unknown field", strings.Replace(good, `"status":`, `"extra": 1, "status":`, 1), `unknown field "extra"`},
		// Unknown names are shown reduced to safe characters and bounded.
		{"unknown nested", strings.Replace(good, `"layout":`, `"SECRET\u001b[2JKEY/../x": "x", "layout":`, 1), `wordpress: unknown field "SECRET??2JKEY?..?x"`},
		{"unknown long", strings.Replace(good, `"layout":`, `"`+strings.Repeat("k", 100)+`": "x", "layout":`, 1), `unknown field "` + strings.Repeat("k", 40) + `..."`},
		{"case folded key", strings.Replace(good, `"status":`, `"Status":`, 1), "unknown field"},
		{"duplicate key", strings.Replace(good, `"status": "complete",`, `"status": "complete", "status": "complete",`, 1), "status: duplicate field"},
		{"missing key", strings.Replace(good, `"label": "acme-shop",`, ``, 1), "label: missing required field"},
		{"null non-nullable", strings.Replace(good, `"status": "complete"`, `"status": null`, 1), "status: must not be null"},
		{"null records", strings.Replace(good, `"records": 31842`, `"records": null`, 1), "advisories.records: must not be null"},
		{"null array element", strings.Replace(good, `"plugins": [`, `"plugins": [null,`, 1), "plugins[0]: must not be null"},
		{"wrong type", strings.Replace(good, `"records": 31842`, `"records": "31842"`, 1), "advisories.records: must be an integer"},
		{"float for int", strings.Replace(good, `"records": 31842`, `"records": 3.5`, 1), "advisories.records: must be an integer"},
		{"trailing document", good + "{}", "unexpected data after the inventory document"},
		{"trailing garbage", good + "x", "not valid JSON"},
		{"truncated", good[:len(good)/2], "not valid JSON"},
		{"array root", "[]", "must be an object"},
		{"empty", "", "not valid JSON"},
		{"invalid value", strings.Replace(good, `"version": "5.3"`, `"version": "5.3 \u001b[31m"`, 1), "plugins[0].version: invalid version"},
		{"huge number", strings.Replace(good, `"records": 31842`, `"records": 1e999`, 1), "advisories.records: must be an integer"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Decode(strings.NewReader(tc.in))
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not contain %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "[2J") || strings.Contains(err.Error(), "/../") || strings.ContainsRune(err.Error(), 0x1b) {
				t.Errorf("error echoes input: %q", err)
			}
		})
	}
	if _, err := Decode(strings.NewReader(good + "\n\t ")); err != nil {
		t.Errorf("trailing whitespace rejected: %v", err)
	}
}

func TestDecodeSizeLimit(t *testing.T) {
	big := bytes.Repeat([]byte(" "), policy.MaxOutputBytes+1)
	if _, err := Decode(bytes.NewReader(big)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("want ErrTooLarge, got %v", err)
	}
	if _, err := Decode(errReader{}); !errors.Is(err, ErrRead) {
		t.Errorf("want ErrRead, got %v", err)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("/secret/path: permission denied") }

func TestSanitize(t *testing.T) {
	tests := map[string]string{
		"plain":                     "plain",
		"a\x1b[31mb":                "a[31mb",
		"tab\there\nnl\r":           "tab here nl ",
		"del\x7f c1\u0085\u009b":    "del c1",
		"bidi\u202eabc\u202c\u2066": "bidiabc",
		"zw\u200b\u200d\ufeffx":     "zwx",
		"bad\xff\xfeutf8":           "bad��utf8",
		"ls\u2028ps\u2029":          "ls ps ",
		"tag\U000E0041":             "tag",
		"Ääkkönen 東京":               "Ääkkönen 東京",
		"nul\x00":                   "nul",
	}
	for in, want := range tests {
		if got := Sanitize(in); got != want {
			t.Errorf("Sanitize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEscapeMarkdown(t *testing.T) {
	in := "a|b`c<d>e[f]g*h_i\\j&k\x1bl"
	want := `a\|b\` + "`" + `c\<d\>e\[f\]g\*h\_i\\j\&kl`
	if got := textfmt.EscapeMarkdown(in); got != want {
		t.Errorf("got %q want %q", got, want)
	}
	if got := textfmt.MarkdownLink("x", "https://a.test/<script>"); got != "x" {
		t.Errorf("unsafe URL linked: %q", got)
	}
	if got := textfmt.MarkdownLink("x", "javascript:alert(1)"); got != "x" {
		t.Errorf("non-https URL linked: %q", got)
	}
}

func TestWidthAndTruncate(t *testing.T) {
	if w := textfmt.Width("東京abc"); w != 7 {
		t.Errorf("width = %d", w)
	}
	if w := textfmt.Width("é"); w != 1 {
		t.Errorf("combining width = %d", w)
	}
	if got := textfmt.Truncate("東京東京", 5); got != "東京…" {
		t.Errorf("truncate = %q", got)
	}
	if got := textfmt.Truncate("abcdef", 6); got != "abcdef" {
		t.Errorf("no-op truncate = %q", got)
	}
	if got := textfmt.Truncate("abcdef", 4); got != "abc…" {
		t.Errorf("truncate = %q", got)
	}
}

// modelConstBlocks parses internal/model/model.go and returns the string
// values of each const block, keyed by the block's first constant name.
func modelConstBlocks(t testing.TB) map[string][]string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join("..", "model", "model.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		var first string
		var vals []string
		for _, s := range gd.Specs {
			vs := s.(*ast.ValueSpec)
			for i, n := range vs.Names {
				if first == "" {
					first = n.Name
				}
				if i < len(vs.Values) {
					if bl, ok := vs.Values[i].(*ast.BasicLit); ok && bl.Kind == token.STRING {
						v, _ := strconv.Unquote(bl.Value)
						vals = append(vals, v)
					}
				}
			}
		}
		out[first] = vals
	}
	return out
}

// enumBlocks maps each enum list used by Validate to the const block in
// internal/model it must equal.
func enumBlocks() map[string][]string {
	return map[string][]string{
		"StatusComplete":           enumStatusValues,
		"LayoutStandard":           enumLayoutValues,
		"CheckCore":                enumCheckIDValues,
		"CheckOK":                  enumCheckStatuses,
		"ReasonNotEnabled":         enumReasonValues,
		"PluginStandard":           enumPluginKinds,
		"OriginUnknown":            enumOriginHints,
		"ComposerRuntime":          enumComposerGroups,
		"ComponentCore":            enumComponentTypes,
		"SeverityUnknown":          enumSeverityValues,
		"ConfidenceSlugAndVersion": enumConfidenceValues,
		"AdviceClean":              enumAdviceStates,
	}
}

func TestEnumsMatchModel(t *testing.T) {
	blocks := modelConstBlocks(t)
	for first, vals := range enumBlocks() {
		if !reflect.DeepEqual(blocks[first], vals) {
			t.Errorf("enum %s: model has %v, report has %v", first, blocks[first], vals)
		}
	}
}

func TestEveryReasonExplained(t *testing.T) {
	for _, r := range modelConstBlocks(t)["ReasonNotEnabled"] {
		if _, ok := reasonText[r]; !ok {
			t.Errorf("reason %q has no explanation", r)
		}
	}
	for _, id := range enumCheckIDValues {
		if CheckName(id) == "Unknown check" {
			t.Errorf("check %q has no display name", id)
		}
	}
}

func FuzzSanitize(f *testing.F) {
	for _, s := range []string{"", "plain", "\x1b[31mx", "\u202e", "\xff", "a\u0085b", "\U000E0041", "東京"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out := Sanitize(s)
		if !utf8.ValidString(out) {
			t.Fatalf("invalid UTF-8 from %q", s)
		}
		for _, r := range out {
			if r < 0x20 || (r >= 0x7f && r <= 0x9f) || r == '\u202e' || r == '\u2066' || r == '\u200b' || r == '\ufeff' {
				t.Fatalf("control rune %U survived in %q", r, out)
			}
		}
		if again := Sanitize(out); again != out {
			t.Fatalf("not idempotent: %q -> %q", out, again)
		}
		md := textfmt.EscapeMarkdown(s)
		if strings.ContainsAny(strings.ReplaceAll(md, `\|`, ""), "|") {
			t.Fatalf("unescaped pipe in %q", md)
		}
	})
}

func FuzzDecode(f *testing.F) {
	for _, c := range cases {
		if c.name == "large" {
			continue
		}
		var buf bytes.Buffer
		if err := Render(&buf, c.inv(), FormatJSON, Options{}); err != nil {
			f.Fatal(err)
		}
		f.Add(buf.Bytes())
	}
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, data []byte) {
		inv, err := Decode(bytes.NewReader(data))
		if err != nil {
			if inv != nil {
				t.Fatal("inventory returned with error")
			}
			return
		}
		for _, v := range variants {
			var buf bytes.Buffer
			if err := Render(&buf, inv, v.format, v.opts); err != nil {
				t.Fatalf("decoded inventory does not render as %s: %v", v.ext, err)
			}
			if !v.opts.Color && bytes.IndexByte(buf.Bytes(), 0x1b) >= 0 {
				t.Fatalf("escape byte in %s output", v.ext)
			}
			if v.format == FormatJSON {
				again, err := Decode(&buf)
				if err != nil {
					t.Fatalf("re-decode: %v", err)
				}
				if !reflect.DeepEqual(again, inv) {
					t.Fatal("round trip changed the inventory")
				}
			}
		}
	})
}

// TestComposerNotFoundHint: --include-composer on a site without
// composer.lock says so in words, not as a generic "not found".
func TestComposerNotFoundHint(t *testing.T) {
	c := model.Check{ID: model.CheckComposer, Status: model.CheckSkipped, Reason: ptrS(model.ReasonNotFound)}
	if got := checkHint(c); !strings.Contains(got, "No composer.lock") {
		t.Errorf("checkHint = %q", got)
	}
}

func ptrS(s string) *string { return &s }

// TestDatasetTimeAhead: a dataset timestamp up to 24 hours after the scan is
// clock skew (a note, not stale); further ahead the dataset is stale and the
// warning says why (the timestamp is in the future), not that it is old.
func TestDatasetTimeAhead(t *testing.T) {
	for _, tc := range []struct {
		name, fetched string
		stale         bool
		want, not     []string
	}{
		{"2 h ahead", "2026-12-15T12:00:00Z", false,
			[]string{"after this scan's time: check the clocks"},
			[]string{"more than 24 hours", "older than the allowed age"}},
		{"3 days ahead", "2026-12-18T10:00:00Z", true,
			[]string{"more than 24 hours after this scan's time", "heck the clock", "recreate the dataset"},
			[]string{"older than the allowed age", "check the clocks)"}},
	} {
		inv := completeWithFindings()
		inv.Advisories.FetchedAt = tc.fetched
		inv.Advisories.FeedUpdatedAt = nil
		inv.Advisories.Stale = tc.stale
		if tc.stale {
			for i := range inv.Checks {
				if inv.Checks[i].ID == model.CheckAdvisories {
					inv.Checks[i].Status, inv.Checks[i].Reason = model.CheckStale, ptr(model.ReasonStaleDataset)
				}
			}
		}
		for _, f := range []Format{FormatText, FormatMarkdown} {
			out := strings.Join(strings.Fields(strings.ReplaceAll(string(render(t, inv, f, Options{Width: 200})), "\\", "")), " ")
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("%s %s: missing %q in\n%s", tc.name, f, w, out)
				}
			}
			for _, n := range tc.not {
				if strings.Contains(out, n) {
					t.Errorf("%s %s: unexpected %q", tc.name, f, n)
				}
			}
		}
	}
}

// TestNaturalDisplayOrder: text and Markdown list plugin-2 before
// plugin-10; JSON keeps the byte order of the inventory (docs/reference/inventory-schema.md).
func TestNaturalDisplayOrder(t *testing.T) {
	inv := completeNoDataset()
	inv.Plugins = []model.Plugin{plugin("plugin-10", "1.0"), plugin("plugin-2", "1.0")}
	inv.Themes = []model.Theme{theme("theme-10", "1.0"), theme("theme-9", "1.0")}
	for _, f := range []Format{FormatText, FormatMarkdown, FormatJSON} {
		out := string(render(t, inv, f, Options{Width: 120}))
		for _, pair := range [][2]string{{"plugin-2", "plugin-10"}, {"theme-9", "theme-10"}} {
			natural := strings.Index(out, pair[0]) < strings.Index(out, pair[1])
			if natural != (f != FormatJSON) {
				t.Errorf("%s: %s before %s = %v", f, pair[0], pair[1], natural)
			}
		}
	}
}

// TestSpecialFilesSentence: FIFOs, sockets and devices are named as special
// files, not mixed with unsafe names.
func TestSpecialFilesSentence(t *testing.T) {
	inv := completeNoDataset()
	inv.Status = model.StatusPartial
	for i := range inv.Checks {
		if inv.Checks[i].ID == model.CheckPlugins {
			inv.Checks[i] = model.Check{ID: model.CheckPlugins, Status: model.CheckPartial, Reason: model.Str(model.ReasonSpecialFile),
				Skipped: []model.SkippedCount{{Reason: model.ReasonSpecialFile, Count: 2}}}
		}
	}
	if err := Validate(inv); err != nil {
		t.Fatal(err)
	}
	for _, f := range []Format{FormatText, FormatMarkdown} {
		out := strings.Join(strings.Fields(string(render(t, inv, f, Options{Width: 100}))), " ")
		want := "2 plugin folders or files were not inspected (2 special files: FIFOs, sockets or devices)."
		if !strings.Contains(out, want) {
			t.Errorf("%s: missing %q in\n%s", f, want, out)
		}
		if strings.Contains(out, "safe character set") {
			t.Errorf("%s: special files described as unsafe names\n%s", f, out)
		}
	}
}

// TestBranchDependentFix: the note appears in text and Markdown only for a
// marked finding, whatever the width.
func TestBranchDependentFix(t *testing.T) {
	inv := completeWithFindings()
	for i := range inv.Findings {
		inv.Findings[i].FixedVersion = model.Str("6.3.3")
		inv.Findings[i].FixedVersionBranchDependent = i == 0
	}
	if err := Validate(inv); err != nil {
		t.Fatal(err)
	}
	for _, f := range []Format{FormatText, FormatMarkdown} {
		for _, w := range []int{60, 160} {
			out := strings.Join(strings.Fields(strings.ReplaceAll(string(render(t, inv, f, Options{Width: w})), "\\", "")), " ")
			if n := strings.Count(out, "6.3.3 (branch fix; newer branches have their own, see the advisory)"); n != 1 {
				t.Errorf("%s width %d: %d notes, want 1\n%s", f, w, n, out)
			}
		}
	}
	inv.Findings[0].FixedVersion = nil
	if err := Validate(inv); err == nil {
		t.Error("Validate accepted a branch-dependent fix without a fixed_version")
	}
}
