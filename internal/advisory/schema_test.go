package advisory

import (
	"encoding/json"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

// The schema is documentation for other tools; the Go reader is the
// enforcement. These tests keep the two from drifting: field lists, enums,
// limits and the patterns' verdicts on sample strings must agree.

func loadSchema(t *testing.T) map[string]any {
	t.Helper()
	b, err := os.ReadFile("../../schemas/advisories-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var s map[string]any
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

func obj(t *testing.T, v any, path ...string) map[string]any {
	t.Helper()
	for _, p := range path {
		m, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("schema: %v is not an object", path)
		}
		v = m[p]
	}
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("schema: %v missing", path)
	}
	return m
}

func strs(v any) []string {
	var out []string
	for _, x := range v.([]any) {
		out = append(out, x.(string))
	}
	return out
}

func jsonTags(v any) []string {
	var out []string
	rt := reflect.TypeOf(v)
	for i := 0; i < rt.NumField(); i++ {
		out = append(out, strings.Split(rt.Field(i).Tag.Get("json"), ",")[0])
	}
	return out
}

func num(t *testing.T, m map[string]any, k string) int {
	t.Helper()
	f, ok := m[k].(float64)
	if !ok {
		t.Fatalf("schema: %s missing", k)
	}
	return int(f)
}

func TestSchemaStructure(t *testing.T) {
	s := loadSchema(t)
	if s["$schema"] != "https://json-schema.org/draft/2020-12/schema" {
		t.Fatalf("$schema = %v", s["$schema"])
	}
	record := obj(t, s, "$defs", "record")
	rng := obj(t, s, "$defs", "range")
	for name, c := range map[string]struct {
		schema map[string]any
		model  any
	}{
		"dataset": {s, model.AdvisoryDataset{}},
		"record":  {record, model.AdvisoryRecord{}},
		"range":   {rng, model.AffectedRange{}},
	} {
		if got, want := strs(c.schema["required"]), jsonTags(c.model); !reflect.DeepEqual(got, want) {
			t.Errorf("%s required = %v, model fields = %v", name, got, want)
		}
		props := c.schema["properties"].(map[string]any)
		if len(props) != len(jsonTags(c.model)) {
			t.Errorf("%s has %d properties, model has %d", name, len(props), len(jsonTags(c.model)))
		}
	}
	// Header field order in the schema is the order Write emits and Read expects.
	if got := strs(s["required"]); !reflect.DeepEqual(got[:len(got)-1], headerFields) || got[len(got)-1] != "records" {
		t.Errorf("header order = %v", got)
	}
	if !reflect.DeepEqual(strs(record["required"]), recordFields) || !reflect.DeepEqual(strs(rng["required"]), rangeFields) {
		t.Errorf("record/range field lists differ from the reader")
	}

	// additionalProperties false on every object schema.
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch x := v.(type) {
		case map[string]any:
			if x["type"] == "object" && x["additionalProperties"] != false {
				t.Errorf("%s: additionalProperties is not false", path)
			}
			for k, c := range x {
				walk(path+"/"+k, c)
			}
		case []any:
			for _, c := range x {
				walk(path+"/[]", c)
			}
		}
	}
	walk("#", s)

	props := obj(t, s, "properties")
	if obj(t, props, "format")["const"] != model.AdvisoryDatasetFormat {
		t.Error("format const")
	}
	rp := obj(t, record, "properties")
	if got := strs(obj(t, rp, "type")["enum"]); !reflect.DeepEqual(got, []string{model.ComponentCore, model.ComponentPlugin, model.ComponentTheme}) {
		t.Errorf("type enum = %v", got)
	}
	if got := strs(obj(t, rp, "severity")["enum"]); !reflect.DeepEqual(got, []string{model.SeverityUnknown, model.SeverityLow, model.SeverityMedium, model.SeverityHigh, model.SeverityCritical}) {
		t.Errorf("severity enum = %v", got)
	}
	limits := []struct {
		m    map[string]any
		key  string
		want int
	}{
		{obj(t, props, "records"), "maxItems", policy.MaxAdvisoryRecords},
		{obj(t, props, "attribution"), "maxLength", MaxAttributionLen},
		{obj(t, props, "source"), "maxLength", MaxSourceLen},
		{obj(t, props, "fetched_at"), "maxLength", MaxTimestampLen},
		{obj(t, props, "feed_updated_at"), "maxLength", MaxTimestampLen},
		{obj(t, rp, "id"), "maxLength", MaxIDLen},
		{obj(t, rp, "slug"), "maxLength", policy.MaxIdentifierLen},
		{obj(t, rp, "title"), "maxLength", policy.MaxTitleLen},
		{obj(t, rp, "cve"), "maxLength", MaxCVELen},
		{obj(t, rp, "cvss"), "maximum", 10},
		{obj(t, rp, "cvss"), "minimum", 0},
		{obj(t, rp, "affected"), "maxItems", MaxRangesPerRecord},
		{obj(t, rp, "affected"), "minItems", 1},
		{obj(t, rp, "fixed_versions"), "maxItems", MaxFixedVersions},
		{obj(t, rp, "reference"), "maxLength", MaxReferenceLen},
		{obj(t, s, "$defs", "version"), "maxLength", policy.MaxVersionLen},
	}
	for _, l := range limits {
		if got := num(t, l.m, l.key); got != l.want {
			t.Errorf("%s = %d, code says %d", l.key, got, l.want)
		}
	}
	then := obj(t, record, "then", "properties", "slug")
	if then["const"] != "wordpress" {
		t.Errorf("core slug const = %v", then["const"])
	}
}

// ecmaToRE2 converts the \uXXXX escapes JSON Schema (ECMA-262) patterns use
// into RE2's \x{XXXX}.
func ecmaToRE2(p string) string {
	return regexp.MustCompile(`\\u([0-9a-fA-F]{4})`).ReplaceAllString(p, `\x{$1}`)
}

func pattern(t *testing.T, m map[string]any) *regexp.Regexp {
	t.Helper()
	p, ok := m["pattern"].(string)
	if !ok {
		t.Fatal("pattern missing")
	}
	return regexp.MustCompile(ecmaToRE2(p))
}

func TestSchemaPatternsAgreeWithCode(t *testing.T) {
	s := loadSchema(t)
	props := obj(t, s, "properties")
	rp := obj(t, s, "$defs", "record", "properties")
	samples := []string{
		"", "1", "1.0", "a", "1.0-beta+build_7~x", "1 0", "-1", ".1", "1.0\n", strings.Repeat("9", 64), strings.Repeat("9", 65),
		"acme-forms", "Acme_Forms.2", ".hidden", "-dash", "_under", "a/b", "a..b", strings.Repeat("s", 200), strings.Repeat("s", 201),
		"wordfence", "Wordfence", "w0rd-fence_x", "1wordfence", strings.Repeat("w", 64), strings.Repeat("w", 65),
		"1.0", "1.12", "1.1234567", "2.0", "1.", "1.x", "10.1",
		"https://example.test", "https://example.test/", "https://example.test/a?b=c#d", "https://", "http://example.test",
		"https://user@example.test/", "https://example.test/@user", "https://exa mple.test", "https://example.test/<script>",
		"https://example.test/\"", "https://example.test/`", "https://example.test/\\", "https://example.test/'", "https://ex\x1b.test",
		"https://" + strings.Repeat("a", 2040), "https://example.test:8443/x", "https://[::1]/x",
		"R1", "848ccbdc-c6f1-480f-a272-cd459e706713", "a b", strings.Repeat("i", 200), strings.Repeat("i", 201), "\u00fc",
		"https://example.test/a{b}", "https://example.test/a^b", "https://-bad.test/", "https://example.test:123456/",
		"CVE-2026-0001", "CVE-2026-123", "cve-2026-0001", "CVE-2026-" + strings.Repeat("1", 23), "CVE-2026-" + strings.Repeat("1", 24),
		"2026-12-15T09:00:00Z", "2026-12-15T09:00:00.5Z", "2026-12-15T09:00:00+02:00", "2026-12-15", "2026-13-15T09:00:00Z",
	}
	checks := []struct {
		name string
		node map[string]any
		code func(string) bool
	}{
		{"version", obj(t, s, "$defs", "version"), ValidVersion},
		{"slug", obj(t, rp, "slug"), ValidIdentifier},
		{"source", obj(t, props, "source"), ValidSource},
		{"format version", obj(t, props, "version"), validFormatVersion},
		{"id", obj(t, rp, "id"), func(s string) bool { return printableASCII(s, MaxIDLen) }},
		{"reference", obj(t, rp, "reference"), func(s string) bool { return s == "" || ValidReference(s) }},
		{"cve", obj(t, rp, "cve"), ValidCVE},
		{"fetched_at", obj(t, props, "fetched_at"), func(s string) bool { return reTimestamp.MatchString(s) }},
	}
	for _, c := range checks {
		re := pattern(t, c.node)
		maxLen := 1 << 30
		if _, ok := c.node["maxLength"]; ok {
			maxLen = num(t, c.node, "maxLength")
		}
		for _, smp := range samples {
			// Samples that matter for length are ASCII, so bytes = characters.
			if got, want := re.MatchString(smp) && len(smp) <= maxLen, c.code(smp); got != want {
				t.Errorf("%s: schema says %v, code says %v for %q", c.name, got, want, smp)
			}
		}
	}
	title := pattern(t, obj(t, rp, "title"))
	for _, raw := range []string{"plain", "a\x1bb", "tab\tx", "bidi\u202ex", "zw\u200bx", "c1\u009bx", "bom\ufeffx", "\u00fcn\u00efcode ok"} {
		if !title.MatchString(SanitizeText(raw)) {
			t.Errorf("sanitized %q = %q fails the schema title pattern", raw, SanitizeText(raw))
		}
	}
}
