package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

type node = map[string]any

func loadSchema(t testing.TB) node {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "schemas", "inventory-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	return parseSchema(t, b)
}

func parseSchema(t testing.TB, b []byte) node {
	t.Helper()
	var s node
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

// resolve follows a local $ref.
func resolve(root, n node) node {
	for {
		ref, ok := n["$ref"].(string)
		if !ok {
			return n
		}
		cur := any(root)
		for _, p := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
			cur = cur.(node)[p]
		}
		n = cur.(node)
	}
}

func typesOf(n node) []string {
	switch v := n["type"].(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, x := range v {
			out = append(out, x.(string))
		}
		return out
	}
	return nil
}

// split returns the non-null branch of a nullable schema and whether null is
// accepted.
func split(root, n node) (node, bool) {
	n = resolve(root, n)
	if alts, ok := n["anyOf"].([]any); ok {
		var inner node
		nullOK := false
		for _, a := range alts {
			an := resolve(root, a.(node))
			if slices.Equal(typesOf(an), []string{"null"}) {
				nullOK = true
			} else {
				inner = an
			}
		}
		return inner, nullOK
	}
	return n, slices.Contains(typesOf(n), "null")
}

func at(root node, path string) node {
	n := root
	for _, p := range strings.Split(path, "/") {
		n = resolve(root, n)
		n = n[p].(node)
	}
	inner, _ := split(root, n)
	return inner
}

func TestSchemaMatchesModelStructure(t *testing.T) {
	root := loadSchema(t)
	if root["$schema"] != "https://json-schema.org/draft/2020-12/schema" || root["$id"] != "https://fleetrune.com/schemas/inventory-v1.json" {
		t.Errorf("wrong $schema or $id")
	}
	var walk func(t reflect.Type, n node, path string)
	walk = func(rt reflect.Type, n node, path string) {
		switch rt.Kind() {
		case reflect.Struct:
			if !slices.Contains(typesOf(n), "object") || n["additionalProperties"] != false {
				t.Errorf("%s: want object with additionalProperties false", path)
				return
			}
			props, _ := n["properties"].(node)
			var req []string
			for _, r := range n["required"].([]any) {
				req = append(req, r.(string))
			}
			var names []string
			// Fields of 1.1 are required by the root's then, not here; see
			// TestSchemaVersionsAndFields.
			var always []string
			here := map[string]bool{}
			for i, name := range fieldOrder(rt) {
				in := rt.Field(i).Tag.Get("within")
				if in != "" && !model.FieldWithin(path, in) {
					continue // the JSON has the field only there
				}
				names = append(names, name)
				here[name] = true
				if rt.Field(i).Tag.Get("since") == "" || in != "" && !isOptional(rt.Field(i)) {
					always = append(always, name)
				}
			}
			if !slices.Equal(req, always) {
				t.Errorf("%s: required = %v, model fields = %v", path, req, always)
			}
			var keys []string
			for k := range props {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			sorted := slices.Clone(names)
			sort.Strings(sorted)
			if !slices.Equal(keys, sorted) {
				t.Errorf("%s: properties = %v, model fields = %v", path, keys, sorted)
			}
			for i := 0; i < rt.NumField(); i++ {
				f := rt.Field(i)
				name := jsonName(f)
				fn, ok := props[name].(node)
				if !ok || !here[name] {
					continue
				}
				fp := joinPath(path, name)
				inner, nullOK := split(root, fn)
				ft := f.Type
				// checks and advisories.undetermined are slices that are
				// always present ([] when empty); every other slice and
				// pointer is nullable.
				wantNull := (ft.Kind() == reflect.Pointer || ft.Kind() == reflect.Slice) &&
					fp != "checks" && (ft.Kind() != reflect.Slice || !strings.HasPrefix(fp, "core_checksums.")) && !strings.HasSuffix(fp, "advisories.undetermined") && fp != "additional_advisories[].undetermined" && !strings.Contains(fp, ".details[].") && fp != "checks[].skipped" &&
					fp != "findings[].other_cves" && fp != "findings[].also_reported"
				wantNull = wantNull && !isOptional(f) && f.Tag.Get("within") == "" || f.Tag.Get("nullable") == "true"
				if nullOK != wantNull {
					t.Errorf("%s: schema nullable=%v, model nullable=%v", fp, nullOK, wantNull)
				}
				if ft.Kind() == reflect.Pointer {
					ft = ft.Elem()
				}
				if fp == "composer_advisories.undetermined[].entry_id" {
					if !slices.Equal(typesOf(fn), []string{"null"}) {
						t.Errorf("%s: must be type null", fp)
					}
					continue
				}
				walk(ft, inner, fp)
			}
		case reflect.Slice:
			if !slices.Contains(typesOf(n), "array") {
				t.Errorf("%s: want array", path)
				return
			}
			if pre, ok := n["prefixItems"].([]any); ok {
				if n["items"] != false {
					t.Errorf("%s: want items false after prefixItems", path)
				}
				for _, p := range pre {
					walk(rt.Elem(), resolve(root, p.(node)), path+"[]")
				}
				return
			}
			walk(rt.Elem(), resolve(root, n["items"].(node)), path+"[]")
		case reflect.String:
			if _, isConst := n["const"]; !isConst && !slices.Contains(typesOf(n), "string") {
				t.Errorf("%s: want string", path)
			}
		case reflect.Int:
			if !slices.Contains(typesOf(n), "integer") {
				t.Errorf("%s: want integer", path)
			}
		case reflect.Float64:
			if !slices.Contains(typesOf(n), "number") {
				t.Errorf("%s: want number", path)
			}
		case reflect.Bool:
			if !slices.Contains(typesOf(n), "boolean") {
				t.Errorf("%s: want boolean", path)
			}
		default:
			t.Errorf("%s: unhandled kind %s", path, rt.Kind())
		}
	}
	walk(reflect.TypeFor[model.Inventory](), root, "")
}

func enumOf(n node) []string {
	var out []string
	for _, v := range n["enum"].([]any) {
		if v != nil {
			out = append(out, v.(string))
		}
	}
	return out
}

func TestSchemaEnumsMatchModel(t *testing.T) {
	root := loadSchema(t)
	blocks := modelConstBlocks(t)
	for path, block := range map[string]string{
		"properties/status":                            "StatusComplete",
		"$defs/wordpress/properties/layout":            "LayoutStandard",
		"$defs/check/properties/id":                    "CheckCore",
		"$defs/check/properties/status":                "CheckOK",
		"$defs/check/properties/reason":                "ReasonNotEnabled",
		"$defs/plugin/properties/kind":                 "PluginStandard",
		"$defs/plugin/properties/origin_hint":          "OriginUnknown",
		"$defs/composerPackage/properties/group":       "ComposerRuntime",
		"$defs/componentRef/properties/component_type": "ComponentCore",
		"$defs/finding/properties/component_type":      "ComponentCore",
		"$defs/finding/properties/severity":            "SeverityUnknown",
		"$defs/finding/properties/confidence":          "ConfidenceSlugAndVersion",
		"$defs/updateAdvice/properties/state":          "AdviceClean",
	} {
		got := enumOf(at(root, path))
		if !slices.Equal(got, blocks[block]) {
			t.Errorf("%s: schema enum %v, model %s block %v", path, got, block, blocks[block])
		}
	}
	if got := enumOf(at(root, "properties/schema_version")); !slices.Equal(got, model.SchemaVersions) {
		t.Errorf("schema_version enum %v differs from the versions in internal/model", got)
	}
}

func num(n node, k string) int {
	v, ok := n[k].(json.Number)
	if !ok {
		return -1
	}
	i, _ := v.Int64()
	return int(i)
}

func TestSchemaPatternsAndLimitsMatchCode(t *testing.T) {
	root := loadSchema(t)
	for path, want := range map[string]string{
		"$defs/identifier":                           patternIdentifier,
		"$defs/before12":                             patternBefore12,
		"$defs/excludedPath":                         policy.ExcludedPathPattern,
		"$defs/coreChecksums/properties/path_set":    patternPathSet,
		"$defs/corePath":                             policy.CorePathPattern,
		"$defs/coreChecksums/properties/version":     policy.CoreReleasePattern,
		"$defs/path":                                 patternPath,
		"$defs/version":                              patternVersion,
		"$defs/timestamp":                            patternTimestamp,
		"properties/client":                          patternIdentifier,
		"properties/scanner_version":                 patternScannerVersion,
		"properties/matched_by":                      patternScannerVersion,
		"$defs/wordpress/properties/version":         patternVersion,
		"$defs/plugin/properties/version":            patternVersion,
		"$defs/plugin/properties/requires_php":       patternVersion,
		"$defs/plugin/properties/requires_wordpress": patternVersion,
		"$defs/theme/properties/version":             patternVersion,
		"$defs/theme/properties/parent":              patternPath,
		"$defs/theme/properties/requires_php":        patternVersion,
		"$defs/theme/properties/requires_wordpress":  patternVersion,
		"$defs/composerPackage/properties/name":      patternComposerName,
		"$defs/composerPackage/properties/version":   patternComposerVersion,
		"$defs/componentRef/properties/entry_id":     patternPath,
		"$defs/finding/properties/entry_id":          patternPath,
		"$defs/finding/properties/advisory_id":       patternAdvisoryID,
		"$defs/finding/properties/cve":               patternCVE,
		"$defs/finding/properties/fixed_version":     patternVersion,
		"$defs/updateAdvice/properties/version":      patternVersion,
		"$defs/updateAdvice/properties/instead_of":   patternVersion,
		"$defs/finding/properties/installed_version": patternComposerVersion,
		"$defs/finding/properties/other_cves/items":  patternCVE,
		"$defs/finding/properties/reference":         patternReference,
		"$defs/acceptance/properties/expires":        patternDate,
	} {
		if got := at(root, path)["pattern"]; got != want {
			t.Errorf("%s: schema pattern %q, code %q", path, got, want)
		}
	}
	for path, want := range map[string]int{
		"$defs/identifier/maxLength":                                 policy.MaxIdentifierLen,
		"$defs/path/maxLength":                                       policy.MaxIdentifierLen,
		"$defs/version/maxLength":                                    policy.MaxVersionLen,
		"properties/scanner_version/maxLength":                       policy.MaxVersionLen,
		"properties/matched_by/maxLength":                            policy.MaxVersionLen,
		"properties/client/maxLength":                                policy.MaxLabelLen,
		"properties/label/maxLength":                                 policy.MaxLabelLen,
		"$defs/plugin/properties/version/maxLength":                  policy.MaxVersionLen,
		"$defs/theme/properties/parent/maxLength":                    policy.MaxIdentifierLen,
		"$defs/composerPackage/properties/name/maxLength":            policy.MaxIdentifierLen,
		"$defs/composerPackage/properties/version/maxLength":         policy.MaxVersionLen,
		"$defs/finding/properties/title/maxLength":                   policy.MaxTitleLen,
		"$defs/finding/properties/advisory_id/maxLength":             maxAdvisoryIDLen,
		"$defs/finding/properties/cve/maxLength":                     maxCVELen,
		"$defs/finding/properties/reference/maxLength":               maxReferenceLen,
		"$defs/finding/properties/cvss/maximum":                      10,
		"$defs/finding/properties/other_cves/maxItems":               policy.MaxOtherCVEs,
		"$defs/finding/properties/other_cves/items/maxLength":        maxCVELen,
		"$defs/finding/properties/also_reported/maxItems":            policy.MaxOtherReports,
		"$defs/acceptance/properties/reason/maxLength":               policy.MaxReasonLen,
		"properties/additional_advisories/maxItems":                  policy.MaxWordPressDatasets - 1,
		"$defs/advisories/properties/attribution/maxLength":          maxAttributionLen,
		"$defs/directoryCoverage/properties/records/maximum":         policy.MaxReleaseEntries,
		"$defs/directoryCoverage/properties/results/maximum":         policy.MaxReleaseEntries,
		"$defs/advisories/properties/records/maximum":                policy.MaxAdvisoryRecords,
		"$defs/advisories/properties/undetermined/maxItems":          maxUndetermined,
		"properties/plugins/maxItems":                                policy.MaxComponents,
		"properties/themes/maxItems":                                 policy.MaxComponents,
		"properties/composer/maxItems":                               policy.MaxComponents,
		"properties/findings/maxItems":                               policy.MaxFindings,
		"properties/checks/maxItems":                                 numChecks + 1,
		"$defs/excludedPath/maxLength":                               policy.MaxIdentifierLen,
		"$defs/coreChecksums/properties/not_compared/maximum":        policy.MaxChecksumEntries,
		"$defs/coreChecksums/properties/too_large/maximum":           policy.MaxChecksumEntries,
		"$defs/coreChecksums/properties/not_read/maximum":            policy.MaxChecksumEntries,
		"$defs/coreChecksums/properties/not_read_paths/maxItems":     policy.MaxChecksumEntries,
		"$defs/coreChecksums/properties/too_large_paths/maxItems":    policy.MaxChecksumEntries,
		"$defs/coreChecksums/properties/not_compared_paths/maxItems": policy.MaxChecksumEntries,
		"$defs/corePath/maxLength":                                   policy.MaxIdentifierLen,
		"$defs/coreChecksums/properties/version/maxLength":           policy.MaxVersionLen,
		"$defs/coreChecksums/properties/files/maximum":               policy.MaxChecksumEntries,
		"$defs/coreChecksums/properties/compared/maximum":            policy.MaxChecksumEntries,
		"$defs/coreChecksums/properties/missing/maximum":             policy.MaxChecksumEntries,
		"$defs/coreChecksums/properties/different/maximum":           policy.MaxChecksumEntries,
		"$defs/coreChecksums/properties/missing_paths/maxItems":      policy.MaxChecksumEntries,
		"$defs/coreChecksums/properties/different_paths/maxItems":    policy.MaxChecksumEntries,
		"properties/checks/minItems":                                 numChecks,
		"$defs/check/properties/skipped/maxItems":                    len(model.SkippedReasons),
	} {
		i := strings.LastIndex(path, "/")
		if got := num(at(root, path[:i]), path[i+1:]); got != want {
			t.Errorf("%s = %d, code %d", path, got, want)
		}
	}
}

// ecmaToRE2 converts the \uXXXX escapes of a schema pattern to RE2 syntax.
func ecmaToRE2(p string) string {
	return regexp.MustCompile(`\\u([0-9a-fA-F]{4})`).ReplaceAllString(p, `\x{$1}`)
}

func TestSchemaLabelPatternMatchesCode(t *testing.T) {
	root := loadSchema(t)
	if at(root, "$defs/acceptance/properties/reason")["pattern"] != at(root, "properties/label")["pattern"] {
		t.Error("a reason and a label allow different characters")
	}
	re := regexp.MustCompile(ecmaToRE2(at(root, "properties/label")["pattern"].(string)))
	for r := rune(0); r <= utf8.MaxRune; r++ {
		if r >= 0xd800 && r <= 0xdfff {
			continue
		}
		s := "a" + string(r)
		if re.MatchString(s) != validLabel(s) {
			t.Fatalf("label rune %U: schema %v, code %v", r, re.MatchString(s), validLabel(s))
		}
	}
}

// schemaCheck is a small validator for the JSON Schema keywords the
// inventory schema uses. It lets the tests prove that what the scanner emits
// is accepted by the published schema, without a third-party dependency.
func schemaCheck(root, n node, v any, path string) error {
	if _, ok := n["$ref"]; ok && len(n) > 1 {
		// Keywords next to $ref apply as well as the referenced schema.
		rest := maps.Clone(n)
		delete(rest, "$ref")
		if err := schemaCheck(root, rest, v, path); err != nil {
			return err
		}
	}
	n = resolve(root, n)
	if all, ok := n["allOf"].([]any); ok {
		for _, a := range all {
			if err := schemaCheck(root, a.(node), v, path); err != nil {
				return err
			}
		}
	}
	if disallowed, ok := n["not"].(node); ok && schemaCheck(root, disallowed, v, path) == nil {
		return fmt.Errorf("%s: excluded value", path)
	}
	if cond, ok := n["if"].(node); ok {
		branch := "then"
		if schemaCheck(root, cond, v, path) != nil {
			branch = "else"
		}
		if b, ok := n[branch].(node); ok {
			if err := schemaCheck(root, b, v, path); err != nil {
				return err
			}
		}
	}
	if alts, ok := n["anyOf"].([]any); ok {
		for _, a := range alts {
			if schemaCheck(root, a.(node), v, path) == nil {
				return nil
			}
		}
		return fmt.Errorf("%s: no anyOf branch matches", path)
	}
	if c, ok := n["const"]; ok && c != v {
		return fmt.Errorf("%s: const", path)
	}
	if e, ok := n["enum"].([]any); ok && !slices.Contains(e, v) {
		return fmt.Errorf("%s: enum", path)
	}
	if ts := typesOf(n); ts != nil {
		var got string
		switch x := v.(type) {
		case nil:
			got = "null"
		case string:
			got = "string"
		case bool:
			got = "boolean"
		case json.Number:
			got = "number"
			if _, err := x.Int64(); err == nil {
				got = "integer"
			}
		case []any:
			got = "array"
		case node:
			got = "object"
		}
		if !slices.Contains(ts, got) && !(got == "integer" && slices.Contains(ts, "number")) {
			return fmt.Errorf("%s: type %s not in %v", path, got, ts)
		}
	}
	switch x := v.(type) {
	case json.Number:
		f, _ := x.Float64()
		if mn, ok := n["minimum"].(json.Number); ok {
			if m, _ := mn.Float64(); f < m {
				return fmt.Errorf("%s: minimum", path)
			}
		}
		if mx, ok := n["maximum"].(json.Number); ok {
			if m, _ := mx.Float64(); f > m {
				return fmt.Errorf("%s: maximum", path)
			}
		}
	case []any:
		if sub, ok := n["contains"].(node); ok && !slices.ContainsFunc(x, func(item any) bool {
			return schemaCheck(root, sub, item, path) == nil
		}) {
			return fmt.Errorf("%s: contains", path)
		}
		if n["uniqueItems"] == true {
			seen := map[string]bool{}
			for _, item := range x {
				b, _ := json.Marshal(item)
				if seen[string(b)] {
					return fmt.Errorf("%s: uniqueItems", path)
				}
				seen[string(b)] = true
			}
		}
		if m := num(n, "maxItems"); m >= 0 && len(x) > m {
			return fmt.Errorf("%s: maxItems", path)
		}
		if m := num(n, "minItems"); m >= 0 && len(x) < m {
			return fmt.Errorf("%s: minItems", path)
		}
		if pre, ok := n["prefixItems"].([]any); ok {
			for i := 0; i < len(pre) && i < len(x); i++ {
				if err := schemaCheck(root, pre[i].(node), x[i], fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
			}
		}
		if items, ok := n["items"].(node); ok {
			// As in draft 2020-12, items covers only what follows prefixItems.
			pre, _ := n["prefixItems"].([]any)
			for i := len(pre); i < len(x); i++ {
				if err := schemaCheck(root, items, x[i], fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
			}
		}
	case node:
		props, _ := n["properties"].(node)
		if n["additionalProperties"] == false {
			for k := range x {
				if _, ok := props[k]; !ok {
					return fmt.Errorf("%s: additional property", path)
				}
			}
		}
		if req, ok := n["required"].([]any); ok {
			for _, r := range req {
				if _, ok := x[r.(string)]; !ok {
					return fmt.Errorf("%s: missing %s", path, r)
				}
			}
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if props[k] == false {
				return fmt.Errorf("%s: %s is not allowed here", path, k)
			}
			if pn, ok := props[k].(node); ok {
				if err := schemaCheck(root, pn, x[k], joinPath(path, k)); err != nil {
					return err
				}
			}
		}
	}
	if s, ok := v.(string); ok {
		l := utf8.RuneCountInString(s)
		if m := num(n, "minLength"); m >= 0 && l < m {
			return fmt.Errorf("%s: minLength", path)
		}
		if m := num(n, "maxLength"); m >= 0 && l > m {
			return fmt.Errorf("%s: maxLength", path)
		}
		if p, ok := n["pattern"].(string); ok && !regexp.MustCompile(ecmaToRE2(p)).MatchString(s) {
			return fmt.Errorf("%s: pattern", path)
		}
	}
	return nil
}

func schemaValidate(t testing.TB, root node, doc []byte) error {
	t.Helper()
	var v any
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return schemaCheck(root, root, v, "")
}

func TestGoldenJSONValidatesAgainstSchema(t *testing.T) {
	root := loadSchema(t)
	for _, c := range cases {
		if err := schemaValidate(t, root, render(t, c.inv(), FormatJSON, Options{})); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// TestSchemaRejectsWhatValidateRejects marshals each invalid mutation from
// TestValidate (bypassing Validate) and checks that the schema rejects it
// too, except for the documented code-only rules.
func TestSchemaRejectsWhatValidateRejects(t *testing.T) {
	root := loadSchema(t)
	codeOnly := map[string]bool{
		"collected_at calendar": true, "status inconsistent": true,
		"too many components": true, "findings without advisories": true, "advisories without findings": true,
		"undetermined core slug": true, "undetermined theme entry": true, "check duplicate": true,
		"check stale non-advisory": true, "check ok with reason": true, "check partial without reason": true,
		"label invalid utf8": true, "attribution utf8": true,
		"check skipped duplicate": true, "finding orphan": true, "finding version mismatch": true, "undetermined orphan": true,
	}
	for _, tc := range validateCases() {
		if codeOnly[tc.name] {
			continue
		}
		inv := completeWithFindings()
		tc.m(inv)
		var doc any = inv
		if !inv.Extended() && inv.SchemaVersion == model.SchemaVersion {
			doc = asV10(inv) // as MarshalJSON writes it
		}
		b, err := json.Marshal(doc)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if schemaValidate(t, root, b) == nil {
			t.Errorf("%s: schema accepts what Validate rejects", tc.name)
		}
	}
}

// marshalCase writes an inventory of a test case. One of 1.1 is written as the
// scanner writes it, without the field of 1.2; any other one with every field,
// because some cases are about a field in the wrong version.
func marshalCase(inv *model.Inventory) ([]byte, error) {
	if inv.SchemaVersion == model.SchemaVersionExtended {
		return json.Marshal(asV11(inv))
	}
	return json.Marshal(inv)
}

// TestSchemaRejectsBadAcceptance does the same for the fields of schema 1.1.
func TestSchemaRejectsBadAcceptance(t *testing.T) {
	root := loadSchema(t)
	for _, tc := range acceptanceCases() {
		inv := withAcceptances()
		tc.m(inv)
		b, err := marshalCase(inv)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := schemaValidate(t, root, b) != nil; got == tc.codeOnly {
			t.Errorf("%s: rejected by the schema = %v, code-only rule = %v", tc.name, got, tc.codeOnly)
		}
	}
}

func TestSchemaVersionDescription(t *testing.T) {
	want, _ := at(loadSchema(t), "properties/schema_version")["description"].(string)
	if want == "" || !strings.HasPrefix(model.Fields[0].Meaning, want) {
		t.Errorf("--list-data-fields: schema_version must start with the schema description %q", want)
	}
}

// TestSchemaVersionsAndFields: the published schema requires the 1.1 fields
// in a 1.1 inventory and refuses them in a 1.0 one, like Decode; and the
// saved 1.0 schema accepts what a scan without --accepted writes.
func TestSchemaVersionsAndFields(t *testing.T) {
	root := loadSchema(t)
	v10 := string(render(t, completeWithFindings(), FormatJSON, Options{}))
	v11 := string(render(t, withAcceptances(), FormatJSON, Options{}))
	for name, tc := range map[string]struct {
		doc string
		ok  bool
	}{
		"1.0":                         {v10, true},
		"1.1":                         {v11, true},
		"1.1 fields in a 1.0 file":    {strings.Replace(v11, `"schema_version": "1.1"`, `"schema_version": "1.0"`, 1), false},
		"1.1 file without its fields": {strings.Replace(v10, `"schema_version": "1.0"`, `"schema_version": "1.1"`, 1), false},
		"1.2":                         {strings.Replace(v11, `"schema_version": "1.1"`, `"schema_version": "1.2"`, 1), false},
		"escaped 1.1":                 {strings.Replace(v11, `"schema_version": "1.1"`, `"schema_version": "1\u002e1"`, 1), false},
	} {
		if _, err := Decode(strings.NewReader(tc.doc)); (err == nil) != tc.ok {
			t.Errorf("%s: Decode: %v", name, err)
		}
		if name == "escaped 1.1" {
			continue // the schema sees the decoded string
		}
		if err := schemaValidate(t, root, []byte(tc.doc)); (err == nil) != tc.ok {
			t.Errorf("%s: schema: %v", name, err)
		}
	}

	b, err := os.ReadFile(filepath.Join("..", "..", "schemas", "inventory-v1.0.json"))
	if err != nil {
		t.Fatal(err)
	}
	old := parseSchema(t, b)
	for _, c := range cases {
		inv := c.inv()
		err := schemaValidate(t, old, render(t, inv, FormatJSON, Options{}))
		if (err == nil) == inv.Extended() {
			t.Errorf("%s: schema 1.0: %v", c.name, err)
		}
	}
}

func TestDirectoryReasonSchema(t *testing.T) {
	root := loadSchema(t)
	for _, tc := range []struct {
		layout, dir string
		valid       bool
	}{
		{model.LayoutStandard, "wp-content/themes", true},
		{model.LayoutBedrock, "web/app/themes", true},
		{model.LayoutCustom, "themes", true},
		{model.LayoutStandard, "wp-content/plugins", false},
		{model.LayoutStandard, "web/app/themes", false},
		{model.LayoutStandard, "", false},
		{model.LayoutCustom, "private/themes", false},
		{model.LayoutCustom, "../themes", false},
	} {
		inv := baseInventory()
		inv.ScannerVersion = "0.3.1-dev"
		inv.Extend12()
		inv.Status, inv.Themes, inv.WordPress.Layout = model.StatusPartial, nil, tc.layout
		c := &inv.Checks[2]
		c.Status, c.Reason, c.ReasonDetail = model.CheckFailed, ptr(model.ReasonUnreadable), ptr(tc.dir)
		data, err := json.Marshal(inv)
		if err != nil {
			t.Fatal(err)
		}
		if err := Validate(inv); (err == nil) != tc.valid {
			t.Errorf("%s %q: Validate: %v", tc.layout, tc.dir, err)
		}
		if err := schemaValidate(t, root, data); (err == nil) != tc.valid {
			t.Errorf("%s %q: schema: %v", tc.layout, tc.dir, err)
		}
	}
}

func TestClientSchema(t *testing.T) {
	root := loadSchema(t)
	inv := baseInventory()
	inv.ScannerVersion = "0.4.0-dev"
	for _, version := range []string{"1.0", "1.1", "1.2", "1.3"} {
		switch version {
		case "1.1":
			inv.Extend()
		case "1.2":
			inv.Extend12()
		case "1.3":
			inv.Extend13()
		}
		inv.Client = "North_2-a.b"
		if err := Validate(inv); (err == nil) != (version == "1.3") {
			t.Errorf("Validate %s: %v", version, err)
		}
		inv.Client = ""
		doc := string(render(t, inv, FormatJSON, Options{}))
		for _, value := range []string{`"North_2-a.b"`, `""`, "null", `"../x"`, `"x\n"`, `"a b"`, `"` + strings.Repeat("x", 101) + `"`} {
			data := strings.Replace(doc, "{", `{"client":`+value+",", 1)
			ok := version == "1.3" && value == `"North_2-a.b"`
			if _, err := Decode(strings.NewReader(data)); (err == nil) != ok {
				t.Errorf("Decode %s %s: %v", version, value, err)
			}
			if err := schemaValidate(t, root, []byte(data)); (err == nil) != ok {
				t.Errorf("schema %s %s: %v", version, value, err)
			}
		}
	}
}

func TestActivationSchema(t *testing.T) {
	root := loadSchema(t)
	for _, v := range []string{"1.0", "1.1", "1.2", "1.3", "1.4"} {
		for _, tc := range []struct {
			kind   string
			active bool
		}{{"standard", false}, {"must_use", true}, {"must_use", false}, {"theme", false}, {"theme", true}} {
			inv := baseInventory()
			inv.ScannerVersion = "0.4.0-dev"
			if v == "1.1" {
				inv.Extend()
			}
			if v == "1.2" {
				inv.Extend12()
			} else if v == "1.3" {
				inv.Extend13()
			} else if v == "1.4" {
				inv.Extend14()
			}
			if tc.kind == "theme" {
				inv.Themes = []model.Theme{theme("example", "1")}
				inv.Themes[0].Active = &tc.active
			} else {
				inv.Plugins = []model.Plugin{plugin("example", "1")}
				inv.Plugins[0].Kind, inv.Plugins[0].Active = tc.kind, &tc.active
			}
			valid := (v == "1.3" || v == "1.4") && (tc.kind != "must_use" || tc.active)
			if err := Validate(inv); (err == nil) != valid {
				t.Errorf("%s %+v Validate: %v", v, tc, err)
			}
			data, err := MarshalJSON(inv)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Decode(bytes.NewReader(data)); (err == nil) != valid {
				t.Errorf("%s %+v Decode: %v", v, tc, err)
			}
			if err := schemaValidate(t, root, data); (err == nil) != valid {
				t.Errorf("%s %+v schema: %v", v, tc, err)
			}
		}
	}
}

func TestInventory14Schema(t *testing.T) {
	root := loadSchema(t)
	base := string(render(t, advisedSite(), FormatJSON, Options{}))
	base = strings.Replace(base, `"schema_version": "1.2"`, `"schema_version": "1.4"`, 1)
	list := `{"file":"list.json","exported_at":"2026-12-01T10:00:00Z","unmatched":1,"warning":"unmatched","stale":true}`
	for _, tc := range []struct{ from, to string }{
		{"", ""},
		{"list.json", "../list"},
		{"list.json", `a\\b`},
		{"2026-12-01T10:00:00Z", "x"},
		{`"unmatched":1`, `"unmatched":5001`},
		{`"unmatched":1`, `"unmatched":-1`},
		{`"unmatched":1`, `"unmatched":0`},
		{`"warning":"unmatched"`, `"warning":null`},
		{`"warning":"unmatched"`, `"warning":"free text"`},
		{list, "null"},
	} {
		doc := strings.Replace(base, "{", `{"wp_cli":`+strings.Replace(list, tc.from, tc.to, 1)+",", 1)
		valid := tc.from == ""
		if _, err := Decode(strings.NewReader(doc)); (err == nil) != valid {
			t.Errorf("Decode %s: %v", tc.to, err)
		}
		if err := schemaValidate(t, root, []byte(doc)); (err == nil) != valid {
			t.Errorf("schema %s: %v", tc.to, err)
		}
	}
}

func TestComponentAndReviewSchema(t *testing.T) {
	root := loadSchema(t)
	component := emptySite()
	component.ScannerVersion = "0.5.0-dev"
	component.WordPress = model.WordPress{Layout: model.LayoutCustom, Component: true, SlugSource: model.SlugHeader}
	component.Plugins = nil
	component.Themes = []model.Theme{theme("sample", "1.2")}
	component.Checks = checks(model.CheckCore, "skipped:not_enabled", model.CheckPlugins, "skipped:not_enabled", model.CheckThemes, "ok", model.CheckComposer, "skipped:optional_not_found", model.CheckAdvisories, "ok")
	component.Extend12()
	component.SchemaVersion = "1.4"
	review := composerSite()
	review.ScannerVersion = "0.5.0-dev"
	review.Extend12()
	review.SchemaVersion = "1.4"
	r := &review.ComposerAdvisories.Undetermined[0]
	r.CheckedByHand = true
	r.Details = []model.UncheckedAdvisory{{AdvisoryID: "test", Severity: "high", Affected: []model.AffectedRange{}, AffectedVersions: []string{"1.0"}, FixedVersions: []string{}}}
	for _, inv := range []*model.Inventory{component, review} {
		doc := string(render(t, inv, FormatJSON, Options{}))
		field := "component"
		if inv == review {
			field = "checked_by_hand"
		}
		for name, doc := range map[string]string{
			"valid":   doc,
			"earlier": strings.Replace(doc, `"schema_version": "1.4"`, `"schema_version": "1.3"`, 1),
			"false":   strings.Replace(doc, `"`+field+`": true`, `"`+field+`": false`, 1),
		} {
			_, err := Decode(strings.NewReader(doc))
			schemaErr := schemaValidate(t, root, []byte(doc))
			if (err == nil) != (name == "valid") || (schemaErr == nil) != (name == "valid") {
				t.Errorf("%s %s: Decode %v, schema %v", field, name, err, schemaErr)
			}
		}
	}
	doc := string(render(t, review, FormatJSON, Options{}))
	const mark = `"checked_by_hand": true`
	for field, valid := range map[string]bool{
		mark + `, "until": "2027-01-01"`: true,
		mark + `, "until": "tomorrow"`:   false,
		`"until": "2027-01-01"`:          false,
	} {
		data := strings.Replace(doc, mark, field, 1)
		_, err := Decode(strings.NewReader(data))
		schemaErr := schemaValidate(t, root, []byte(data))
		if (err == nil) != valid || (schemaErr == nil) != valid {
			t.Errorf("%s: Decode %v, schema %v", field, err, schemaErr)
		}
	}
	component.WordPress.SlugSource = model.SlugFolder
	for _, valid := range []bool{false, true} {
		if valid {
			component.Status = model.StatusPartial
			component.Checks[2].Status, component.Checks[2].Reason = model.CheckPartial, ptr("slug_guess")
		}
		data, err := json.Marshal(component)
		if err != nil || (Validate(component) == nil) != valid || (schemaValidate(t, root, data) == nil) != valid {
			t.Errorf("folder slug: expected valid %v", valid)
		}
	}
	component.WordPress.Version = ptr("6.0")
	r.InstalledVersion = ptr("1.0")
	review.Composer[0].Version = "1.0"
	for _, inv := range []*model.Inventory{component, review} {
		b, err := json.Marshal(inv)
		if err != nil || Validate(inv) == nil || schemaValidate(t, root, b) == nil {
			t.Errorf("accepted inconsistent 1.4 data: %v", err)
		}
	}
}
