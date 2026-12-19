package brief

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/fleetrune/fleetrune/internal/fleet"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/schemas"
)

type node = map[string]any

func load(t *testing.T, data []byte) node {
	t.Helper()
	var n node
	if err := json.Unmarshal(data, &n); err != nil {
		t.Fatal(err)
	}
	return n
}

// deref returns the schema that n refers to, or n.
func deref(root, n node) node {
	if r, ok := n["$ref"].(string); ok {
		return root["$defs"].(node)[strings.TrimPrefix(r, "#/$defs/")].(node)
	}
	return n
}

// sameShape compares a schema with the Go type that it describes.
func sameShape(t *testing.T, root, n node, typ reflect.Type, path string) {
	t.Helper()
	n = deref(root, n)
	nullable := false
	if typ.Kind() == reflect.Pointer {
		nullable, typ = true, typ.Elem()
	}
	want := map[reflect.Kind]string{reflect.Struct: "object", reflect.Slice: "array", reflect.String: "string", reflect.Int: "integer", reflect.Float64: "number", reflect.Bool: "boolean"}[typ.Kind()]
	switch got := n["type"].(type) {
	case nil:
		if n["const"] == nil {
			t.Errorf("%s: no type", path)
		}
	case string:
		if nullable || got != want {
			t.Errorf("%s: type %v, the code has %s, null %v", path, got, want, nullable)
		}
	case []any:
		if !nullable || !reflect.DeepEqual(got, []any{want, "null"}) {
			t.Errorf("%s: type %v, the code has %s, null %v", path, got, want, nullable)
		}
	}
	switch typ.Kind() {
	case reflect.Slice:
		sameShape(t, root, n["items"].(node), typ.Elem(), path+"[]")
	case reflect.Struct:
		props := n["properties"].(node)
		var required []any
		if n["additionalProperties"] != false {
			t.Errorf("%s: additional properties are allowed", path)
		}
		for i := range typ.NumField() {
			f := typ.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if f.Tag.Get("optional") != "true" {
				required = append(required, name)
			}
			p, ok := props[name].(node)
			if !ok {
				t.Errorf("%s.%s is not in the schema", path, name)
				continue
			}
			if p["description"] == nil && p["const"] == nil {
				t.Errorf("%s.%s has no description", path, name)
			}
			sameShape(t, root, p, f.Type, path+"."+name)
		}
		if len(props) != typ.NumField() {
			t.Errorf("%s: %d properties, the code has %d", path, len(props), typ.NumField())
		}
		if !reflect.DeepEqual(n["required"], required) {
			t.Errorf("%s: required %v, the code has %v", path, n["required"], required)
		}
	}
}

func TestSchemasMatchTheCode(t *testing.T) {
	b, a := load(t, schemas.Brief), load(t, schemas.Answer)
	sameShape(t, b, b, reflect.TypeFor[Brief](), "brief")
	sameShape(t, a, a, reflect.TypeFor[Answer](), "answer")

	at := func(root node, path ...string) node {
		for _, p := range path {
			if p != "$defs" {
				root = deref(root, root)
			}
			root = root[p].(node)
		}
		return root
	}
	prop := func(root node, def, name string) node { return at(root, "$defs", def, "properties", name) }
	for name, tc := range map[string][2]any{
		"brief format":  {at(b, "properties", "format")["const"], Format},
		"answer format": {at(a, "properties", "format")["const"], AnswerFormat}, "answer version": {at(a, "properties", "version")["const"], AnswerVersion},
		"summary": {at(a, "properties", "summary")["maxLength"], float64(maxSummary)}, "batches": {at(a, "properties", "batches")["maxItems"], float64(maxBatches)},
		"title": {prop(a, "batch", "title")["maxLength"], float64(maxTitle)}, "text": {prop(a, "batch", "text")["maxLength"], float64(maxText)},
		"site":        {prop(b, "site", "id")["pattern"], reSiteID.String()},
		"finding":     {prop(b, "finding", "id")["pattern"], reFindingID.String()},
		"cve":         {prop(b, "finding", "cve")["pattern"], reCVE.String()},
		"answer site": {at(prop(a, "batch", "sites"), "items")["pattern"], reSiteID.String()},
	} {
		if tc[0] != tc[1] {
			t.Errorf("%s: schema %v, code %v", name, tc[0], tc[1])
		}
	}
	if got := at(b, "properties", "version")["enum"]; !reflect.DeepEqual(got, []any{"1.0", "1.1"}) {
		t.Errorf("brief versions: %v", got)
	}
	var ids []string
	for _, w := range warnings {
		ids = append(ids, w.id)
	}
	for name, tc := range map[string]struct {
		n    node
		want []string
	}{
		"warnings": {prop(b, "warning", "id"), ids}, "actions": {prop(a, "batch", "action"), actions}, "severities": {prop(b, "finding", "severity"), severities},
		"types": {prop(b, "finding", "component_type"), append(slices.Clone(componentTypes), "other")}, "checks": {prop(b, "incomplete_check", "check"), append(slices.Clone(checkIDs), "other")},
		"statuses":     {prop(b, "incomplete_check", "status"), append(slices.Clone(checkStatuses), "other")},
		"checked":      {prop(b, "site", "checked"), []string{CheckedYes, CheckedPartly, CheckedNo}},
		"exploited":    {prop(b, "finding", "exploited"), []string{ExploitedYes, ExploitedNotListed, ExploitedUnknown}},
		"min_severity": {at(b, "properties", "min_severity"), []string{"unknown", "low", "medium", "high", "critical", fleet.MinExploited}},
		"covers":       {prop(b, "data", "covers"), []string{model.CoversWordPress, model.CoversComposer, coversExploited}},
	} {
		var got []string
		for _, e := range tc.n["enum"].([]any) {
			got = append(got, e.(string))
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: schema %v, code %v", name, got, tc.want)
		}
	}
}

// valid checks v against the keywords that the two schemas use.
func valid(root, n node, v any, path string) error {
	n = deref(root, n)
	if c, ok := n["const"]; ok && c != v {
		return fmt.Errorf("%s: const", path)
	}
	if e, ok := n["enum"].([]any); ok && !slices.Contains(e, v) {
		return fmt.Errorf("%s: enum %v", path, v)
	}
	is := func(typ string) bool {
		switch x := v.(type) {
		case nil:
			return typ == "null"
		case string:
			return typ == "string"
		case bool:
			return typ == "boolean"
		case float64:
			return typ == "number" || typ == "integer" && x == float64(int(x))
		case []any:
			return typ == "array"
		}
		return typ == "object"
	}
	switch typ := n["type"].(type) {
	case string:
		if !is(typ) {
			return fmt.Errorf("%s: not %s", path, typ)
		}
	case []any:
		if !slices.ContainsFunc(typ, func(x any) bool { return is(x.(string)) }) {
			return fmt.Errorf("%s: not %v", path, typ)
		}
	}
	limit := func(key string, n node) (float64, bool) { f, ok := n[key].(float64); return f, ok }
	switch x := v.(type) {
	case float64:
		if m, ok := limit("minimum", n); ok && x < m {
			return fmt.Errorf("%s: minimum", path)
		}
		if m, ok := limit("maximum", n); ok && x > m {
			return fmt.Errorf("%s: maximum", path)
		}
	case string:
		l := float64(utf8.RuneCountInString(x))
		if m, ok := limit("minLength", n); ok && l < m {
			return fmt.Errorf("%s: minLength", path)
		}
		if m, ok := limit("maxLength", n); ok && l > m {
			return fmt.Errorf("%s: maxLength", path)
		}
		if p, ok := n["pattern"].(string); ok && !regexp.MustCompile(p).MatchString(x) {
			return fmt.Errorf("%s: pattern: %q", path, x)
		}
	case []any:
		if m, ok := limit("minItems", n); ok && float64(len(x)) < m {
			return fmt.Errorf("%s: minItems", path)
		}
		for i, e := range x {
			if err := valid(root, n["items"].(node), e, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	case node:
		props := n["properties"].(node)
		for k, e := range x {
			if props[k] == nil {
				return fmt.Errorf("%s: unknown %s", path, k)
			}
			if err := valid(root, props[k].(node), e, path+"."+k); err != nil {
				return err
			}
		}
		for _, r := range n["required"].([]any) {
			if _, ok := x[r.(string)]; !ok {
				return fmt.Errorf("%s: no %s", path, r)
			}
		}
	}
	return nil
}

func TestOutputFitsTheSchemas(t *testing.T) {
	bs, as := load(t, schemas.Brief), load(t, schemas.Answer)
	accepted := finding("seo", "4.0", "a-3", "low", "4.1", func(f *model.Finding) {
		f.Accepted = &model.Acceptance{Reason: "x", Expires: "2027-01-01"}
		f.OtherCVEs = []string{"CVE-2026-9999"}
	})
	split := build(site("one", finding("forms", "1.2", "a-1", "high", "1.3")), site("two", finding("forms", "v1.2", "a-1", "high", "1.3")))
	for i, b := range []*Brief{build(testFleet(t)...), small(), build(site("one", accepted)), build(), build(synthetic(120)...), split} {
		js, err := b.JSON()
		if err != nil {
			t.Fatal(err)
		}
		if err := valid(bs, bs, map[string]any(load(t, js)), "brief"); err != nil {
			t.Errorf("%d: %v", i, err)
		}
		js, _ = json.Marshal(answerTo(b))
		if err := valid(as, as, map[string]any(load(t, js)), "answer"); err != nil {
			t.Errorf("%d: %v", i, err)
		}
		if err := valid(as, as, map[string]any(load(t, bytes.Replace(js, []byte(`"summary":"`), []byte(`"x":1,"summary":"`), 1))), "answer"); err == nil {
			t.Error("the validator of this test accepts anything")
		}
	}
}

func TestReleasedBriefSchema(t *testing.T) {
	data, err := os.ReadFile("../../schemas/brief-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	const want = "28a4855cf24e3d5af756381099455ec6213ecf0820c00119b2e6c728b76c8eb8"
	if got := fmt.Sprintf("%x", sha256.Sum256(data)); got != want {
		t.Errorf("schemas/brief-v1.json differs from v0.3.1: SHA-256 = %s, want %s", got, want)
	}
	old := load(t, data)
	id := load(t, schemas.Brief)["$id"]
	if id != "https://fleetrune.com/schemas/brief-v1.1.json" {
		t.Errorf("brief 1.1 schema ID = %v", id)
	}
	if old["$id"] == id {
		t.Error("new brief schema reuses the 1.0 ID")
	}
	b := build(site("one", finding("forms", "1.2", "a-1", "high", "1.3")))
	js, _ := b.JSON()
	if err := valid(old, old, load(t, js), "brief"); err != nil {
		t.Error(err)
	}
	in := &b.Findings[0].Installed[0]
	in.Spellings = []Spelling{{Version: "1.2", Sites: in.Sites}, {Version: "v1.2", Sites: in.Sites}}
	js, _ = b.JSON()
	if err := valid(old, old, load(t, js), "brief"); err == nil {
		t.Error("1.0 schema accepts spellings")
	}
}
