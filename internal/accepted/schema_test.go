package accepted

import (
	"encoding/json"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
	"github.com/fleetrune/fleetrune/internal/report"
	"github.com/fleetrune/fleetrune/schemas"
)

type prop struct {
	Const      any             `json:"const"`
	Enum       []string        `json:"enum"`
	Pattern    string          `json:"pattern"`
	MinLength  int             `json:"minLength"`
	MaxLength  int             `json:"maxLength"`
	MinItems   int             `json:"minItems"`
	MaxItems   int             `json:"maxItems"`
	Items      *prop           `json:"items"`
	Required   []string        `json:"required"`
	Properties map[string]prop `json:"properties"`
	Additional *bool           `json:"additionalProperties"`
}

// TestSchemaMatchesCode keeps schemas/accepted-v1.json in step with the
// structs, the limits and the character rules.
func TestSchemaMatchesCode(t *testing.T) {
	var s struct {
		prop
		Defs map[string]prop `json:"$defs"`
	}
	if err := json.Unmarshal(schemas.Accepted, &s); err != nil {
		t.Fatal(err)
	}
	e := s.Defs["entry"]
	for name, tc := range map[string]struct {
		p prop
		t reflect.Type
	}{"document": {s.prop, reflect.TypeFor[document]()}, "entry": {e, reflect.TypeFor[entry]()}} {
		var all, required []string
		for i := range tc.t.NumField() {
			n, _, _ := strings.Cut(tc.t.Field(i).Tag.Get("json"), ",")
			all = append(all, n)
			if tc.t.Field(i).Tag.Get("optional") != "true" {
				required = append(required, n)
			}
		}
		var props []string
		for n := range tc.p.Properties {
			props = append(props, n)
		}
		sort.Strings(all)
		sort.Strings(props)
		if !slices.Equal(props, all) || !slices.Equal(tc.p.Required, required) || tc.p.Additional == nil || *tc.p.Additional {
			t.Errorf("%s: schema has %v (required %v), code %v (required %v)", name, props, tc.p.Required, all, required)
		}
	}
	p := e.Properties
	if s.Properties["format"].Const != Format || s.Properties["version"].Const != Version {
		t.Error("format or version differ")
	}
	if !slices.Equal(p["component_type"].Enum, []string{model.ComponentCore, model.ComponentPlugin, model.ComponentTheme, model.ComponentComposer}) {
		t.Errorf("component types %v", p["component_type"].Enum)
	}
	for name, v := range map[string][2]int{
		"entries":     {s.Properties["accepted"].MaxItems, policy.MaxAcceptedEntries},
		"labels":      {p["labels"].MaxItems, policy.MaxAcceptedEntries},
		"labels min":  {p["labels"].MinItems, 1},
		"label":       {p["labels"].Items.MaxLength, policy.MaxLabelLen},
		"reason":      {p["reason"].MaxLength, policy.MaxReasonLen},
		"advisory_id": {p["advisory_id"].MaxLength, policy.MaxAdvisoryIDLen},
		"slug":        {p["slug"].MaxLength, policy.MaxIdentifierLen},
	} {
		if v[0] != v[1] {
			t.Errorf("%s: schema limit %d, code %d", name, v[0], v[1])
		}
	}

	re := func(pattern string) *regexp.Regexp {
		return regexp.MustCompile(regexp.MustCompile(`\\u([0-9a-fA-F]{4})`).ReplaceAllString(pattern, `\x{$1}`))
	}
	id, slug, reason, label, date := re(p["advisory_id"].Pattern), re(p["slug"].Pattern), re(p["reason"].Pattern), re(p["labels"].Items.Pattern), re(p["expires"].Pattern)
	for r := rune(0); r <= utf8.MaxRune; r++ {
		if r >= 0xd800 && r <= 0xdfff {
			continue
		}
		s := "a" + string(r) + "a"
		if reason.MatchString(s) != report.ValidReason(s) || label.MatchString(s) != report.ValidLabel(s) {
			t.Fatalf("%U: reason and label rules differ between schema and code", r)
		}
		if id.MatchString(s) != (report.ValidAdvisoryID(s) && !strings.Contains(s, "*")) {
			t.Fatalf("%U: advisory ID rules differ", r)
		}
		if slug.MatchString(s) != (report.ValidComponent(model.ComponentTheme, s) == nil) {
			t.Fatalf("%U: slug rules differ", r)
		}
	}
	for _, d := range []string{"2027-01-31", "2027-1-31", "27-01-31", "2027-01-31 ", "2027/01/31"} {
		if date.MatchString(d) != report.ValidDate(d) {
			t.Errorf("date %q: schema and code differ", d)
		}
	}
}
