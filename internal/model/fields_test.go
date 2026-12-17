package model

import (
	"reflect"
	"strings"
	"testing"
)

// jsonPaths lists every JSON field path of t, recursively, in declaration
// order: structs nest with ".", slices of structs with "[].".
func jsonPaths(t reflect.Type, prefix string) []string {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		if t.Kind() == reflect.Slice {
			prefix += "[]"
		}
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return nil
	}
	var out []string
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "" || name == "-" {
			continue
		}
		if in := f.Tag.Get("within"); in != "" && !strings.HasPrefix(prefix, in+".") {
			continue // the JSON has the field only there
		}
		p := name
		if prefix != "" {
			p = prefix + "." + name
		}
		out = append(out, p)
		out = append(out, jsonPaths(f.Type, p)...)
	}
	return out
}

func TestFieldsCoverInventory(t *testing.T) {
	want := jsonPaths(reflect.TypeFor[Inventory](), "")
	var got []string
	for _, f := range Fields {
		got = append(got, f.Path)
		if f.Type == "" || f.Meaning == "" {
			t.Errorf("%s: type or meaning missing", f.Path)
		}
	}
	if !reflect.DeepEqual(got, want) {
		have := map[string]bool{}
		for _, g := range got {
			have[g] = true
		}
		for _, w := range want {
			if !have[w] {
				t.Errorf("model field %s is not documented in Fields", w)
			}
		}
		t.Errorf("Fields must list exactly the model's JSON fields in document order\n got %v\nwant %v", got, want)
	}
}
