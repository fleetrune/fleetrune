package report

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

// TestInventoryV10InStep: the 1.0 writer has every field of model.Inventory,
// in the same order, so a field added to the model cannot get lost there.
func TestInventoryV10InStep(t *testing.T) {
	v10, inv := reflect.TypeFor[inventoryV10](), reflect.TypeFor[model.Inventory]()
	var since10 []string
	for i := range inv.NumField() {
		if inv.Field(i).Tag.Get("since") == "" {
			since10 = append(since10, jsonName(inv.Field(i)))
		}
	}
	if a, b := fieldOrder(v10), since10; !slices.Equal(a, b) {
		t.Errorf("inventoryV10 = %v\nmodel.Inventory = %v", a, b)
	}
	// The order of a finding, from the bytes it writes.
	var want []string
	ft := reflect.TypeFor[model.Finding]()
	for i := range ft.NumField() {
		if ft.Field(i).Tag.Get("since") == "" {
			want = append(want, jsonName(ft.Field(i)))
		}
	}
	b, err := json.Marshal(findingV10{Finding: model.Finding{OtherCVEs: []string{}, SeveritySource: new(string), UpdateTo: new(string), ComposerGroup: new(string), Malicious: true, InstalledAs: &model.ComponentRef{}, AlsoReported: []model.OtherReport{}, Accepted: &model.Acceptance{}, ExpiredAcceptance: &model.Acceptance{}, SuspendedAcceptance: &model.Acceptance{}, KnownExploited: &model.Exploited{}}})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	dec := json.NewDecoder(bytes.NewReader(b))
	for depth := 0; dec.More() || depth > 0; {
		tok, err := dec.Token()
		if err != nil {
			t.Fatal(err)
		}
		if d, ok := tok.(json.Delim); ok {
			if d == '{' {
				depth++
			} else {
				depth--
			}
			continue
		}
		got = append(got, tok.(string))
		if _, err := dec.Token(); err != nil { // the value, always a scalar here
			t.Fatal(err)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("a 1.0 finding writes %v, want %v", got, want)
	}
}

// TestInventoryV11InStep: the 1.1 writer has the fields of model.Inventory
// and model.Finding in the same order, except the fields added in 1.2.
func TestInventoryV11InStep(t *testing.T) {
	var want []string
	invType := reflect.TypeFor[model.Inventory]()
	for i := range invType.NumField() {
		if invType.Field(i).Tag.Get("since") != model.SchemaVersionAdvice {
			want = append(want, jsonName(invType.Field(i)))
		}
	}
	if a, b := fieldOrder(reflect.TypeFor[inventoryV11]()), want; !slices.Equal(a, b) {
		t.Errorf("inventoryV11 = %v\nmodel.Inventory = %v", a, b)
	}
	inv := withAcceptances()
	inv.Findings[0].UpdateAdvice = &model.UpdateAdvice{Version: "5.3.2", State: model.AdviceClean}
	b, err := json.Marshal(asV11(inv).Findings[0])
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	ft := reflect.TypeFor[model.Finding]()
	for i := range ft.NumField() {
		name, since := jsonName(ft.Field(i)), ft.Field(i).Tag.Get("since")
		if _, ok := got[name]; ok != (since != model.SchemaVersionAdvice) {
			t.Errorf("a 1.1 finding has %s: %v", name, ok)
		}
	}
}
