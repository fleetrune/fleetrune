package report

import (
	"bytes"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

func TestChecksumSchema(t *testing.T) {
	schema := loadSchema(t)
	inv := advisedSite()
	if len(inv.Checks) != 6 || inv.Checks[5].Status != model.CheckSkipped {
		t.Fatalf("checks: %+v", inv.Checks)
	}
	inv.Checks[5] = model.Check{ID: model.CheckCoreChecksums, Status: model.CheckOK, Skipped: []model.SkippedCount{}}
	inv.CoreChecksums = &model.CoreChecksums{Version: *inv.WordPress.Version, Files: 1, Compared: 1, DifferentPaths: []string{}, MissingPaths: []string{}}
	for _, tc := range []struct {
		name         string
		change       func(*model.Inventory)
		schemaReject bool
	}{
		{"valid", nil, false},
		{"absent check", func(i *model.Inventory) { i.Checks = i.Checks[:5] }, true},
		{"no result", func(i *model.Inventory) { i.CoreChecksums = nil }, false},
		{"unexamined", func(i *model.Inventory) { i.CoreChecksums.Compared = 0 }, false},
		{"bad count", func(i *model.Inventory) { i.CoreChecksums.Files = -1 }, true},
		{"null paths", func(i *model.Inventory) { i.CoreChecksums.MissingPaths = nil }, true},
		{"wrong order", func(i *model.Inventory) { i.CoreChecksums.DifferentPaths = []string{"wp-login.php", "index.php"} }, false},
		{"wrong release", func(i *model.Inventory) { i.CoreChecksums.Version = "1.0" }, false},
		{"unexpected reason", func(i *model.Inventory) {
			i.Checks[0].Status = model.CheckSkipped
			i.Checks[0].Reason = model.Str(model.ReasonVersionMismatch)
		}, true},
	} {
		x := *inv
		result := *inv.CoreChecksums
		x.CoreChecksums = &result
		x.Checks = append([]model.Check{}, inv.Checks...)
		if tc.change != nil {
			tc.change(&x)
		}
		b, err := MarshalJSON(&x)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Decode(bytes.NewReader(b)); (err == nil) != (tc.change == nil) {
			t.Errorf("%s: %v", tc.name, err)
		}
		if err := schemaValidate(t, schema, b); tc.schemaReject && err == nil || tc.change == nil && err != nil {
			t.Errorf("%s: schema: %v", tc.name, err)
		}
	}
}
