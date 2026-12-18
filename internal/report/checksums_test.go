package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

func TestChecksumSchema(t *testing.T) {
	schema := loadSchema(t)
	inv := advisedSite()
	if len(inv.Checks) != 6 || inv.Checks[5].Status != model.CheckSkipped {
		t.Fatalf("checks: %+v", inv.Checks)
	}
	inv.Checks[5] = model.Check{ID: model.CheckCoreChecksums, Status: model.CheckOK, Skipped: []model.SkippedCount{}}
	inv.CoreChecksums = &model.CoreChecksums{Version: *inv.WordPress.Version, Files: 1, Compared: 1, DifferentPaths: []string{}, MissingPaths: []string{}, NotComparedPaths: []string{}, TooLargePaths: []string{}, NotReadPaths: []string{}, AllExamined: true, PathSet: strings.Repeat("a", 64)}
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
		{"invalid outcome", func(i *model.Inventory) { i.CoreChecksums.Reason = model.Str("other") }, true},
		{"null unread", func(i *model.Inventory) { i.CoreChecksums.NotReadPaths = nil }, true},
		{"wrong path set", func(i *model.Inventory) { i.CoreChecksums.PathSet = "bad" }, true},
		{"wrong coverage", func(i *model.Inventory) { i.CoreChecksums.AllExamined = false }, true},
		{"unread", func(i *model.Inventory) { i.CoreChecksums.NotRead = 1 }, true},
		{"unread but fully examined", func(i *model.Inventory) {
			i.CoreChecksums.Files++
			i.CoreChecksums.NotRead = 1
			i.CoreChecksums.NotReadPaths = []string{"wp-mail.php"}
		}, true},
		{"missing release", func(i *model.Inventory) { i.CoreChecksums.Reason = model.Str(model.ReasonReleaseMismatch) }, true},
		{"hidden release mismatch", func(i *model.Inventory) {
			i.CoreChecksums.Different = 1
			i.CoreChecksums.DifferentPaths = []string{policy.CoreVersionFile}
		}, true},
		{"unexpected version", func(i *model.Inventory) { i.MismatchedChecksumVersion = model.Str("6.9") }, true},
		{"excluded theme", func(i *model.Inventory) { i.CoreChecksums.NotComparedPaths = []string{"wp-content/themes/a.php"} }, true},
		{"oversized match", func(i *model.Inventory) { i.CoreChecksums.TooLarge = 1 }, false},
		{"excluded secret", func(i *model.Inventory) {
			i.CoreChecksums.NotCompared = 1
			i.CoreChecksums.NotComparedPaths = []string{"wp-config.php"}
		}, true},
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

func TestChecksumCheckText(t *testing.T) {
	for _, tc := range []struct {
		n    int
		want string
	}{
		{1, "1 listed core file was skipped because it is a special file."},
		{2, "2 listed core files were skipped because they are special files."},
	} {
		c := model.Check{ID: model.CheckCoreChecksums, Status: model.CheckPartial, Reason: model.Str(model.ReasonSpecialFile),
			Skipped: []model.SkippedCount{{Reason: model.ReasonSpecialFile, Count: tc.n}}}
		if got := CheckText(c); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
}

func TestChecksumPathSchema(t *testing.T) {
	root := loadSchema(t)
	for _, p := range []string{
		"index.php", "wp-includes/SimplePie/library/SimplePie/Cache/File.php", "wp-includes/sodium_compat/LICENSE", "wp-includes/SimplePie/Cache/Base.php", "wp-includes/SimplePie/src/Cache/File.php",
		"wp-includes/cache/data.php", "wp-includes/SimplePie/Cache/Cache/index.php", "wp-admin/Cache/a.php",
		"wp-admin/vendor/a.php", "wp-includes/UPLOADS/file.php", "wp-includes/certificates/ca-bundle.crt",
		"wp-includes/private.crt", "wp-includes/COMPOSER.json", "wp-content/index.php", "wp-includes/LICENSE",
	} {
		for key, want := range map[string]bool{"corePath": policy.CorePath(p), "excludedPath": policy.ExcludedPath(p)} {
			if got := schemaCheck(root, at(root, "$defs/"+key), p, key) == nil; got != want {
				t.Errorf("%s %q: schema %t, scanner %t", key, p, got, want)
			}
		}
	}
}
