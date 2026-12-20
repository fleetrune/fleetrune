package wpcli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

func TestApply(t *testing.T) {
	for _, tc := range []struct {
		input         string
		plugin, theme *bool
	}{
		{`[{"name":"shared","status":"inactive"}]`, nil, nil},
		{`{"plugins":[{"name":"shared","status":"inactive"}],"themes":[{"name":"shared","status":"active"}]}`, new(false), new(true)},
		{"shared\n", new(true), nil},
		{`{"plugins":[{"name":"shared","status":"dropin"}]}`, new(true), nil},
	} {
		f, err := parse([]byte(tc.input))
		if err != nil {
			t.Fatal(err)
		}
		inv := &model.Inventory{SchemaVersion: "1.0", Plugins: []model.Plugin{{Slug: "shared", Kind: model.PluginStandard}}, Themes: []model.Theme{{Slug: "shared"}}}
		f.Apply(inv)
		same := func(a, b *bool) bool { return a == b || a != nil && b != nil && *a == *b }
		if !same(inv.Plugins[0].Active, tc.plugin) || !same(inv.Themes[0].Active, tc.theme) || inv.Advised() != (tc.plugin != nil || tc.theme != nil) {
			t.Errorf("%s: %+v", tc.input, inv)
		}
	}
}

func TestStatusBelongsToOneKind(t *testing.T) {
	f, err := parse([]byte(`[{"name":"base","status":"parent"}]`))
	if err != nil {
		t.Fatal(err)
	}
	inv := &model.Inventory{SchemaVersion: "1.0", Plugins: []model.Plugin{{Slug: "base", Kind: model.PluginStandard}}}
	f.Apply(inv)
	if inv.Plugins[0].Active != nil || inv.Advised() {
		t.Fatal("a parent theme marked a plugin active")
	}
}

func TestParseLimits(t *testing.T) {
	for _, input := range []string{strings.Repeat("x", policy.MaxIdentifierLen+1), strings.Repeat("[", 20000), `[{"name":"x","status":"active","status":"active"}]`, `{"themes":[{"name":"x","status":"dropin"}]}`} {
		if _, err := parse([]byte(input)); err == nil {
			t.Errorf("accepted input of length %d", len(input))
		}
	}
}

func TestListBudget(t *testing.T) {
	var names strings.Builder
	for i := range policy.MaxComponents {
		fmt.Fprintf(&names, "plugin-%d\n", i)
	}
	if _, err := parse([]byte(names.String())); err != nil {
		t.Fatal(err)
	}
	if _, err := parse([]byte(names.String() + "last\n")); err == nil {
		t.Fatal("accepted too many names")
	}
	path := filepath.Join(t.TempDir(), "list")
	if err := os.WriteFile(path, []byte("sample\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, b := range []Budget{{bytes: policy.MaxWPCLITotalBytes}, {entries: policy.MaxWPCLITotalEntries}} {
		if _, err := b.Load(path, nil); err == nil {
			t.Fatal("accepted lists over the limit")
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{"hello\n", `[{"name":"hello","status":"active"}]`, `{"plugins":[],"themes":[]}`, "[null]"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if file, err := parse(data); err == nil {
			inv := &model.Inventory{SchemaVersion: "1.0", Plugins: []model.Plugin{{Slug: "hello", Kind: model.PluginMustUse}}}
			file.Apply(inv)
			if inv.SchemaVersion != "1.3" || inv.Plugins[0].Active == nil || !*inv.Plugins[0].Active {
				t.Fatal("must-use plugin not active")
			}
		}
	})
}

func TestUnmatched(t *testing.T) {
	f, err := parse([]byte(`{"plugins":[{"name":"both","status":"active"},{"name":"theme","status":"active"}],"themes":[{"name":"both","status":"inactive"},{"name":"plugin","status":"inactive"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	inv := &model.Inventory{Plugins: []model.Plugin{{Slug: "both"}, {Slug: "plugin"}}, Themes: []model.Theme{{Slug: "both"}, {Slug: "theme"}}}
	if got := strings.Join(f.Unmatched(inv), ","); got != "plugin,theme" {
		t.Error(got)
	}
	if got := strings.Join(f.Unmatched(&model.Inventory{}), ","); got != "both,plugin,theme" {
		t.Error(got)
	}
}
