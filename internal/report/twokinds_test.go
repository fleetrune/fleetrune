package report

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

// plugins/foo.php and mu-plugins/foo.php share slug and entry ID. A finding
// must have the version of one of them, and stands in the row of that one.
func TestTwoPluginsOfOneName(t *testing.T) {
	build := func(found ...string) *model.Inventory {
		inv := completeNoDataset()
		inv.Plugins = []model.Plugin{
			{Slug: "foo", EntryID: "foo.php", Version: model.Str("1.0"), Kind: model.PluginStandard, OriginHint: model.OriginUnknown},
			{Slug: "foo", EntryID: "foo.php", Version: model.Str("3.0"), Kind: model.PluginMustUse, OriginHint: model.OriginUnknown},
		}
		with := completeWithFindings()
		inv.Advisories, inv.Checks[4] = with.Advisories, with.Checks[4]
		inv.Advisories.Undetermined = []model.ComponentRef{}
		inv.Checks[4].Status, inv.Checks[4].Reason = model.CheckOK, nil
		inv.Findings = []model.Finding{}
		for _, v := range found {
			inv.Findings = append(inv.Findings, model.Finding{ComponentType: model.ComponentPlugin, Slug: "foo", EntryID: model.Str("foo.php"), InstalledVersion: v,
				AdvisoryID: "adv-1", Title: "A flaw", Severity: "high", Source: "wordfence", Confidence: with.Findings[0].Confidence})
		}
		return inv
	}
	for _, found := range [][]string{{"1.0"}, {"3.0"}, {"1.0", "3.0"}} {
		inv := build(found...)
		for _, f := range []Format{FormatText, FormatMarkdown} {
			var b bytes.Buffer
			if err := Render(&b, inv, f, Options{Width: 200}); err != nil {
				t.Fatal(err)
			}
			list := b.String()[strings.LastIndex(strings.ToLower(b.String()), "\n"+map[Format]string{FormatText: "plugins", FormatMarkdown: "### plugins"}[f]):]
			for _, v := range []string{"1.0", "3.0"} {
				want := false
				for _, x := range found {
					want = want || x == v
				}
				for _, l := range strings.Split(list, "\n") {
					if strings.Contains(l, "foo.php") && strings.Contains(l, v) && strings.Contains(l, "1 advisory") != want {
						t.Errorf("%s, found in %v: %q", f, found, l)
					}
				}
			}
		}
	}
	var ve *ValidationError
	if err := Validate(build("2.0")); !errors.As(err, &ve) || ve.Path != "findings[0].installed_version" {
		t.Errorf("a version that neither has: %v", err)
	}
}
