package report

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

// A plugin that composer.lock names and that has no folder was compared with
// nothing. The report says so, also when the packages are too many to list.
func TestMissingSoftwareInReport(t *testing.T) {
	for _, tc := range []struct {
		n    int
		want string
	}{
		{0, ""},
		{1, "composer.lock names 1 plugin or theme that is not among the plugins and themes found: wpackagist-plugin/gone-0 1.0. It was not checked as a plugin or theme."},
		{7, "composer.lock names 7 plugins or themes that are not among the plugins and themes found: wpackagist-plugin/gone-0 1.0, wpackagist-plugin/gone-1 1.0, wpackagist-plugin/gone-2 1.0, wpackagist-plugin/gone-3 1.0, wpackagist-plugin/gone-4 1.0, 2 more. They were not checked as plugins or themes."},
	} {
		for _, others := range []int{0, maxListedComposer + 1} {
			inv := completeNoDataset()
			inv.Composer = []model.ComposerPackage{}
			for i := range others {
				inv.Composer = append(inv.Composer, model.ComposerPackage{Name: fmt.Sprintf("acme/p%05d", i), Version: "1.0", Group: model.ComposerRuntime})
			}
			for i := range tc.n {
				inv.Composer = append(inv.Composer, model.ComposerPackage{Name: fmt.Sprintf("wpackagist-plugin/gone-%d", i), Version: "1.0", Group: model.ComposerRuntime})
			}
			for _, f := range []Format{FormatText, FormatMarkdown} {
				var b bytes.Buffer
				if err := Render(&b, inv, f, Options{}); err != nil {
					t.Fatal(err)
				}
				got := strings.ReplaceAll(strings.Join(strings.Fields(b.String()), " "), "\\", "")
				if tc.want == "" && strings.Contains(got, "composer.lock names") || !strings.Contains(got, tc.want) {
					t.Errorf("%s, %d missing, %d others:\n%s", f, tc.n, others, b.String())
				}
			}
		}
	}
}
