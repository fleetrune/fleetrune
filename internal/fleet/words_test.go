package fleet

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
)

// TestDiffKeepsWordsWhole: the two diff views break no word while it fits on a
// line. The names, IDs and titles are as long as real ones.
func TestDiffKeepsWordsWhole(t *testing.T) {
	const (
		uuid  = "0f1d8a3b-5c2e-4f7a-9b6d-3e8c1a2b4d5f"
		slug  = "woocommerce-gateway-paypal-express-checkout"
		long  = "really-simple-captcha-for-contact-form-7-and-woocommerce-extended"
		title = "Unauthenticated Remote Code Execution via Deserialization"
		entry = "legacy-" + slug + ".php"
	)
	finding := func(s, id, sev string) model.Finding { return fd("plugin", s, "1.0", id, sev, "1.1", "", title) }
	build := func() (b, a *model.Inventory) {
		b, a = scanOf("acme", oldScan), scanOf("acme", newScan)
		b.Plugins = []model.Plugin{pl(slug, "10.10.10-beta2-59200"), pl(long, "1.0"), pl("gone", "1.0")}
		a.Plugins = []model.Plugin{pl(slug, "10.10.11-beta2-59201"), pl(long, "1.1"), pl("fresh-"+slug, "2.0")}
		odd := pl(slug, "1.0")
		odd.EntryID = entry
		a.Plugins = append(a.Plugins, odd)
		b.Findings = []model.Finding{finding(long, uuid, "unknown"), finding("gone", "CVE-2026-100001", "critical")}
		a.Findings = []model.Finding{finding("fresh-"+slug, uuid, "medium")}
		a.Status, a.Checks[1] = model.StatusPartial, chk(model.CheckPlugins, model.CheckPartial, model.ReasonSymlinkSkipped)
		return b, a
	}
	b, a := build()
	exploited := finding(slug, "e"+uuid[1:], "high")
	b.Findings = append(b.Findings, exploited)
	exploited.KnownExploited = &model.Exploited{CVE: "CVE-2026-100002", DateAdded: "2026-12-01"}
	a.Findings = append(a.Findings, exploited)
	withList(a)
	for _, v := range []struct {
		name string
		view any
	}{{"two files", Diff(sites(b)[0], sites(a)[0])}, {"folders", DiffFleets(sites(b), sites(a), true, nil)}} {
		for _, width := range []int{80, 100} {
			var buf bytes.Buffer
			if err := Render(&buf, v.view, FormatText, report.Options{Now: testNow, Width: width}); err != nil {
				t.Fatal(err)
			}
			out := buf.String()
			words := strings.Fields(out)
			for _, w := range slices.Concat(strings.Fields(title), []string{uuid, "e" + uuid[1:], slug, "fresh-" + slug, long, entry,
				"10.10.10-beta2-59200", "10.10.11-beta2-59201", "informational", "critical", "exploited"}) {
				if !slices.ContainsFunc(words, func(x string) bool { return strings.Trim(x, "(),:.") == strings.Trim(w, "(),:.") }) {
					t.Errorf("%s at %d columns: %q is broken or missing:\n%s", v.name, width, w, out)
					break
				}
			}
			if v.name == "two files" && !slices.Contains(words, "CVE-2026-100001") {
				t.Errorf("no CVE:\n%s", out)
			}
			for _, l := range strings.Split(out, "\n") {
				if len(l) > width && v.name == "two files" { // the blocks of findings keep a name or a link on one line
					t.Errorf("%s: line of %d columns: %q", v.name, len(l), l)
				}
			}
		}
	}
}
