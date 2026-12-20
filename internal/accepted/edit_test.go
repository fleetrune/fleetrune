package accepted

import (
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
)

func TestEditFromInventory(t *testing.T) {
	label := "shop"
	f := model.Finding{AdvisoryID: "A", ComponentType: "plugin", Slug: "forms"}
	inv := &model.Inventory{Label: &label, Findings: []model.Finding{f, f}}
	inv.Findings[0].AlsoReported = []model.OtherReport{{AdvisoryID: "B", ComponentType: "composer", Slug: "vendor/Forms"}}
	for _, tc := range []struct{ id, typ, slug string }{{"A", "plugin", "forms"}, {"B", "composer", "vendor/Forms"}} {
		e := Edit{AdvisoryID: tc.id}
		if err := e.FromInventory(inv, false); err != nil || e.ComponentType != tc.typ || e.Slug != tc.slug || e.Label != label {
			t.Errorf("%+v: %v", e, err)
		}
	}
	inv.Findings[1].Slug = "another"
	for _, e := range []Edit{{AdvisoryID: "A"}, {AdvisoryID: "C"}, {AdvisoryID: "B", Label: "other"}} {
		if e.FromInventory(inv, false) == nil {
			t.Errorf("accepted %+v", e)
		}
	}
	e := Edit{AdvisoryID: "A", ComponentType: "plugin", Slug: "forms"}
	if err := e.FromInventory(inv, true); err != nil || e.Label != "" {
		t.Fatal(e, err)
	}
}

func TestEditStrict(t *testing.T) {
	e := Edit{AdvisoryID: "B", ComponentType: "plugin", Slug: "forms", Reason: "Review", Expires: "2027-01-01"}
	for _, bad := range []string{"", doc(good, good), doc(with("reason", "null"))} {
		if _, err := e.Apply([]byte(bad), now); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	e.Label = "bad\xff"
	if _, err := e.Apply(nil, now); err == nil {
		t.Fatal("rewrote invalid UTF-8 in the label")
	}
}

func TestCVEHints(t *testing.T) {
	cve := "CVE-2026-12345"
	f := model.Finding{AdvisoryID: "B", ComponentType: "plugin", Slug: "forms", OtherCVEs: []string{cve}, AlsoReported: []model.OtherReport{{AdvisoryID: "C", ComponentType: "composer", Slug: "vendor/forms"}}}
	inv := &model.Inventory{Findings: []model.Finding{f, f, {AdvisoryID: "A", ComponentType: "theme", Slug: "forms", CVE: &cve}}}
	change := Edit{AdvisoryID: cve}
	err, ok := change.FromInventory(inv, true).(*Error)
	if !ok || len(err.Hints) != 1 || err.Hints[0] != "Use an advisory ID for this CVE: --advisory=A, --advisory=B, --advisory=C" {
		t.Errorf("%+v", err)
	}
}

func TestExploitedOtherReport(t *testing.T) {
	f := model.Finding{AdvisoryID: "A", ComponentType: "plugin", Slug: "forms", AlsoReported: []model.OtherReport{{AdvisoryID: "B", ComponentType: "composer", Slug: "vendor/forms"}}}
	inv := &model.Inventory{Findings: []model.Finding{f, f}}
	inv.Findings[1].KnownExploited = &model.Exploited{}
	for _, id := range []string{"A", "B"} {
		e := Edit{AdvisoryID: id}
		if err := e.FromInventory(inv, true); err == nil {
			t.Errorf("accepted %s", id)
		}
	}
}
