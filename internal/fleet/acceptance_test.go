package fleet

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
)

// acceptedFleet is the everyday fleet scanned with --accepted: acme-shop
// accepts its critical finding, with an acceptance for WooCommerce that had
// expired; bakery accepts all it has; clinic accepts until the day before
// testNow; dental was not checked; events stays as it was, a 1.0 inventory.
func acceptedFleet(t *testing.T) []Site {
	t.Helper()
	fx := fleetFixtures()
	set := func(file string, i int, accepted, expired *model.Acceptance) {
		fx[file].SchemaVersion = model.SchemaVersionAccepted
		fx[file].Findings[i].Accepted, fx[file].Findings[i].ExpiredAcceptance = accepted, expired
	}
	set("acme-shop.json", 0, &model.Acceptance{Reason: "Uploads are off", Expires: "2027-01-31"}, nil)
	set("acme-shop.json", 1, nil, &model.Acceptance{Reason: "Update planned", Expires: "2026-12-01"})
	set("bakery.json", 0, &model.Acceptance{Reason: "Only admins log in", Expires: "2027-06-30"}, nil)
	set("bakery.json", 1, &model.Acceptance{Reason: "Headers are set by the proxy", Expires: "2026-12-15"}, nil)
	set("clinic.json", 0, &model.Acceptance{Reason: "Uploads are off", Expires: "2026-12-14"}, nil)
	var sites []Site
	for _, f := range fleetFiles {
		if err := report.Validate(fx[f]); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		name := strings.TrimSuffix(f, ".json")
		sites = append(sites, Site{Name: name, Path: f, Inv: fx[f]})
	}
	return sites
}

// acceptedPair is one site before and after a change to its acceptances.
func acceptedPair(t *testing.T) (before, after Site) {
	t.Helper()
	fx := fleetFixtures()
	b, a := fx["gallery-before.json"], fx["gallery-after.json"]
	b.SchemaVersion, a.SchemaVersion = model.SchemaVersionAccepted, model.SchemaVersionAccepted
	extra := func(id, sev string) model.Finding {
		return fd("plugin", "woocommerce", "8.2.0", id, sev, "", "", "WooCommerce <= 8.2.0 - Synthetic "+id)
	}
	b.Findings = append(b.Findings, extra("wf-woo-0003", "medium"), extra("wf-woo-0004", "medium"))
	a.Findings = append(a.Findings, extra("wf-woo-0003", "medium"), extra("wf-woo-0004", "medium"), extra("wf-woo-0005", "low"))
	short, long := &model.Acceptance{Reason: "Until the update", Expires: "2026-11-30"}, &model.Acceptance{Reason: "No fix exists", Expires: "2027-06-30"}
	b.Findings[0].Accepted = long  // contact-form-7: resolved by the update
	b.Findings[1].Accepted = short // woo high: runs out
	a.Findings[0].ExpiredAcceptance = short
	a.Findings[1].Accepted = long // woo low: newly accepted
	b.Findings[3].Accepted = long // medium 3: the entry is gone
	b.Findings[4].ExpiredAcceptance = &model.Acceptance{Reason: "Old", Expires: "2026-11-01"}
	a.Findings[4].Accepted = long // medium 4: renewed
	a.Findings[5].Accepted = long // low 5: new and accepted at once
	for _, i := range []*model.Inventory{b, a} {
		if err := report.Validate(i); err != nil {
			t.Fatal(err)
		}
	}
	return Site{Name: "gallery", Path: "gallery-before.json", Inv: b}, Site{Name: "gallery", Path: "gallery-after.json", Inv: a}
}

func TestAcceptedViewsGolden(t *testing.T) {
	sites := AsOf(acceptedFleet(t), testNow)
	before, after := acceptedPair(t)
	q, err := ParseQuery("plugin", "*", "")
	if err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]any{
		"accepted-summary":       Summary(sites),
		"accepted-find":          Search(sites, q),
		"accepted-findings":      Findings(sites, ""),
		"accepted-findings-high": Findings(sites, model.SeverityHigh),
		"accepted-diff":          Diff(before, after),
	} {
		for _, f := range formats {
			golden(t, name+"."+f.ext, v, f.f, f.o)
		}
	}
}

// TestAcceptedCountsAddUp: open plus accepted is every finding, in every
// view, and no view drops one.
func TestAcceptedCountsAddUp(t *testing.T) {
	raw := acceptedFleet(t)
	total := 0
	for _, s := range raw {
		total += len(s.Inv.Findings)
	}
	for _, now := range []time.Time{testNow, testNow.AddDate(1, 0, 0)} {
		sites := AsOf(raw, now)
		s := Summary(sites)
		if got := s.Totals.Findings.Total() + s.Totals.AcceptedFindings.Total(); got != total {
			t.Errorf("summary: %d open and accepted, want %d", got, total)
		}
		var rows report.SeverityCounts
		expired := 0
		for _, r := range s.Sites {
			if r.AcceptedFindings != nil {
				addCounts(&rows, *r.AcceptedFindings)
			}
			expired += r.ExpiredAcceptances
		}
		if rows != s.Totals.AcceptedFindings || expired != s.Totals.ExpiredAcceptances {
			t.Errorf("summary rows add up to %+v and %d, totals say %+v and %d", rows, expired, s.Totals.AcceptedFindings, s.Totals.ExpiredAcceptances)
		}
		l := Findings(sites, "")
		if len(l.Findings)+len(l.Accepted) != total || len(l.Accepted) != s.Totals.AcceptedFindings.Total() {
			t.Errorf("findings: %d open, %d accepted, want %d in all", len(l.Findings), len(l.Accepted), total)
		}
		q, _ := ParseQuery("any", "*", "")
		n := 0
		for _, h := range Find(sites, q) {
			if h.Findings != nil {
				n += *h.Findings + *h.AcceptedFindings
			}
		}
		if n != total {
			t.Errorf("find: %d findings, want %d", n, total)
		}
		for _, e := range s.TopComponents {
			if e.Slug == "elementor" && len(e.Sites) != 1 && now.Equal(testNow) {
				t.Errorf("an accepted finding counts as exposure: %+v", e)
			}
		}
	}
}

// TestAsOfDayBoundary: the last day counts in full, in UTC, and the view
// never makes a finding accepted.
func TestAsOfDayBoundary(t *testing.T) {
	one := func() []Site {
		i := fleetFixtures()["clinic.json"]
		i.SchemaVersion = model.SchemaVersionAccepted
		i.Findings[0].Accepted = &model.Acceptance{Reason: "r", Expires: "2026-12-14"}
		return []Site{{Name: "clinic", Inv: i}}
	}
	helsinki := time.FixedZone("UTC+2", 2*3600)
	for _, tc := range []struct {
		now      time.Time
		accepted bool
	}{
		{time.Date(2026, 12, 14, 23, 59, 59, 0, time.UTC), true},
		{time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC), false},
		{time.Date(2026, 12, 15, 1, 30, 0, 0, helsinki), true},
	} {
		sites := one()
		f := AsOf(sites, tc.now)[0].Inv.Findings[0]
		if (f.Accepted != nil) != tc.accepted || (f.ExpiredAcceptance == nil) != tc.accepted {
			t.Errorf("%s: accepted %v, expired %v", tc.now, f.Accepted, f.ExpiredAcceptance)
		}
		if sites[0].Inv.Findings[0].Accepted == nil {
			t.Error("AsOf changed its argument")
		}
	}
	sites := one()
	sites[0].Inv.Findings[0].ExpiredAcceptance, sites[0].Inv.Findings[0].Accepted = sites[0].Inv.Findings[0].Accepted, nil
	if f := AsOf(sites, time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC))[0].Inv.Findings[0]; f.Accepted != nil {
		t.Error("an expired acceptance came back to life")
	}
}

func TestDiffAcceptances(t *testing.T) {
	before, after := acceptedPair(t)
	ids := func(fs []model.Finding) string {
		var out []string
		for _, f := range fs {
			out = append(out, f.AdvisoryID)
		}
		return strings.Join(out, " ")
	}
	d := Diff(before, after)
	for _, tc := range []struct{ name, got, want string }{
		{"resolved", ids(d.Resolved), "wf-cf7-0001"},
		{"new", ids(d.New), "wf-redir-0001 wf-woo-0005"},
		{"accepted", ids(d.Accepted), "wf-woo-0004 wf-woo-0002"},
		{"expired", ids(d.Expired), "wf-woo-0001"},
		{"withdrawn", ids(d.Withdrawn), "wf-woo-0003"},
	} {
		if tc.got != tc.want {
			t.Errorf("%s = %q, want %q", tc.name, tc.got, tc.want)
		}
	}
	if same := Diff(after, after); len(findingChanges(same)) != 0 {
		t.Errorf("a scan differs from itself: %+v", findingChanges(same))
	}

	// The second scan forgot --accepted: what was accepted counts again, and
	// the diff says why.
	plain := fleetFixtures()["gallery-after.json"]
	d = Diff(after, Site{Name: "gallery", Inv: plain})
	if ids(d.Withdrawn) != "wf-woo-0002" || !strings.Contains(strings.Join(d.Notes, " "), "without --accepted") {
		t.Errorf("withdrawn %q, notes %q", ids(d.Withdrawn), d.Notes)
	}
}

// TestAcceptedReasonIsData: a reason with Markdown, HTML, a formula and
// commas stays inside its cell in every format.
func TestAcceptedReasonIsData(t *testing.T) {
	const reason = `=HYPERLINK("https://x.test";"a"), | <img src=x> [l](javascript:1) **b** ` + "`c`"
	sites := acceptedFleet(t)
	sites[0].Inv.Findings[0].Accepted.Reason = reason
	l := Findings(sites, "")
	var out bytes.Buffer
	if err := Render(&out, l, FormatCSV, opts); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&out).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[h] = i
	}
	found := false
	for _, r := range rows[1:] {
		if strings.Contains(r[col["acceptance_reason"]], "HYPERLINK") {
			found = r[col["acceptance_reason"]] == "'"+reason && r[col["acceptance"]] == "accepted" && r[col["acceptance_expires"]] == "2027-01-31"
		}
	}
	if !found {
		t.Errorf("reason not defused in the CSV: %q", rows)
	}
	out.Reset()
	if err := Render(&out, l, FormatMarkdown, opts); err != nil {
		t.Fatal(err)
	}
	for _, live := range []string{"<img", "](javascript", "**b**", " | <"} {
		if liveIn(out.String(), live) {
			t.Errorf("live %q in the Markdown", live)
		}
	}
	out.Reset()
	if err := Render(&out, l, FormatJSON, opts); err != nil {
		t.Fatal(err)
	}
	var v struct {
		Accepted []struct {
			Accepted *model.Acceptance `json:"accepted"`
		} `json:"accepted_findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &v); err != nil || len(v.Accepted) == 0 || v.Accepted[0].Accepted.Reason != reason {
		t.Errorf("JSON reason: %v %+v", err, v)
	}
}

// TestAcceptedReasonsStayApart: two sites that accept the same finding for
// different reasons, or until different days, are two blocks.
func TestAcceptedReasonsStayApart(t *testing.T) {
	site := func(name, reason, expires string) Site {
		i := fleetFixtures()["clinic.json"]
		i.SchemaVersion = model.SchemaVersionAccepted
		i.Findings = i.Findings[:1]
		i.Findings[0].Accepted = &model.Acceptance{Reason: reason, Expires: expires}
		return Site{Name: name, Path: name, Inv: i}
	}
	text := func(sites ...Site) string {
		var out bytes.Buffer
		if err := Render(&out, Findings(sites, ""), FormatText, opts); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	if s := text(site("one", "Same", "2027-01-31"), site("two", "Same", "2027-01-31")); strings.Count(s, "accepted until") != 1 || !strings.Contains(s, "2 sites: ") {
		t.Errorf("equal acceptances are one block:\n%s", s)
	}
	for name, two := range map[string]Site{"reason": site("two", "Other", "2027-01-31"), "day": site("two", "Same", "2027-02-01")} {
		if s := text(site("one", "Same", "2027-01-31"), two); strings.Count(s, "accepted until") != 2 || strings.Count(s, "1 site: ") != 2 ||
			!strings.Contains(s, two.Inv.Findings[0].Accepted.Expires+": "+two.Inv.Findings[0].Accepted.Reason) {
			t.Errorf("another %s:\n%s", name, s)
		}
	}
}

// TestFindAttributionWhenAllAccepted: find still shows advisory data, the
// number of accepted findings, so the source must be named.
func TestFindAttributionWhenAllAccepted(t *testing.T) {
	i := fleetFixtures()["clinic.json"]
	i.SchemaVersion = model.SchemaVersionAccepted
	for n := range i.Findings {
		i.Findings[n].Accepted = &model.Acceptance{Reason: "r", Expires: "2027-01-31"}
	}
	q, _ := ParseQuery("any", "*", "")
	r := Search([]Site{{Name: "clinic", Path: "clinic.json", Inv: i}}, q)
	if len(i.Findings) == 0 || len(r.Attribution) != 1 || r.Attribution[0] != i.Advisories.Attribution {
		t.Errorf("attribution %q", r.Attribution)
	}
}
