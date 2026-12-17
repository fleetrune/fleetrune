package brief

import (
	"regexp"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/fleet"
	"github.com/fleetrune/fleetrune/internal/model"
)

// TestClientReport: nothing in it is about the developer's own work.
func TestClientReport(t *testing.T) {
	s := failed(site("Harbour & Sons",
		finding("forms", "2.0.0", "00000000-0000-4000-8000-000000000001", "high", "", cveIs("CVE-2026-91001"), fixedIn("2.0.1", "2.0.1"), func(f *model.Finding) {
			f.KnownExploited = &model.Exploited{CVE: "CVE-2026-91001", DateAdded: "2026-12-01", Ransomware: true}
			f.SuspendedAcceptance = &model.Acceptance{Reason: "canary", Expires: "2027-01-01"}
		}),
		finding("shop", "1.0", "a-2", "unknown", "", cveIs("CVE-2026-91002"), func(f *model.Finding) {
			f.ExpiredAcceptance = &model.Acceptance{Reason: "canary", Expires: "2026-12-01"}
		}),
		finding("old", "1.0", "a-3", "medium", "1.1", cveIs("CVE-2026-91003"), func(f *model.Finding) {
			f.Accepted = &model.Acceptance{Reason: "canary", Expires: "2026-12-20"}
		})), model.CheckThemes, model.ReasonUnreadable)
	s.Inv.Checks[4].Status, s.Inv.Checks[4].Reason = model.CheckPartial, ptr(model.ReasonUndetermined)
	b, names := Build(Input{Sites: []fleet.Site{s}, Now: now, Program: "1.2.3"})
	a := answerTo(b)
	a.Summary = "We found two things on your website."
	named, internal, err := ClientReport(b, a, names)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(internal, " ") != WarnEndsSoon {
		t.Errorf("left out: %v", internal)
	}
	plain := strings.ReplaceAll(string(named), `\`, "")
	for _, want := range []string{"# Security report for Harbour & Sons\n", "2026-12-15", a.Summary, "## 1. Updates\n\nUpdate these.", "| forms (plugin) | 2.0.0 | 2.0.1 |", "CVE-2026-91001", "known to be used in attacks on other websites",
		"## What was not checked", "The themes of the website could not be read, so none of them was checked.", "Credit."} {
		if !strings.Contains(plain, want) {
			t.Errorf("no %q in\n%s", want, plain)
		}
	}
	if bad := regexp.MustCompile(`(?i)\bbrief\b|work list|site-0|\b[bf]-[0-9a-f]{8}|accept|suspend|canary|FleetRune|scan\b|batch|inventor|AI assistant|CVE-2026-91003|A part of the check`).FindString(plain); bad != "" {
		t.Errorf("%q in\n%s", bad, plain)
	}
	if out, _, _ := ClientReport(b, a, nil); !strings.HasPrefix(string(out), "# Security report for your website\n") {
		t.Errorf("without a name:\n%s", out)
	}

	rude := *a
	rude.Summary = "First \x1b[31m red\u202e | <b>**x**</b>\n# Title"
	if out, _, err := ClientReport(b, &rude, Names{b.Sites[0].ID: "a\x1b[2J<i>"}); err != nil || strings.ContainsAny(string(out), "\x1b\u202e") || strings.Contains(string(out), "<b>") ||
		strings.Contains(string(out), "<i>") || strings.Contains(string(out), "\n# Title") {
		t.Errorf("not escaped: %v\n%s", err, out)
	}

	for _, text := range []string{"See f-12345678.", "On site-01 only.", "From b-123456789abc."} {
		x := *a
		x.Summary = text
		if _, _, err := ClientReport(b, &x, nil); err == nil {
			t.Errorf("%q in a text for a client", text)
		}
	}
	two := build(site("one"), site("two"))
	if _, _, err := ClientReport(two, answerTo(two), nil); err == nil {
		t.Error("a report about two sites")
	}
	// Every warning is either said in plain words or named to the developer.
	for _, w := range warnings {
		if _, ok := forClient[w.id]; !ok {
			t.Errorf("%s: decide what a client reads about it", w.id)
		}
	}
}

func TestClientReportWithoutFindings(t *testing.T) {
	b := build(site("one"))
	out, _, err := ClientReport(b, answerTo(b), nil)
	if err != nil || !strings.Contains(string(out), "No known vulnerabilities were found in what was checked.") {
		t.Errorf("%v\n%s", err, out)
	}
}
