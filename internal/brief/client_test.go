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
	for _, want := range []string{"# Security report for Harbour & Sons\n", "2026-12-15", a.Summary, "## 1. Updates\n\nUpdate these.", "| forms (plugin) | 2.0.0 | 2.0.1 | possible vulnerability [CVE-2026-91001](<", "severity high, known to be used in attacks on other websites |", "CVE-2026-91001", "severity not rated",
		"## What was checked\n\n", "WordPress itself and the plugins",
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
	// "shop" and the CVE numbers are of open findings; "old" is only accepted.
	for text, ok := range map[string]bool{
		"We update the shop because of CVE-2026-91001.":                            true,
		"Expect a brief interruption, in brief, and the brief outage is at night.": true,
		"The work on the list of plugins starts on Monday.":                        true,
		"See CVE-2026-91003.":                    false,
		"The plugin Old stays as it is.":         false,
		"We accepted the risk until 2027-06-01.": false,
		"The acceptance ends soon.":              false,
		"The work list says more.":               false,
		"The worklist says more.":                false,
		"The brief says more.":                   false,
		"More is in the brief.":                  false,
		"More is in brief.json.":                 false,
	} {
		for _, at := range []func(*Answer){func(x *Answer) { x.Summary = text }, func(x *Answer) { x.Batches[0].Title = text }, func(x *Answer) { x.Batches[0].Text = text }} {
			x := *a
			x.Batches = append([]Batch{}, a.Batches...)
			at(&x)
			if _, _, err := ClientReport(b, &x, nil); (err == nil) != ok {
				t.Errorf("%q: %v", text, err)
			}
		}
	}
	// Without an accepted finding, accepting is an ordinary word.
	plainSite := build(site("one"))
	x := answerTo(plainSite)
	for text, ok := range map[string]bool{"We test that an order is accepted.": true, "You accept the risk of this.": false} {
		x.Summary = text
		if _, _, err := ClientReport(plainSite, x, nil); (err == nil) != ok {
			t.Errorf("%q: %v", text, err)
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

// TestClientNamesOfAccepted: a longer name is not taken for the shorter one in it.
func TestClientNamesOfAccepted(t *testing.T) {
	accept := func(f *model.Finding) { f.Accepted = &model.Acceptance{Reason: "canary", Expires: "2027-06-01"} }
	b := build(site("one", finding("contact-form-7", "1.0", "a-1", "high", "1.1", cveIs("CVE-2026-91001"), accept), finding("forms", "1.0", "a-2", "high", "1.1", cveIs("CVE-2026-91002")),
		finding("forms-pro", "1.0", "a-3", "high", "1.1", cveIs("CVE-2026-91003"), accept), finding("menu", "1.0", "a-4", "high", "1.1", cveIs("CVE-2026-91004"), accept),
		finding("menu-icons", "1.0", "a-5", "high", "1.1", cveIs("CVE-2026-91005"))))
	for text, ok := range map[string]bool{
		"Contact Form 7 stays.": false, "contact-form-7 stays.": false, "The contact form stays.": true, "Forms is updated.": true, "Forms Pro stays.": false,
		"forms-pro stays.": false, "Menu Icons is updated.": true, "The menu stays.": false, "WordPress is updated.": true,
	} {
		a := answerTo(b)
		a.Summary = text
		if _, _, err := ClientReport(b, a, nil); (err == nil) != ok {
			t.Errorf("%q: %v", text, err)
		}
	}
}

// TestClientWording: no words of a developer, and no version that is called enough
// when nobody confirmed it.
func TestClientWording(t *testing.T) {
	b := build(site("one", finding("nofix", "1.0", "a-1", "high", "", func(f *model.Finding) { f.CVE = nil }), finding("least", "1.0", "a-2", "unknown", "3"),
		finding("some", "1.0", "a-3", "high", "1.1", fixedIn("1.1", "1.1")), finding("some", "1.0", "a-4", "high", ""),
		finding("bad", "1.0", "MAL-2026-1", "critical", "", func(f *model.Finding) { f.Malicious = true; f.CVE = nil })))
	a := answerTo(b)
	a.Batches = []Batch{everything(b)}
	a.Batches[0].SiteCount = 1
	out, _, err := ClientReport(b, a, nil)
	plain := strings.ReplaceAll(string(out), `\`, "")
	for _, want := range []string{"| nofix (plugin) | 1.0 | none known | possible vulnerability", "| least (plugin) | 1.0 | 3 or newer, still to be confirmed | possible vulnerability",
		"| some (plugin) | 1.0 | 1.1 (for some no fix is known) | ", "severity not rated", "| bad (plugin) | 1.0 | none: it has to be removed | harmful software"} {
		if err != nil || !strings.Contains(plain, want) {
			t.Errorf("%v: no %q in\n%s", err, want, plain)
		}
	}
	if bad := regexp.MustCompile(`(?i)no fix listed|at least|informational|without a CVE|remove it`).FindString(plain); bad != "" {
		t.Errorf("%q in\n%s", bad, plain)
	}
}

// TestClientReportRefusesBriefs that hold less than was found, or nothing checked.
func TestClientReportRefusesBriefs(t *testing.T) {
	s := site("one", finding("forms", "1.0", "a-1", "critical", "1.1"))
	for _, min := range []string{"low", "medium", "high", "critical", "exploited"} {
		b, _ := Build(Input{Sites: []fleet.Site{s}, Now: now, MinSeverity: min})
		if _, _, err := ClientReport(b, answerTo(b), nil); err == nil || !strings.Contains(err.Error(), "--min-severity") {
			t.Errorf("%s: %v", min, err)
		}
	}
	if _, _, err := ClientReport(build(s), answerTo(build(s)), nil); err != nil {
		t.Error(err)
	}
}

// TestClientSentencesFollowFromTheData goes through all states of the checks. What was
// compared is worked out here from the inventory alone.
func TestClientSentencesFollowFromTheData(t *testing.T) {
	const none = "No known vulnerabilities were found in what was checked."
	states := []string{"ok", "empty", "partial", "unreadable", "missing"}
	drafts, refused := 0, 0
	for _, core := range []string{"ok", "unreadable", "missing"} {
		for _, plugins := range states {
			for _, themes := range states {
				for _, composer := range []string{"ok", "empty", "partial", "unreadable", "missing", "skipped", "no data"} {
					for _, data := range []string{"both", "composer", "failed", "none"} {
						for _, open := range []bool{false, true} {
							s := site("one")
							inv := s.Inv
							inv.Themes[0].Version = ptr("4.0")
							set := func(i int, state string) (listed bool) {
								c := &inv.Checks[i]
								switch state {
								case "partial":
									c.Status, c.Reason, inv.Status = model.CheckPartial, ptr(model.ReasonUnreadable), model.StatusPartial
								case "unreadable":
									c.Status, c.Reason, inv.Status = model.CheckFailed, ptr(model.ReasonUnreadable), model.StatusPartial
								case "missing":
									c.Status, c.Reason, inv.Status = model.CheckFailed, ptr(model.ReasonNotFound), model.StatusPartial
								}
								return state == "ok" || state == "partial"
							}
							compared := map[string]bool{}
							wp, packages := data == "both", (data == "both" || data == "composer") && composer != "no data"
							compared["WordPress itself"] = set(0, core) && wp
							if core != "ok" {
								inv.WordPress.Version = nil
							}
							compared["the plugins"] = set(1, plugins) && wp
							compared["the themes"] = set(2, themes) && wp
							compared["Composer packages"] = set(3, composer) && packages
							if plugins != "ok" && plugins != "partial" {
								inv.Plugins = nil
							}
							if plugins == "empty" {
								inv.Plugins = []model.Plugin{}
							}
							if themes != "ok" && themes != "partial" {
								inv.Themes = nil
							}
							if themes == "empty" {
								inv.Themes = []model.Theme{}
							}
							switch composer {
							case "ok", "partial", "no data":
								inv.Composer = []model.ComposerPackage{{Name: "a/b", Version: "1.0"}}
							case "unreadable":
								inv.Composer = nil
							case "missing": // no composer.lock
								inv.Composer = nil
								inv.Checks[3].Status = model.CheckSkipped
							case "skipped":
								inv.Composer = nil
								inv.Checks[3].Status, inv.Checks[3].Reason = model.CheckSkipped, ptr(model.ReasonNotEnabled)
							}
							if !packages {
								inv.ComposerAdvisories = nil
							}
							if !wp {
								inv.Advisories = nil
							}
							switch data {
							case "failed":
								inv.Checks[4].Status, inv.Checks[4].Reason, inv.Status = model.CheckFailed, ptr(model.ReasonDeadline), model.StatusPartial
							case "none":
								inv.Checks[4].Status, inv.Checks[4].Reason, inv.Findings = model.CheckSkipped, ptr(model.ReasonNoDataset), nil
							}
							if open && compared["the plugins"] {
								inv.Findings = []model.Finding{finding("akismet", "5.3", "a-1", "high", "5.4")}
							}
							name := strings.Join([]string{"core " + core, "plugins " + plugins, "themes " + themes, "composer " + composer, "data " + data}, ", ")
							b := build(s)
							out, _, err := ClientReport(b, answerTo(b), nil)
							any := false
							for _, is := range compared {
								any = any || is
							}
							if (err == nil) != any {
								t.Fatalf("%s: compared %v, but %v", name, compared, err)
							}
							if err != nil {
								refused++
								continue
							}
							drafts++
							text := strings.ReplaceAll(string(out), `\`, "")
							_, checked, _ := strings.Cut(text, "## What was checked\n")
							checked, gaps, _ := strings.Cut(checked, "## What was not checked\n")
							_, claim, _ := strings.Cut(checked, "Compared with a public list of known vulnerabilities: ")
							claim, _, _ = strings.Cut(claim, "\n")
							for area, is := range compared {
								if strings.Contains(claim, area) != is {
									t.Fatalf("%s: %s compared %v, but the claim is %q", name, area, is, claim)
								}
							}
							if strings.Contains(text, none) != (len(inv.Findings) == 0) {
								t.Fatalf("%s: %d findings in\n%s", name, len(inv.Findings), text)
							}
							// What is not compared is named, with its cause.
							for area, state := range map[string]string{"plugins": plugins, "themes": themes} {
								want := map[string]string{"empty": "No " + area + " were found", "partial": "The check of the " + area + " could not be finished", "unreadable": "The " + area + " of the website could not be read", "missing": "The folder with the " + area + " was not found"}[state]
								if state == "empty" && !wp {
									want = ""
								}
								if !strings.Contains(text, want) || state == "missing" && strings.Contains(gaps, "The "+area+" of the website could not be read") {
									t.Fatalf("%s: no %q in\n%s", name, want, text)
								}
							}
							if want := map[string]string{"no data": "(Composer packages) were not checked", "skipped": "were not looked at", "unreadable": "packages that the website is built with (Composer packages) could not be read", "partial": "The check of the software packages"}[composer]; !strings.Contains(gaps, want) ||
								core != "ok" && !strings.Contains(gaps, "WordPress itself was not checked") || data == "composer" && !strings.Contains(gaps, "WordPress itself, the plugins and the themes were not compared") {
								t.Fatalf("%s: a gap is not named (%q)\n%s", name, want, text)
							}
						}
					}
				}
			}
		}
	}
	if drafts < 100 || refused < 100 {
		t.Errorf("%d drafts, %d refused", drafts, refused)
	}
}

// TestClientNothingCompared: versions that could not be compared are no check.
func TestClientNothingCompared(t *testing.T) {
	s := site("one")
	s.Inv.Plugins, s.Inv.Themes = s.Inv.Plugins[:1], nil
	s.Inv.Checks[2].Status, s.Inv.Checks[2].Reason, s.Inv.Status = model.CheckFailed, ptr(model.ReasonNotFound), model.StatusPartial
	s.Inv.Advisories.Undetermined = []model.ComponentRef{{ComponentType: "core", Slug: "wordpress"}, {ComponentType: "plugin", Slug: "akismet"}}
	b := build(s)
	if _, _, err := ClientReport(b, answerTo(b), nil); err == nil {
		t.Error("a report although no version could be compared")
	}
	s.Inv.Advisories.Undetermined = s.Inv.Advisories.Undetermined[:1]
	b = build(s)
	out, _, err := ClientReport(b, answerTo(b), nil)
	if err != nil || !strings.Contains(string(out), "could not be compared") {
		t.Errorf("%v\n%s", err, out)
	}
}

// TestClientNamesOnlyWhatWasCompared: a kind of software is named only when one of it
// had a version that was compared.
func TestClientNamesOnlyWhatWasCompared(t *testing.T) {
	claim := func(s fleet.Site) (string, error) {
		b := build(s)
		out, _, err := ClientReport(b, answerTo(b), nil)
		_, c, _ := strings.Cut(string(out), "vulnerabilities: ")
		c, _, _ = strings.Cut(c, ".")
		return c, err
	}
	// The version of WordPress unknown, no plugins, one theme with a finding.
	s := site("one", finding("astra", "1.0", "a-1", "high", "1.1", func(f *model.Finding) { f.ComponentType = model.ComponentTheme; f.EntryID = nil }))
	s.Inv.WordPress.Version, s.Inv.Plugins = nil, nil
	s.Inv.Themes[0].Version = ptr("1.0")
	s.Inv.Checks[0].Status, s.Inv.Checks[0].Reason, s.Inv.Status = model.CheckFailed, ptr(model.ReasonUnreadable), model.StatusPartial
	s.Inv.Checks[1].Status, s.Inv.Checks[1].Reason = model.CheckFailed, ptr(model.ReasonUnreadable)
	s.Inv.Advisories.Undetermined = []model.ComponentRef{{ComponentType: model.ComponentCore, Slug: "wordpress"}}
	if c, err := claim(s); err != nil || c != "the themes" {
		t.Errorf("%q, %v", c, err)
	}
	// No plugin with a version, and a theme without one.
	s = site("two")
	for i := range s.Inv.Plugins {
		s.Inv.Plugins[i].Version = nil
	}
	s.Inv.Themes[0].Version = nil
	if c, err := claim(s); err != nil || c != "WordPress itself" {
		t.Errorf("%q, %v", c, err)
	}
	// A plugin whose version could not be compared is not one that was.
	s = site("three")
	s.Inv.Plugins, s.Inv.Themes = s.Inv.Plugins[:1], nil
	s.Inv.Advisories.Undetermined = []model.ComponentRef{{ComponentType: model.ComponentPlugin, Slug: "akismet"}}
	if c, err := claim(s); err != nil || c != "WordPress itself" {
		t.Errorf("%q, %v", c, err)
	}
}
