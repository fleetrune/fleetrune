package brief

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
)

// answerTo makes a complete answer: one batch of updates and one of the rest.
func answerTo(b *Brief) *Answer {
	a := &Answer{Format: AnswerFormat, Version: AnswerVersion, BriefID: b.ID, Summary: "Start at the top.", Batches: []Batch{}, Coverage: []Covered{},
		Totals: AnswerTotals{b.Totals.Sites, b.Totals.Findings, b.Totals.Open, b.Totals.Accepted, b.Totals.KnownExploited}}
	update, other := Batch{Title: "Updates", Action: ActionUpdate, Text: "Update these."}, Batch{Title: "No fix", Action: ActionInvestigate, Text: "Look at these."}
	on := map[*Batch]map[string]bool{&update: {}, &other: {}}
	for i := range b.Findings {
		f := &b.Findings[i]
		to := &update
		for _, in := range f.Installed {
			if in.AcceptedUntil == "" && in.FixedVersion == nil || f.Malicious {
				to = &other
			}
		}
		if open := f.openSites(); len(open) > 0 {
			to.Findings = append(to.Findings, f.ID)
			for _, s := range open {
				on[to][s] = true
			}
		}
	}
	for _, x := range []*Batch{&update, &other} {
		if x.SiteCount = len(on[x]); len(x.Findings) > 0 {
			a.Batches = append(a.Batches, *x)
		}
	}
	for _, w := range b.Coverage.Warnings {
		a.Coverage = append(a.Coverage, Covered{w.ID, w.Count})
	}
	return a
}

// small is a brief of two sites with a finding on both, one without a fix, one
// accepted on one site and malware.
func small() *Brief {
	s := []model.Finding{finding("shop", "1.0", "a-1", "critical", "1.2", func(f *model.Finding) { f.CVSS = ptr(9.8) }), finding("nofix", "2.0", "a-2", "high", "")}
	bad := finding("evil/package", "3.0", "MAL-1", "critical", "", func(f *model.Finding) { f.ComponentType, f.Malicious, f.CVE = "composer", true, nil })
	acc := finding("seo", "4.0", "a-3", "low", "4.1", func(f *model.Finding) { f.Accepted = &model.Acceptance{Reason: "x", Expires: "2027-01-01"} })
	one, two := site("one", append(s, bad, acc)...), site("two", s...)
	two.Inv.Advisories.Stale = true
	return build(one, two)
}

func TestCheckAcceptsACompleteAnswer(t *testing.T) {
	for _, b := range []*Brief{small(), build(testFleet(t)...), build(site("nothing")), build(synthetic(30)...)} {
		a := answerTo(b)
		data, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		again, err := DecodeAnswer(data)
		if err != nil || !reflect.DeepEqual(a, again) {
			t.Fatalf("DecodeAnswer: %v", err)
		}
		if p := Check(b, again); len(p) > 0 {
			t.Errorf("%v", p)
		}
	}
}

func TestCheckFindsWhatIsWrong(t *testing.T) {
	b := small()
	slugs := map[string]*Finding{}
	for i := range b.Findings {
		slugs[b.Findings[i].Slug] = &b.Findings[i]
	}
	shop, nofix, evil, seo := slugs["shop"].ID, slugs["nofix"].ID, slugs["evil/package"].ID, slugs["seo"].ID
	one := slugs["evil/package"].Installed[0].Sites[0]
	two := "site-01"
	if one == two {
		two = "site-02"
	}
	for _, tc := range []struct {
		name   string
		change func(a *Answer)
		want   string // "" = it passes
	}{
		{"nothing", func(a *Answer) {}, ""},
		{"another brief", func(a *Answer) { a.BriefID = "b-000000000000" }, "another brief"},
		{"total", func(a *Answer) { a.Totals.Open++ }, "totals.open is 6, but the brief has 5"},
		{"total of sites", func(a *Answer) { a.Totals.Sites = 1 }, "totals.sites is 1"},
		{"accepted total", func(a *Answer) { a.Totals.Accepted = 0 }, "totals.accepted is 0, but the brief has 1"},
		{"invented finding", func(a *Answer) { a.Batches[0].Findings = append(a.Batches[0].Findings, "f-12345678") }, `finding "f-12345678" is not in the brief`},
		{"finding twice", func(a *Answer) { a.Batches[0].Findings = append(a.Batches[0].Findings, shop) }, "listed twice"},
		{"finding left out", func(a *Answer) { a.Batches = a.Batches[:1] }, nofix + " (nofix, high) is in no batch for site-01, site-02"},
		{"invented site", func(a *Answer) { a.Batches[0].Sites = []string{"site-01", "site-02", "site-99"} }, `site "site-99" is not in the brief`},
		{"all sites listed", func(a *Answer) { a.Batches[0].Sites = []string{"site-01", "site-02"} }, ""},
		{"site left out", func(a *Answer) { a.Batches[0].Sites, a.Batches[0].SiteCount = []string{"site-01"}, 1 }, shop + " (shop, critical) is in no batch for site-02"},
		{"site twice", func(a *Answer) { a.Batches[0].Sites = []string{"site-01", "site-02", "site-01"} }, "site-01 is listed twice"},
		{"site without it", func(a *Answer) {
			a.Batches = append(a.Batches, Batch{Title: "x", Action: ActionRemove, Findings: []string{evil}, Sites: []string{one, two}, SiteCount: 1, Text: "x"})
			a.Batches[1].Findings = []string{nofix}
		}, "none of its findings is open on " + two},
		{"split over batches", func(a *Answer) {
			a.Batches[0].Sites, a.Batches[0].SiteCount = []string{"site-01"}, 1
			a.Batches = append(a.Batches, Batch{Title: "x", Action: ActionUpdate, Findings: []string{shop}, Sites: []string{"site-02"}, SiteCount: 1, Text: "x"})
		}, ""},
		{"in two batches", func(a *Answer) {
			a.Batches = append(a.Batches, Batch{Title: "x", Action: ActionUpdate, Findings: []string{shop}, SiteCount: 2, Text: "x"})
		}, "is already in batch 1 for site-01, site-02"},
		{"count of sites", func(a *Answer) { a.Batches[0].SiteCount = 7 }, "site_count is 7, but its findings are open on 2 sites"},
		{"accepted in a batch", func(a *Answer) { a.Batches[0].Findings = append(a.Batches[0].Findings, seo) }, seo + " (seo, low) is accepted on every site"},
		{"update without a fix", func(a *Answer) { a.Batches[1].Action = ActionUpdate }, "no fixed version is listed for " + nofix},
		{"update of malware", func(a *Answer) { a.Batches[1].Action = ActionUpdate }, evil + " (evil/package, critical) is itself malware"},
		{"warning left out", func(a *Answer) { a.Coverage = []Covered{} }, "the warning old_data (1) is left out"},
		{"warning with another count", func(a *Answer) { a.Coverage[0].Count = 2 }, "the count of old_data is 2, but the brief has 1"},
		{"invented warning", func(a *Answer) { a.Coverage = append(a.Coverage, Covered{"all_good", 1}) }, `"all_good" is not a warning`},
		{"warning twice", func(a *Answer) { a.Coverage = append(a.Coverage, a.Coverage[0]) }, "listed twice"},
		{"versions of the brief", func(a *Answer) { a.Batches[0].Text = "From v1.0 to 1.2. Score 9.8, WordPress 6.7.1, until 2026-12-31." }, ""},
		{"invented version", func(a *Answer) { a.Batches[0].Text = "Update to 1.3." }, `batch 1: text names "1.3", which is no version or score in the brief`},
		{"version of another batch", func(a *Answer) { a.Batches[1].Text = "Wait for 1.2." }, `batch 2: text names "1.2"`},
		{"any version in the summary", func(a *Answer) { a.Summary = "Shop 1.2 first, seo 4.1 later." }, ""},
		{"invented version in the summary", func(a *Answer) { a.Summary = "Use 5.5.5-beta1." }, `summary names "5.5.5-beta1"`},
		{"invented CVE", func(a *Answer) { a.Batches[0].Title = "Fix cve-2020-0001" }, `batch 1: title names "cve-2020-0001"`},
		{"its CVE", func(a *Answer) { a.Batches[0].Title = "Fix CVE-2026-1234 on site-01, see " + shop }, ""},
		{"invented ID in a text", func(a *Answer) { a.Summary = "See f-deadbeef on site-77." }, `summary names "site-77"`},
		{"web address", func(a *Answer) { a.Summary = "Read https://canary.example/x" }, "has a web address"},
	} {
		a := answerTo(b)
		tc.change(a)
		p := Check(b, a)
		if tc.want == "" && len(p) > 0 || tc.want != "" && !strings.Contains(strings.Join(p, "\n"), tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, p, tc.want)
		}
	}
}

func TestDecodeAnswerRefuses(t *testing.T) {
	good, _ := json.Marshal(answerTo(small()))
	for _, tc := range []struct{ name, data, want string }{
		{"empty", "", "not valid JSON"},
		{"broken", "{\n\n\"a\"", "not valid JSON (line 3)"},
		{"a list", "[]", "not an answer"},
		{"a brief", `{"format":"fleetrune-brief","version":"1.0"}`, "not an answer"},
		{"version", `{"format":"fleetrune-answer","version":"2.0"}`, `version must be "1.0"`},
		{"unknown field", strings.Replace(string(good), `"summary"`, `"note":"x","summary"`, 1), "note"},
		{"field left out", strings.Replace(string(good), `"summary":"Start at the top.",`, "", 1), "summary"},
		{"field twice", strings.Replace(string(good), `"summary"`, `"summary":"x","summary"`, 1), "summary"},
		{"other letter case", strings.Replace(string(good), `"summary"`, `"Summary"`, 1), "ummary"},
		{"null", strings.Replace(string(good), `"summary":"Start at the top."`, `"summary":null`, 1), "summary"},
		{"number as text", strings.Replace(string(good), `"sites":2`, `"sites":"2"`, 1), "sites"},
		{"more after it", string(good) + "{}", ""},
		{"empty text", strings.Replace(string(good), "Start at the top.", `\u200b `, 1), "summary is empty"},
		{"long text", strings.Replace(string(good), "Start at the top.", strings.Repeat("x", 4001), 1), "4,001 characters; the limit is 4,000"},
		{"action", strings.Replace(string(good), `"action":"update"`, `"action":"exploit"`, 1), "batch 1: action must be one of update, remove"},
		{"no finding", `{"format":"fleetrune-answer","version":"1.0","brief_id":"b","totals":{"sites":0,"findings":0,"open":0,"accepted":0,"known_exploited":0},"summary":"x","batches":[{"title":"x","action":"update","findings":[],"site_count":0,"text":"x"}],"coverage":[]}`, "batch 1: findings is empty"},
		{"no site", strings.Replace(string(good), `"site_count"`, `"sites":[],"site_count"`, 1), "batch 1: sites is empty"},
		{"batches null", strings.Replace(string(good), `"batches":`, `"batches":null,"x":`, 1), ""},
		{"not UTF-8", strings.Replace(string(good), "Start", "\xff", 1), "UTF-8"},
		{"too large", strings.Repeat(" ", MaxAnswerBytes) + string(good), "1 MiB"},
	} {
		if _, err := DecodeAnswer([]byte(tc.data)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
}

func TestDecodeRefuses(t *testing.T) {
	b := small()
	js, _ := b.JSON()
	good := string(js)
	remade := func(change func(*Brief)) string {
		c, err := Decode(js)
		if err != nil {
			t.Fatal(err)
		}
		change(c)
		c.ID = c.makeID()
		out, _ := c.JSON()
		return string(out)
	}
	for _, tc := range []struct{ name, data, want string }{
		{"an inventory", `{"schema_version":"1.0"}`, "not a FleetRune brief"},
		{"version", `{"format":"fleetrune-brief","version":"9"}`, `version must be "1.0"`},
		{"changed", strings.Replace(good, `"severity":"critical"`, `"severity":"low"`, 1), "was changed"},
		{"cut", good[:len(good)/2], "not valid JSON"},
		{"unknown field", strings.Replace(good, `"made_on"`, `"x":1,"made_on"`, 1), "x"},
		{"totals", remade(func(b *Brief) { b.Totals.Open++ }), "totals"},
		{"site twice", remade(func(b *Brief) { b.Sites[1].ID = b.Sites[0].ID }), "list of sites"},
		{"finding twice", remade(func(b *Brief) { b.Findings[1].ID = b.Findings[0].ID }), "list of findings"},
		{"finding on no site", remade(func(b *Brief) { b.Findings[0].Installed = nil }), ""},
		{"unknown site", remade(func(b *Brief) { b.Findings[0].Installed[0].Sites = []string{"site-77"} }), "not in the list"},
	} {
		if _, err := Decode([]byte(tc.data)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
	// An editor that formats the file changes nothing in it.
	var v any
	_ = json.Unmarshal(js, &v)
	pretty, _ := json.MarshalIndent(b, "", "\t")
	if _, err := Decode(pretty); err != nil {
		t.Errorf("other whitespace: %v", err)
	}
}

// TestWorkList: facts are from the brief, names only where they are asked for,
// and the text of the answer cannot change the terminal or the page.
func TestWorkList(t *testing.T) {
	b, names := Build(Input{Sites: testFleet(t), Now: now, Program: "1.2.3"})
	a := answerTo(b)
	a.Summary = "First \x1b[31m site-01\x1b[0m\u202e | <b>**x**</b>"
	a.Batches[0].Title = "# Title\n## Two"
	for _, markdown := range []bool{false, true} {
		without := string(WorkList(b, a, nil, markdown, report.Options{Width: 100}))
		with := string(WorkList(b, a, names, markdown, report.Options{Width: 100}))
		for _, name := range names {
			if strings.Contains(without, name) {
				t.Errorf("markdown %v: the name %q without names", markdown, name)
			}
		}
		for _, out := range []string{without, with} {
			if strings.ContainsAny(out, "\x1b\u202e") {
				t.Errorf("markdown %v: control characters", markdown)
			}
			for _, want := range []string{"contact-form-7", "5.3.1", "at least 5.3.2", "CVE-2020-35489", "no fix listed", "written by an AI assistant", "synthetic test attribution"} {
				if !strings.Contains(strings.ReplaceAll(out, "\n  ", " "), want) {
					t.Errorf("markdown %v: no %q in\n%s", markdown, want, out)
				}
			}
		}
		if strings.Contains(with, "site-0") || !strings.Contains(with, "Bäckerei Müller") {
			t.Errorf("markdown %v: IDs left or names missing:\n%s", markdown, with)
		}
		if markdown && (strings.Contains(without, "<b>") || strings.Contains(without, "\n## Two")) {
			t.Errorf("the answer writes Markdown:\n%s", without)
		}
	}
}

// TestWorkListAdvice covers what stands behind the arrow.
func TestWorkListAdvice(t *testing.T) {
	fix := func(id, to, updateTo string) model.Finding {
		f := finding("shop", "1.0", id, "high", to)
		if updateTo != "" {
			f.UpdateTo = &updateTo
		}
		return f
	}
	for _, tc := range []struct {
		fs   []model.Finding
		want string
	}{
		{[]model.Finding{fix("a", "1.2", ""), fix("b", "1.10", "")}, "shop (plugin) 1.0 -> at least 1.10\n"},
		{[]model.Finding{fix("a", "1.2", "1.10"), fix("b", "1.10", "1.10")}, "shop (plugin) 1.0 -> 1.10\n"},
		{[]model.Finding{fix("a", "1.2", "1.2"), fix("b", "", "")}, "shop (plugin) 1.0 -> 1.2 (some findings have no fix)\n"},
		{[]model.Finding{fix("b", "", "")}, "shop (plugin) 1.0 -> no fix listed\n"},
		{[]model.Finding{finding("shop", "1.0", "a", "high", "1.2", func(f *model.Finding) { f.Malicious = true })}, "shop (plugin) 1.0 -> malicious package: remove it\n"},
		{[]model.Finding{finding("shop", "1.0", "a", "high", "1.2", func(f *model.Finding) { f.Confidence = model.ConfidenceLow })}, "note: maybe another product with this name\n"},
	} {
		b := build(site("one", tc.fs...))
		a := answerTo(b)
		a.Batches = []Batch{{Title: "x", Action: ActionInvestigate, SiteCount: 1, Text: "x"}}
		for _, f := range b.Findings {
			a.Batches[0].Findings = append(a.Batches[0].Findings, f.ID)
		}
		if p := Check(b, a); len(p) > 0 {
			t.Fatal(p)
		}
		if got := string(WorkList(b, a, nil, false, report.Options{Width: 100})); !strings.Contains(got, tc.want) {
			t.Errorf("no %q in\n%s", tc.want, got)
		}
	}
}

// FuzzAnswer: no input makes the checker or the work list fail, and a work list
// never has control characters.
func FuzzAnswer(f *testing.F) {
	b := small()
	for _, x := range []*Answer{answerTo(b), answerTo(build(testFleet(f)...))} {
		data, _ := json.Marshal(x)
		f.Add(data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		a, err := DecodeAnswer(data)
		if err != nil || len(Check(b, a)) > 0 {
			return
		}
		for _, markdown := range []bool{false, true} {
			out := string(WorkList(b, a, Names{"site-01": "one", "site-02": "two"}, markdown, report.Options{Width: 80}))
			if strings.ContainsFunc(out, func(r rune) bool { return r != '\n' && r < 0x20 || r == 0x7f }) {
				t.Fatalf("control characters in %q", out)
			}
		}
	})
}

// TestCheckLargeFleet: many batches for many sites do not take long, and each
// difference is one problem.
func TestCheckLargeFleet(t *testing.T) {
	b := build(synthetic(300)...)
	a := answerTo(b)
	a.Batches = nil
	for i := range b.Findings {
		f := &b.Findings[i]
		for _, s := range f.openSites()[:1] {
			a.Batches = append(a.Batches, Batch{Title: fmt.Sprint(i), Action: ActionUpdate, Findings: []string{f.ID}, Sites: []string{s}, SiteCount: 1, Text: "x"})
		}
	}
	p := Check(b, a)
	want := len(slices.DeleteFunc(slices.Clone(b.Findings), func(f Finding) bool { return len(f.openSites()) == 1 }))
	if len(p) != want {
		t.Errorf("%d problems, want %d", len(p), want)
	}
}

func TestAnswerBelowUpdateTo(t *testing.T) {
	f := finding("acme-forms", "1.0", "a-1", "high", "1.5.0", func(f *model.Finding) { f.UpdateTo = ptr("2.3.2") })
	b := build(site("one", f))
	for _, tc := range []struct {
		text string
		bad  bool
	}{
		{"Update acme-forms to 1.5.0, that is enough", true},
		{"Upgrade to v1.5.0.", true},
		{"Version 1.5.0 should be fine.", true},
		{"Updating acme-forms to 1.5.0 fixes the issue.", true},
		{"Acme Forms version 1.5.0 is safe.", true},
		{"For Acme Forms, 1.5.0 will resolve this.", true},
		{"Acme-forms 1.5.0 should be enough.", true},
		{"Update to 2.3.2 (1.5.0 is not enough).", false},
		{"Acme Forms 1.5.0 does not fix this.", false},
		{"Acme Forms 1.5.0 is not safe.", false},
		{"Acme Forms 1.5.0 is installed. Update to 2.3.2 to fix it.", false},
		{"Updating acme-forms from 1.5.0 to 2.3.2 fixes this.", false},
		{"Other Forms 1.5.0 should be fine.", false},
		{"1.5.0 is enough.", true},
		{"Acme-forms 1.5.0 is sufficient.", true},
		{"1.5.0 is enough for testing only.", false},
		{"Update acme-forms to 2.3.2.", false},
		{"1.5.0 is not enough. Update to 2.3.2.", false},
		{"Do not update acme-forms to 1.5.0.", false},
		{"Update acme-forms from 1.5.0 to 2.3.2.", false},
	} {
		a := answerTo(b)
		a.Batches[0].Text = tc.text
		got := Check(b, a)
		if (len(got) > 0) != tc.bad || tc.bad && !strings.Contains(strings.Join(got, " "), "2.3.2") {
			t.Errorf("%s: %v", tc.text, got)
		}
	}
}

func TestAnswerClaimWithNotice(t *testing.T) {
	f := finding("acme-forms", "1.0", "a-1", "high", "1.5.0", func(f *model.Finding) { f.UpdateTo = ptr("2.3.2") })
	b := build(site("one", f, finding("acme-forms", "1.0", "a-2", "unknown", "3.0")))
	a := answerTo(b)
	a.Summary = "Updating Acme Forms to 1.5.0 fixes this."
	if got := Check(b, a); !strings.Contains(strings.Join(got, " "), "2.3.2") {
		t.Errorf("notice hid target: %v", got)
	}
}
