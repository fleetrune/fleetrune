package brief

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/fleet"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
)

// row is a line of a work list in Markdown.
type row struct {
	component, installed, update string
	findings, sites              []string
}

// rows reads the tables of a work list back, the way a reader does: what stands
// in one line belongs together.
func rows(t *testing.T, list []byte) []row {
	t.Helper()
	var out []row
	for _, line := range strings.Split(string(list), "\n") {
		cells := strings.Split(strings.Trim(line, "| "), " | ")
		if !strings.HasPrefix(line, "| ") || len(cells) != 5 || cells[0] == "Component" || strings.HasPrefix(cells[0], "---") {
			continue
		}
		plain := func(s string) string { return strings.ReplaceAll(s, `\`, "") }
		r := row{component: plain(cells[0]), installed: plain(cells[1]), update: plain(cells[2]), sites: strings.Split(plain(cells[4]), ", ")}
		for _, f := range strings.Split(plain(cells[3]), "; ") {
			r.findings = append(r.findings, idsIn(f)[0].id)
		}
		out = append(out, r)
	}
	return out
}

func fixedIn(to, updateTo string, change ...func(*model.Finding)) func(*model.Finding) {
	return func(f *model.Finding) {
		f.FixedVersion = &to
		if updateTo != "" {
			f.UpdateTo = &updateTo
		}
		for _, c := range change {
			c(f)
		}
	}
}

func cveIs(cve string) func(*model.Finding) { return func(f *model.Finding) { f.CVE = &cve } }

func everything(b *Brief) Batch {
	x := Batch{Title: "All", Action: ActionInvestigate, Text: "Look."}
	for i := range b.Findings {
		if len(b.Findings[i].openSites()) > 0 {
			x.Findings = append(x.Findings, b.Findings[i].ID)
		}
	}
	return x
}

func listOf(t *testing.T, b *Brief, names Names, batches ...Batch) []row {
	t.Helper()
	a := answerTo(b)
	a.Batches = batches
	return rows(t, WorkList(b, a, names, true, report.Options{Width: 100}))
}

// TestTargetHoldsForItsSites: two sites with the same version, scanned with
// datasets of different days, need different updates.
func TestTargetHoldsForItsSites(t *testing.T) {
	b, names := Build(Input{Now: now, Sites: []fleet.Site{
		site("early", finding("forms", "2.0.0", "a-1", "high", "", cveIs("CVE-2026-91001"), fixedIn("2.0.1", "2.0.1"))),
		site("late", finding("forms", "2.0.0", "a-1", "high", "", cveIs("CVE-2026-91001"), fixedIn("2.0.1", "2.4.0")),
			finding("forms", "2.0.0", "a-2", "high", "", cveIs("CVE-2026-91002"), fixedIn("2.4.0", "2.4.0"))),
	}})
	got := map[string]string{}
	for _, r := range listOf(t, b, names, everything(b)) {
		for _, s := range r.sites {
			got[s] += r.update
		}
	}
	if got["early"] != "2.0.1" || got["late"] != "2.4.0" {
		t.Errorf("targets %v, want early 2.0.1 and late 2.4.0", got)
	}
}

// TestTargetHoldsForItsFindings: update_to does not speak for an informational
// notice, so a notice with a later fix is not cleared by it.
func TestTargetHoldsForItsFindings(t *testing.T) {
	b := build(site("one", finding("forms", "2.0.0", "a-1", "high", "", cveIs("CVE-2026-91001"), fixedIn("2.0.1", "2.0.1")),
		finding("forms", "2.0.0", "a-2", "unknown", "", cveIs("CVE-2026-91002"), fixedIn("3.0.0", ""))))
	for _, r := range listOf(t, b, nil, everything(b)) {
		if slices.Contains(r.findings, "CVE-2026-91002") && r.update == "2.0.1" {
			t.Errorf("2.0.1 as the target of a notice that 3.0.0 fixes: %+v", r)
		}
	}
}

// TestAcceptedElsewhereIsNotOpen: what is accepted on one site only does not
// stand in the list for that site.
func TestAcceptedElsewhereIsNotOpen(t *testing.T) {
	accepted := func(f *model.Finding) { f.Accepted = &model.Acceptance{Reason: "x", Expires: "2027-03-01"} }
	first := finding("forms", "2.0.0", "a-1", "high", "", cveIs("CVE-2026-91001"), fixedIn("2.0.1", "2.4.0"))
	b, names := Build(Input{Now: now, Sites: []fleet.Site{
		site("zq-a", first, finding("forms", "2.0.0", "a-2", "high", "", cveIs("CVE-2026-91002"), fixedIn("2.4.0", "2.4.0"))),
		site("zq-b", first, finding("forms", "2.0.0", "a-2", "high", "", cveIs("CVE-2026-91002"), fixedIn("2.4.0", "2.4.0"), accepted)),
	}})
	for _, r := range listOf(t, b, names, everything(b)) {
		if slices.Contains(r.findings, "CVE-2026-91002") && slices.Contains(r.sites, "zq-b") {
			t.Errorf("accepted on zq-b, but listed there: %+v", r)
		}
	}
}

// TestWorkListIsTheOpenPairs is the property behind the three tests above: the
// pairs of a finding and a site in a work list are the open ones that its batch
// covers, and no target is too low for any of them.
func TestWorkListIsTheOpenPairs(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	versions := []string{"1.0", "1.1", "2.0.0"}
	fixes := []string{"", "2.0.1", "2.4.0", "3.0.0"}
	for range 300 {
		var sites []fleet.Site
		for s := range 1 + r.Intn(5) {
			var fs []model.Finding
			for p := range 3 {
				version, later := versions[r.Intn(len(versions))], r.Intn(3) // how new the data was
				high := ""
				for pass := range 2 { // the second one knows the highest fix
					rnd := rand.New(rand.NewSource(int64(p*31 + s)))
					for a := range 1 + later {
						fixed, notice := fixes[(a+p+rnd.Intn(2))%len(fixes)], (a+p)%4 == 3
						if pass == 0 {
							if !notice && fixed != "" {
								high = advisory.HigherVersion("plugin", fixed, high)
							}
							continue
						}
						f := finding(fmt.Sprintf("plugin-%d", p), version, fmt.Sprintf("a-%d%d", p, a), "high", fixed, cveIs(fmt.Sprintf("CVE-2026-9%d%02d", p, a)))
						switch {
						case notice:
							f.Severity = "unknown"
						case fixed != "" && s%2 == 0:
							f.UpdateTo = ptr(high)
						}
						switch expires := fmt.Sprintf("2026-12-%02d", 10+r.Intn(12)); r.Intn(4) {
						case 0:
							f.Accepted = &model.Acceptance{Reason: "x", Expires: expires}
						case 1:
							f.ExpiredAcceptance = &model.Acceptance{Reason: "x", Expires: "2026-12-01"}
						}
						fs = append(fs, f)
					}
				}
			}
			sites = append(sites, site(fmt.Sprintf("s%d", s), fs...))
		}
		b := build(sites...)
		// Some of the findings, on some of the sites.
		batch, want := Batch{Title: "x", Action: ActionInvestigate, Text: "x"}, map[string]int{}
		if r.Intn(2) == 0 {
			for _, s := range b.Sites[:1+r.Intn(len(b.Sites))] {
				batch.Sites = append(batch.Sites, s.ID)
			}
		}
		fixed := map[string]string{} // finding and site -> the fix it needs
		for i := range b.Findings {
			f := &b.Findings[i]
			if len(f.openSites()) == 0 || r.Intn(4) == 0 {
				continue
			}
			batch.Findings = append(batch.Findings, f.ID)
			for _, in := range f.Installed {
				for _, s := range in.Sites {
					if in.AcceptedUntil == "" && (batch.Sites == nil || slices.Contains(batch.Sites, s)) {
						want[*f.CVE+" "+s]++
						if in.FixedVersion != nil {
							fixed[*f.CVE+" "+s] = *in.FixedVersion
						}
					}
				}
			}
		}
		if len(batch.Findings) == 0 {
			continue
		}
		got := map[string]int{}
		for _, x := range listOf(t, b, nil, batch) {
			for _, f := range x.findings {
				for _, s := range x.sites {
					pair := f + " " + s
					got[pair]++
					target := reTextNumbers.FindString(x.update)
					if need := fixed[pair]; need != "" && advisory.HigherVersion("plugin", target, need) != target {
						t.Fatalf("%s needs %s, and the list says %q", pair, need, x.update)
					}
				}
			}
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("pairs in the list and open pairs differ\n got %v\nwant %v", got, want)
		}
	}
}

func TestWhatATextMayName(t *testing.T) {
	uuid := func(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }
	one := site("one", finding("forms", "1.0-beta1-2", uuid(1), "high", "", cveIs("CVE-2026-91001"), fixedIn("2.0.1", "2.0.1")))
	two := site("two", finding("forms", "1.1", uuid(1), "high", "", cveIs("CVE-2026-91001"), fixedIn("2.0.1", "2.0.1")),
		finding("shop", "6.5-beta1-57700", uuid(2), "high", "", cveIs("CVE-2026-91002"), fixedIn("6.5.1", "6.5.1")),
		finding("cart", "1.0.0-beta+20240101", uuid(3), "high", "", cveIs("CVE-2026-91003"), fixedIn("2.2-rc", "2.2-rc")))
	two.Inv.WordPress.Version = ptr("6.6.2")
	b, names := Build(Input{Sites: []fleet.Site{one, two}, Now: now})
	id := map[string]string{}
	for i, n := range names {
		id[n] = i
	}
	finding := map[string]string{}
	for _, f := range b.Findings {
		finding[f.Slug] = f.ID
	}
	answer := func(text string) *Answer {
		a := answerTo(b)
		a.Batches = []Batch{
			{Title: "First", Action: ActionUpdate, Findings: []string{finding["forms"]}, Sites: []string{id["one"]}, SiteCount: 1, Text: text},
			{Title: "Rest", Action: ActionUpdate, Findings: []string{finding["forms"], finding["shop"], finding["cart"]}, Sites: []string{id["two"]}, SiteCount: 1, Text: "Update."},
		}
		return a
	}
	for _, tc := range []struct {
		text, want string // "" = it passes
	}{
		{"Only " + id["one"] + " and " + finding["forms"] + ", see " + uuid(1) + ".", ""},
		{"On " + id["two"] + " too.", "names \"" + id["two"]},
		{"Same as " + finding["shop"] + ".", "names \"" + finding["shop"]},
		{"See 12345678-1234-4234-8234-123456789abc.", "12345678-1234"},
		{"See " + uuid(2) + ".", uuid(2)[:20]},
		{"See MAL-2026-1234.", "MAL-2026-1234"},
		{"See PKSA-abcd-efgh-ijkl.", "PKSA-abcd"},
		{"It is CVE\u20112026\u201199999.", "99999"},
		{"It is CVE\u20132026\u201399999.", "99999"},
		{"It is CVE\u20112026\u201191001.", ""},
		{"Also site\u201199.", "99"},
		{"Update to 5.10.2026.", "5.10.2026"},
		{"Update to 3.1.2024 now.", "3.1.2024"},
		{"Done by 2026-12-31.", ""},
		{"Needs 6.6.2.", "6.6.2"},
		{"It has 1.1.", "1.1"},
		{"It has 6.7.1.", ""},
		{"Update to 2\uff0e0\uff0e9", "2.0.9"},
		{"Log in at evil-example.com/login first.", "web address"},
		{"Write to mailto:x@evil.example", "web address"},
		{"Write to x@evil.example", "web address"},
		{"Open http:evil.example", "web address"},
		{"See the readme.txt, then wp-admin/update-core.php and/or the log.", ""},
		{"It has 1.0-beta1-2. Update it to 2.0.1, score 7.5-ish.", "7.5"},
		{"It has 1.0-beta1-2, then 2.0.1.", ""},
		{"From 1.0-beta1-2\u20132.0.1.", ""},
		{"It has 1.0-beta1-3.", "1.0-beta1-3"},
	} {
		got := strings.Join(Check(b, answer(tc.text)), "\n")
		if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
			t.Errorf("%q: %q, want %q", tc.text, got, tc.want)
		}
	}
	// Every version of the brief can be quoted, also at the end of a sentence.
	for _, f := range b.Findings {
		for _, in := range f.Installed {
			for _, v := range []string{in.Version, *in.FixedVersion} {
				for _, form := range []string{"It has %s installed.", "It has %s. Update it.", "It has %s.", "(%s)", "v%s"} {
					a := answer("Update.")
					a.Summary = fmt.Sprintf(form, v)
					if p := Check(b, a); len(p) > 0 {
						t.Errorf("%q: %v", a.Summary, p)
					}
				}
			}
		}
	}
	// A name is filled in also where the ID has another hyphen.
	a := answer("Start with site\u2011" + strings.TrimPrefix(id["one"], "site-") + ".")
	if p := Check(b, a); len(p) > 0 {
		t.Fatal(p)
	}
	if out := string(WorkList(b, a, names, false, report.Options{Width: 100})); !strings.Contains(out, "Start with one.") {
		t.Errorf("the name is not filled in:\n%s", out)
	}
}

func TestBlankTexts(t *testing.T) {
	for _, s := range []string{"\u3164", "\u2800", "\u200b", "\uffa0 \u115f", "--"} {
		a := answerTo(small())
		a.Batches[0].Title = s
		if err := a.validate(); err == nil {
			t.Errorf("%+q passes as a title", s)
		}
	}
}

func TestWarningsAboutDates(t *testing.T) {
	future, soon, later := site("future"), site("soon", finding("shop", "1.0", "a-1", "high", "1.2", func(f *model.Finding) {
		f.Accepted = &model.Acceptance{Reason: "x", Expires: "2027-01-14"}
	})), site("later", finding("shop", "1.0", "a-1", "high", "1.2", func(f *model.Finding) {
		f.Accepted = &model.Acceptance{Reason: "x", Expires: "2027-01-15"}
	}))
	future.Inv.CollectedAt = "2099-01-01T00:00:00Z"
	b, names := Build(Input{Sites: []fleet.Site{future, soon, later}, Now: now})
	for id, want := range map[string]string{"scan_in_future": "future", "acceptance_ends_soon": "soon"} {
		if w := warning(b, id); w == nil || w.Count != 1 || names[w.Sites[0]] != want {
			t.Errorf("%s: %+v, want %s", id, w, want)
		}
	}
}

func TestExploitedDateIsThatOfTheList(t *testing.T) {
	b := build(site("one", finding("shop", "1.0", "a-1", "high", "1.2", func(f *model.Finding) {
		f.KnownExploited = &model.Exploited{CVE: "CVE-2026-1234", DateAdded: "2026-12-01"}
	})))
	if out := string(b.Markdown()); !strings.Contains(out, "on the list since 2026-12-01") {
		t.Errorf("reads as the first day of the attacks:\n%s", out)
	}
}

func TestFreeTextInAdvisoryIDs(t *testing.T) {
	for id, want := range map[string]bool{
		"00000000-0000-4000-8000-000000000001": true, "GHSA-abcd-2345-wxyz": true, "PKSA-abcd-1234-wxyz": true, "MAL-2026-1234": true, "CVE-2026-1234": true,
		"dev-zqacme": false, "acme-2026-1": false, "GHSA-zqacme": false, "zqacme": false,
	} {
		if got := safeAdvisoryID(id) != nil; got != want {
			t.Errorf("%s passes: %v, want %v", id, got, want)
		}
	}
}

// TestNamesOfTheSameLabel: which inventory a name belongs to does not depend on
// the order in which the files were given.
func TestNamesOfTheSameLabel(t *testing.T) {
	load := func(x ...fleet.Site) map[string]string {
		x[0].Name, x[1].Name = "Acme", "Acme (2)" // as fleet.Load does
		b, names := Build(Input{Sites: x, Now: now})
		if warning(b, WarnSameName) == nil {
			t.Error("no warning about the same name")
		}
		out := map[string]string{}
		for _, s := range b.Sites {
			out[*s.WordPress] = names[s.ID]
		}
		return out
	}
	two := func() (a, b fleet.Site) {
		a, b = site("Acme"), site("Acme")
		a.Path, b.Path, b.Inv.WordPress.Version = "/x/new.json", "/x/Acme.json", ptr("6.6")
		b.Inv.Label = nil // named after its file
		return a, b
	}
	a, b := two()
	first := load(a, b)
	a, b = two()
	if second := load(b, a); fmt.Sprint(first) != fmt.Sprint(second) {
		t.Errorf("names swap with the order of the files: %v and %v", first, second)
	}
}

func TestDataOfSitesWithoutComposer(t *testing.T) {
	with, without := site("with"), site("without")
	without.Inv.Composer = nil
	b := build(with, without)
	for _, d := range b.Data {
		if want := map[string]int{"wordpress": 2, "composer": 1, "exploited": 2}[d.Covers]; d.Sites != want {
			t.Errorf("%s: %d sites, want %d", d.Covers, d.Sites, want)
		}
	}
}

// TestDoubts: advice that is plainly bad passes the check with a warning.
func TestDoubts(t *testing.T) {
	core := finding("", "6.7.1", "a-9", "medium", "6.7.2", func(f *model.Finding) { f.ComponentType, f.EntryID = model.ComponentCore, nil })
	b := build(site("one", core, finding("shop", "1.0", "a-1", "low", "1.2", func(f *model.Finding) {
		f.KnownExploited = &model.Exploited{CVE: "CVE-2026-1234", DateAdded: "2026-12-01"}
	}), finding("forms", "1.0", "a-2", "high", "1.2")))
	id := map[string]string{}
	for _, f := range b.Findings {
		id[f.Slug] = f.ID
	}
	batch := func(action string, slugs ...string) Batch {
		x := Batch{Title: "x", Action: action, Text: "x", SiteCount: 1}
		for _, s := range slugs {
			x.Findings = append(x.Findings, id[s])
		}
		return x
	}
	for _, tc := range []struct {
		batches []Batch
		want    []string
	}{
		{[]Batch{batch("update", "shop", "forms"), batch("update", "wordpress")}, nil},
		{[]Batch{batch("update", "shop"), batch("wait", "forms", "wordpress")}, nil},
		{[]Batch{batch("update", "forms"), batch("update", "shop", "wordpress")}, []string{"batch 2: it has a finding that is known to be exploited, but comes after batch 1"}},
		{[]Batch{batch("update", "shop", "forms"), batch("remove", "wordpress")}, []string{"batch 2: WordPress core cannot be removed"}},
		{[]Batch{batch("wait", "shop"), batch("update", "forms", "wordpress")}, []string{"is known to be exploited, and the action is to wait"}},
	} {
		a := answerTo(b)
		a.Batches = tc.batches
		if p := Check(b, a); len(p) > 0 {
			t.Fatal(p)
		}
		got := Doubts(b, a)
		if len(got) != len(tc.want) || len(got) > 0 && !strings.Contains(got[0], tc.want[0]) {
			t.Errorf("%+v\n got %q\nwant %q", tc.batches, got, tc.want)
		}
		for _, markdown := range []bool{false, true} {
			out := string(WorkList(b, a, nil, markdown, report.Options{Width: 1000}))
			if strings.Contains(strings.ToLower(out), "warning:") != (len(tc.want) > 0) {
				t.Errorf("markdown %v: warnings %q, but the list is\n%s", markdown, got, out)
			}
		}
	}
}

// TestOverview: the list starts with one line for each batch.
func TestOverview(t *testing.T) {
	b := build(synthetic(30)...)
	a := answerTo(b)
	a.Batches = nil
	for i := range b.Findings {
		f := &b.Findings[i]
		a.Batches = append(a.Batches, Batch{Title: "x", Action: ActionUpdate, Findings: []string{f.ID}, SiteCount: len(f.openSites()), Text: "x"})
	}
	lines := strings.Split(string(WorkList(b, a, nil, false, report.Options{Width: 1000})), "\n")
	at := slices.Index(lines, "IN SHORT")
	if at < 0 || at > 8 {
		t.Fatalf("no overview at the top: line %d", at)
	}
	for i := range a.Batches {
		if line := lines[at+1+i]; !strings.HasPrefix(line, fmt.Sprintf("  %d. update: ", i+1)) || !strings.Contains(line, b.Findings[i].Slug+" (plugin)") || !strings.HasSuffix(line, plural(a.Batches[i].SiteCount, "site", "sites")) {
			t.Errorf("line %d: %q", i, line)
		}
	}
}

// TestTargetInTwoSpellings: the fix of a notice, for which update_to does not
// speak, can be the same version in another spelling.
func TestTargetInTwoSpellings(t *testing.T) {
	for _, c := range []struct{ typ, to, notice, want string }{
		{model.ComponentCore, "6.9.1", "6.9.1", "6.9.1"},
		{model.ComponentCore, "6.9", "6.9.0", "6.9"},
		{model.ComponentCore, "6.9.0", "6.9", "6.9.0"},
		{model.ComponentCore, "6.9", "6.9.1", "at least 6.9.1"},
		{model.ComponentPlugin, "3.4.1", "v3.4.1", "3.4.1"},
		{model.ComponentPlugin, "v3.4.1", "3.4.1", "v3.4.1"},
		{model.ComponentPlugin, "3.4-beta1", "3.4-Beta1", "3.4-beta1"},
		{model.ComponentPlugin, "3.4-hotfix", "3.4-lite", "at least 3.4-hotfix"},
		{model.ComponentPlugin, "3.4.1", "v3.4.2", "at least v3.4.2"},
	} {
		typ := func(f *model.Finding) { f.ComponentType = c.typ }
		b := build(site("one", finding("x", "1.0", "a-1", "high", "", typ, fixedIn(c.to, c.to)), finding("x", "1.0", "a-2", "unknown", "", typ, fixedIn(c.notice, ""))))
		for _, r := range listOf(t, b, nil, Batch{Title: "x", Action: ActionUpdate, Findings: []string{b.Findings[0].ID, b.Findings[1].ID}, SiteCount: 1, Text: "x"}) {
			if r.update != c.want {
				t.Errorf("%+v: %q", c, r.update)
			}
		}
	}
}

// failed makes the check with this ID fail as a whole.
func failed(s fleet.Site, id, reason string) fleet.Site {
	for i := range s.Inv.Checks {
		if s.Inv.Checks[i].ID == id {
			s.Inv.Checks[i].Status, s.Inv.Checks[i].Reason = model.CheckFailed, &reason
		}
	}
	s.Inv.Status = model.StatusPartial
	switch id {
	case model.CheckPlugins:
		s.Inv.Plugins = nil
	case model.CheckThemes:
		s.Inv.Themes = nil
	case model.CheckComposer:
		s.Inv.Composer = nil
	}
	return s
}

// TestFailedCheckIsNamed: a list that could not be read at all is not told like one
// odd version, and an answer has to repeat which it was.
func TestFailedCheckIsNamed(t *testing.T) {
	odd := site("odd")
	odd.Inv.Status = model.StatusPartial
	odd.Inv.Checks[4].Status, odd.Inv.Checks[4].Reason = model.CheckPartial, ptr(model.ReasonUndetermined)
	for id, want := range map[string][2]string{
		model.CheckCore:     {WarnCoreFailed, "The version of WordPress could not be found at all"},
		model.CheckPlugins:  {WarnPluginsFailed, "The plugins could not be listed at all, so none of them was checked"},
		model.CheckThemes:   {WarnThemesFailed, "The themes could not be listed at all, so none of them was checked"},
		model.CheckComposer: {WarnComposerFailed, "The Composer packages could not be listed at all, so none of them was checked"},
	} {
		b, names := Build(Input{Sites: []fleet.Site{failed(site("broken"), id, model.ReasonUnreadable), odd, site("good")}, Now: now})
		w := warning(b, want[0])
		if w == nil || w.Count != 1 || names[w.Sites[0]] != "broken" || b.Sites[slices.IndexFunc(b.Sites, func(s Site) bool { return s.ID == w.Sites[0] })].Checked == CheckedYes {
			t.Errorf("%s: %+v", id, b.Coverage.Warnings)
			continue
		}
		for _, markdown := range []bool{false, true} {
			out := strings.Join(strings.Fields(strings.ReplaceAll(string(WorkList(b, answerTo(b), names, markdown, report.Options{Width: 100})), `\`, "")), " ")
			for _, line := range []string{want[1], "A file or directory could not be read", "On 1 site: broken.",
				"Vulnerability check: not finished. Something could not be compared with the vulnerability data, or was missing in the lists. On 1 site: odd."} {
				if !strings.Contains(out, line) {
					t.Errorf("%s, markdown %v: no %q in\n%s", id, markdown, line, out)
				}
			}
			if strings.Contains(out, "The scan could not finish a check") {
				t.Errorf("%s: the general sentence stands next to the exact ones:\n%s", id, out)
			}
		}
		if md := strings.ReplaceAll(string(b.Markdown()), `\`, ""); !strings.Contains(md, "| failed: nothing was listed |") || !strings.Contains(md, want[1]) {
			t.Errorf("%s: the brief:\n%s", id, md)
		}
		a := answerTo(b)
		a.Coverage = slices.DeleteFunc(a.Coverage, func(c Covered) bool { return c.ID == want[0] })
		if got := Check(b, a); len(got) != 1 || !strings.Contains(got[0], want[0]) {
			t.Errorf("%s: an answer without it: %q", id, got)
		}
	}
}

// TestListRemindsOfMissingSites: no warning can name a site without an inventory.
func TestListRemindsOfMissingSites(t *testing.T) {
	for _, b := range []*Brief{build(site("one"), site("two")), build(testFleet(t)...)} {
		for _, markdown := range []bool{false, true} {
			out := strings.Join(strings.Fields(string(WorkList(b, answerTo(b), nil, markdown, report.Options{Width: 100}))), " ")
			if want := fmt.Sprintf("This list knows %d sites. A site whose scan failed can be missing, and nothing here says so: compare the number with your own list", b.Totals.Sites); !strings.Contains(out, want) {
				t.Errorf("markdown %v: no reminder in\n%s", markdown, out)
			}
		}
	}
}
