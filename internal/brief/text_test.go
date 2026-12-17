package brief

import (
	"fmt"
	"math/rand"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/fleet"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
)

// said checks a brief against an answer that is right but for its summary.
func said(b *Brief, summary string) string {
	a := answerTo(b)
	a.Summary = summary
	return strings.Join(Check(b, a), "\n")
}

// textBrief has a finding for each of these versions, each with another kind of
// advisory ID.
func textBrief(versions ...string) *Brief {
	var fs []model.Finding
	for i, v := range versions {
		id := []string{fmt.Sprintf("0a1b2c3d-0000-4000-8000-%012d", i+1), fmt.Sprintf("GHSA-0000-0000-%04d", i+1), fmt.Sprintf("PKSA-ab1c-d2ef-%04d", i+1), fmt.Sprintf("MAL-2026-%d", 1000+i)}[i%4]
		fs = append(fs, finding(fmt.Sprintf("plug-%d", i), v, id, "high", v, cveIs(fmt.Sprintf("CVE-2026-9%04d", i)), func(f *model.Finding) { f.CVSS = ptr(7.5) }))
	}
	return build(site("one", fs...), site("two", fs...))
}

func TestSentences(t *testing.T) {
	b := textBrief("6.7.2", "1.4-pl3", "2.0.1", "1.0-beta", "3.0-build5")
	for _, s := range []string{
		"Update to 6.7.2\u2014a small step.", "6.7.2\u20142 sites.", "6.7.2\u20133 sites need it.", "Score 7.5\u2014a high one.", "6.7.2\u2014patch it today.", "6.7.2\u2014free of charge",
		"See GHSA-0000-0000-0002\u2014update it.", "GHSA-0000-0000-0002-related work", "PKSA-ab1c-d2ef-0003-related work", "All GHSA-numbers and CVE-related work",
		"CVE\u20112026\u201190001", "On site\u201301 only.", "On this site\u20142 findings are open.", "On this site\u20132 findings are open.", "From 2.0.1-v6.7.2", "2.0.1\u20136.7.2", "2.0.1\u2014v6.7.2",
		"Update composer.json/composer.lock.", "theme.css/functions.php", "See readme.txt/changelog.txt.", "composer require vlucas/phpdotenv@1.4-pl3",
		"Make an off-site-1 copy.", "f-accede", "b-facade", "Back to normal-2026-12-31.", "the 6.7.2-related work",
		"Needs PHP 8.2.", "Update PHP 8.2 first.", "Runs on MySQL 8.0 and MariaDB 10.11.", "The backup is 3.5 GB.", "It takes 1.5 hours.", "about 1.5h", "3.5GB", "Up 99.9% of the time.",
	} {
		if got := said(b, s); got != "" {
			t.Errorf("%q is refused: %s", s, got)
		}
	}
	for _, s := range []string{
		"Fixed in 1.4-pl9.", "1.4-patch9", "6.7.2-patch9", "2.0.1-pl2", "2.0.1-build7", "2.0.1-pro", "2.0.1.patch9", "2.0.1pl9", "2.0.1-fix1", "2.0.1-final", "2.0.1b2", "2.0.1x", "2.0.1-2", "2.0.1\u2014rc9", "2.0.1\u2013patch9",
		"3.0-build", "1.0+betb", "1.0-bet-2", "1.4", "1.0", "GHSA-0000-0000-0002x", "GHSA-0000-0000-0002-9", "GHSA-abcd-efgh-ijkl", "GHSA-0000", "f-abcdefab", "b-abcdefabcdef", "site-01-03", "site-0l",
		"Read example.com/login", "evil.sh/x", "evil.zip/x", "example.com:8080/x", "x@evil.example", "x@163.com", "mailto:x", "www.evil.example",
		"PHP Forms 8.2", "Update Insert PHP 8.2", "Update PHP 8.2-pl9", "Update PHP 2.4", "Update forms to 2.4 days before the sale", "Install 2.4 weeks before", "Version 3.5 hours", "Update to 3.5.1 GB", "Forms 1.5 hours",
	} {
		if said(b, s) == "" {
			t.Errorf("%q passes", s)
		}
	}
	// A component with PHP in its name could be what the sentence is about.
	if b := build(site("one", finding("insert-php", "1.0", "a-1", "high", "1.1"))); said(b, "Update PHP 8.2 first.") == "" {
		t.Error("an invented version of insert-php passes")
	}
	// The name of a component can have a number with a point in it.
	if b := build(site("one", finding("menu-2.5-addon", "1.0", "a-1", "high", "1.1"))); said(b, "Update menu-2.5-addon to 1.1.") != "" || said(b, "Update menu-2.5 to 1.1.") == "" {
		t.Error("the name menu-2.5-addon")
	}
	// What follows a name belongs to it when a point or a plus joins it.
	named := build(site("one", finding("forms-2.5", "1.0", "a-1", "high", "1.1")))
	for text, ok := range map[string]bool{
		"Update forms-2.5 to 1.1.": true, "Update forms-2.5.": true, "Update forms-2.5, forms-2.5 forms-2.5": true, "See forms-2.5... then go": true,
		"forms-2.5.9 fixes it": false, "Update to forms-2.5.9.": false, "forms-2.5+9": false, "forms-2.5.beta2": false, "forms-2.5-9": false,
	} {
		if (said(named, text) == "") != ok {
			t.Errorf("%q: accepted %v, want %v", text, !ok, ok)
		}
	}
}

// TestCoreReleases: WordPress calls the first release of a series 6.9, and the
// vulnerability data 6.9.0.
func TestCoreReleases(t *testing.T) {
	core := finding("", "6.9", "a-1", "medium", "6.9.1", func(f *model.Finding) { f.ComponentType, f.EntryID = model.ComponentCore, nil })
	s := site("one", core, finding("shop", "2.0", "a-2", "high", "2.1"))
	s.Inv.WordPress.Version = ptr("6.9")
	b := build(s)
	for text, ok := range map[string]bool{"It has 6.9.0.": true, "It has 6.9.": true, "To 6.9.1.": true, "6.9.0.0": false, "6.9.2": false, "6.90": false, "Shop 2.0.0": false} {
		if got := said(b, text); (got == "") != ok {
			t.Errorf("%q: %q", text, got)
		}
	}
}

// TestSpellingsOfAVersion: a "v" in front and capitals do not make another version.
func TestSpellingsOfAVersion(t *testing.T) {
	b := build(site("one", finding("v-one", "v3.4.1", "a-1", "high", "3.4.2"), finding("caps", "3.4-Beta1", "a-2", "high", "V3.5-RC2"), finding("plain", "1.4.1", "a-3", "high", "1.4.2")))
	for text, ok := range map[string]bool{
		"From 3.4.1 to 3.4.2.": true, "From v3.4.1 to v3.4.2.": true, "V3.4.1": true, "From v1.4.1": true, "version 3.4-beta1": true, "3.4-BETA1": true, "3.4-Beta1": true, "v3.5-rc2": true, "3.5-RC2": true,
		"v3.4.3": false, "3.4-beta2": false, "3.4": false, "3.5": false, "v3.5-rc1": false,
	} {
		if got := said(b, text); (got == "") != ok {
			t.Errorf("%q: %q", text, got)
		}
	}
}

// TestTextProperty writes every form of a version and an ID into sentences with
// all kinds of dashes and punctuation around it. Right, it passes; with one
// character changed or one more suffix it is refused.
func TestTextProperty(t *testing.T) {
	r := rand.New(rand.NewSource(2))
	pick := func(list ...string) string { return list[r.Intn(len(list))] }
	words := strings.Split("alpha|beta|rc|dev|a|b|p|pl|patch|stable|free|pro|lite|hotfix|build|rev|r|ls|sp", "|")
	versionLike := func() string {
		v := fmt.Sprintf("%d.%d", 1+r.Intn(20), r.Intn(30))
		for range r.Intn(3) {
			v += fmt.Sprintf(".%d", r.Intn(30))
		}
		for range r.Intn(3) {
			if r.Intn(4) == 0 {
				v += pick("-", "+", "_", "~") + fmt.Sprint(r.Intn(99999))
			} else {
				v += pick("-", "+", ".", "_", "~", "", "-") + pick(words...)
				if r.Intn(3) > 0 {
					v += pick("", "", ".", "-", "_") + fmt.Sprint(r.Intn(99))
				}
			}
		}
		return v
	}
	around := []string{"%s", "It has %s.", "It has %s. Update it.", "(%s)", "\u201c%s\u201d", "\"%s\"", "'%s'", "%s's fix", "%s, then test", "%s; next", "%s: now", "%s!", "%s?", "%s...", "%s\u2026", "**%s**", "`%s`", "[%s]",
		"%s \u2014 a small step", "%s\u2014a small step", "%s\u2014patch it", "%s\u2014free of charge", "%s\u20142 sites", "\u2014%s\u2014", "%s \u2013 then", "%s\u2013then", "%s\u20133 sites", "%s - then", "%s\u2015then",
		"%s-related work", "%s->", "%s\u2192", "=%s", ">=%s", "%s/10 or so", "a/%s", "%s\u00a0now", "%s\nnext", "<%s>", "%s+", "%s)."}
	first := []string{"v%s", "version %s", "name@%s", "^%s", "~%s"} // versions only
	hyphens := []string{"-", "\u2010", "\u2011", "\u2012", "\u2013", "\u2212", "\ufe63", "\uff0d"}
	english := regexp.MustCompile(`[-.][a-z]*[qxz][a-z]*([-._]?[0-9])?`)
	digit, letter := regexp.MustCompile(`[0-9]`), regexp.MustCompile(`[a-z]`)
	changed := func(s string, from int, is *regexp.Regexp, to string) string {
		var at []int
		for i := from; i < len(s); i++ {
			if is.MatchString(s[i : i+1]) {
				at = append(at, i)
			}
		}
		if len(at) == 0 {
			return ""
		}
		i := at[r.Intn(len(at))]
		c := to[r.Intn(len(to))]
		for c == s[i] {
			c = to[r.Intn(len(to))]
		}
		return s[:i] + string(c) + s[i+1:]
	}
	right, wrong := 0, 0
	for range 150 {
		var vs []string
		for len(vs) < 8 {
			if v := versionLike(); !slices.Contains(vs, v) && safeVersion(v) == v {
				vs = append(vs, v)
			}
		}
		b := textBrief(vs...)
		known := map[string]bool{"7.5": true, "6.7.1": true}
		var ids []string
		for _, f := range b.Findings {
			ids = append(ids, f.ID, *f.CVE, *f.AdvisoryID)
		}
		ids = append(ids, "site-01", "site-02", b.ID)
		for _, x := range append(slices.Clone(vs), ids...) {
			known[strings.ToLower(x)] = true
		}
		check := func(x string, version, added, ok bool) {
			forms := around
			if version {
				forms = append(slices.Clone(around), first...)
			}
			form := forms[r.Intn(len(forms))]
			if h := pick(hyphens...); h != "\u2013" || ok || !version && !added {
				x = strings.ReplaceAll(x, "-", h)
			}
			s := fmt.Sprintf(form, x)
			if got := said(b, s); (got == "") != ok {
				t.Errorf("%q with versions %q: %q, want it to pass: %v", s, vs, got, ok)
			}
			if ok {
				right++
			} else {
				wrong++
			}
		}
		for _, v := range vs {
			check(v, true, false, true)
			for _, bad := range []string{changed(v, 0, digit, "0123456789"), changed(v, 0, letter, "qxz") /* no word of a version */, v + pick("-pl9", "-patch9", "-build7", "-pro", ".patch9", "pl9", "b2", "-rc9", "-7", "+9", "7", ".7")} {
				low := strings.ToLower(bad)
				if bad == "" || known[low] {
					continue
				}
				// A word of letters that no version has is taken for English, when
				// what stands before it is right.
				if at := english.FindStringSubmatchIndex(low); at != nil && known[low[:at[0]]] && at[2] < 0 {
					continue
				}
				check(bad, true, true, false)
			}
		}
		for _, id := range ids {
			from := strings.Index(id, "-") + 1
			if !strings.Contains("CVE GHSA PKSA MAL site f b", id[:from-1]) {
				from = 0
			}
			check(id, false, false, true)
			for n, bad := range []string{changed(id, from, digit, "0123456789"), changed(id, from, digit, "gkxz"), changed(id, from, letter, "abcdef"), id + pick("9", "x", "-9", "-x9")} {
				if bad != "" && !known[strings.ToLower(bad)] && digit.MatchString(bad[from:]) {
					check(bad, false, n == 3, false)
				}
			}
		}
		if t.Failed() {
			return
		}
	}
	t.Logf("%d right and %d wrong sentences", right, wrong)
}

// TestPrintedNamesAreUnique: whatever the labels and paths are, a name in the
// list stands for one site.
func TestPrintedNamesAreUnique(t *testing.T) {
	type in struct{ label, path string }
	check := func(list []in) {
		t.Helper()
		var sites []fleet.Site
		for i, x := range list {
			s := site(x.label)
			s.Path, s.Inv.WordPress.Version = x.path, ptr(fmt.Sprintf("6.7.%d", i))
			sites = append(sites, s)
		}
		_, names := Build(Input{Sites: sites, Now: now})
		seen := map[string]bool{}
		for _, n := range names {
			if seen[n] {
				t.Errorf("%+v: two sites are %q", list, n)
			}
			seen[n] = true
		}
		slices.Reverse(sites)
		if _, again := Build(Input{Sites: sites, Now: now}); fmt.Sprint(again) != fmt.Sprint(names) {
			t.Errorf("%+v: another order gives other names", list)
		}
	}
	check([]in{{"Acme", "a/x.json"}, {"Acme", "b/x.json"}, {"Acme", "a/y.json"}, {"Acme (y.json)", "a/z.json"}})
	check([]in{{"Acme", "a.json"}, {"Acme", "a.json"}, {"Acme (a.json)", "a.json"}})
	r := rand.New(rand.NewSource(3))
	labels, paths := []string{"A", "A (x.json)", "A (a/x.json)", "A (x.json) (x.json)", "A (a/x.json) [2]", "A [2]"}, []string{"x.json", "a/x.json", "b/x.json", "a/y.json", "x.json) (x.json"}
	for range 500 {
		var list []in
		for range 2 + r.Intn(5) {
			list = append(list, in{labels[r.Intn(len(labels))], paths[r.Intn(len(paths))]})
		}
		check(list)
		if t.Failed() {
			return
		}
	}
}

// TestOverviewNamesExploited: a component with an exploited finding is not
// hidden behind "and N more" without a word.
func TestOverviewNamesExploited(t *testing.T) {
	var fs []model.Finding
	for i := range 8 {
		fs = append(fs, finding(fmt.Sprintf("plug-%d", i), "1.0", "a-1", "high", "1.1", cveIs(fmt.Sprintf("CVE-2026-9%04d", i)), func(f *model.Finding) {
			if i > 2 {
				f.KnownExploited = &model.Exploited{CVE: *f.CVE, DateAdded: "2026-12-01"}
			}
		}))
	}
	b := build(site("one", fs...))
	batch := Batch{Title: "x", Action: ActionUpdate, SiteCount: 1, Text: "x"}
	for _, f := range b.Findings { // in the answer the exploited ones are last
		if f.Exploited == ExploitedYes {
			batch.Findings = append(batch.Findings, f.ID)
		} else {
			batch.Findings = append([]string{f.ID}, batch.Findings...)
		}
	}
	a := answerTo(b)
	a.Batches = []Batch{batch}
	out := string(WorkList(b, a, nil, false, report.Options{Width: 300}))
	line := out[strings.Index(out, "IN SHORT"):]
	line = strings.Split(line, "\n")[1]
	for _, want := range []string{"plug-3 (plugin)", "plug-4 (plugin)", "plug-5 (plugin)", "and 5 more (2 of them known to be exploited), 1 site"} {
		if !strings.Contains(line, want) {
			t.Errorf("no %q in %q", want, line)
		}
	}
}
