package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/brief"
	"github.com/fleetrune/fleetrune/internal/buildinfo"
	"github.com/fleetrune/fleetrune/internal/clock/clocktest"
	"github.com/fleetrune/fleetrune/internal/fleet"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/report"
)

// briefNames are the names behind testdata/inventories: labels and files.
var briefNames = []string{"acme", "shop.json", "Bäckerei", "Müller", "bakery", "clinic", "dental", "events", "florist", "gallery"}

func noNames(t *testing.T, where, text string) {
	t.Helper()
	for _, n := range briefNames {
		if strings.Contains(strings.ToLower(text), strings.ToLower(n)) {
			t.Errorf("%s names %q:\n%s", where, n, text)
		}
	}
}

func briefFile(t *testing.T, args ...string) string {
	t.Helper()
	r := runCmd(append([]string{"fleet", "brief"}, args...)...)
	if r.code != 0 && r.code != 1 {
		t.Fatalf("code %d: %s", r.code, r.stderr)
	}
	return tempFile(t, "brief.json", r.stdout)
}

func tempFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// answerFile answers a brief with one batch per finding and site count.
func answerFile(t *testing.T, briefPath string, change func(*brief.Answer)) string {
	t.Helper()
	data, err := os.ReadFile(briefPath)
	if err != nil {
		t.Fatal(err)
	}
	b, err := brief.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	a := brief.Answer{Format: brief.AnswerFormat, Version: brief.AnswerVersion, BriefID: b.ID, Summary: "Worst first.", Batches: []brief.Batch{}, Coverage: []brief.Covered{},
		Totals: brief.AnswerTotals{Sites: b.Totals.Sites, Findings: b.Totals.Findings, Open: b.Totals.Open, Accepted: b.Totals.Accepted, KnownExploited: b.Totals.KnownExploited}}
	for _, f := range b.Findings {
		var sites []string
		for _, in := range f.Installed {
			sites = append(sites, in.Sites...)
		}
		slices.Sort(sites)
		a.Batches = append(a.Batches, brief.Batch{Title: f.Slug, Action: brief.ActionInvestigate, Findings: []string{f.ID}, SiteCount: len(slices.Compact(sites)), Text: "See the advisory."})
	}
	for _, w := range b.Coverage.Warnings {
		a.Coverage = append(a.Coverage, brief.Covered{ID: w.ID, Count: w.Count})
	}
	if change != nil {
		change(&a)
	}
	out, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	return tempFile(t, "answer.json", string(out))
}

func TestFleetBriefNamesNothing(t *testing.T) {
	for _, args := range [][]string{{}, {"--format=markdown"}, {"--format=json", "--min-severity=high"}, {"--min-severity=exploited"}, {"--min-severity=informational"}} {
		r := runCmd(append([]string{"fleet", "brief", fleetDir}, args...)...)
		if r.code != 0 || r.stdout == "" {
			t.Fatalf("%v: code %d, stderr %s", args, r.code, r.stderr)
		}
		noNames(t, "stdout", r.stdout)
		noNames(t, "stderr", r.stderr)
		if !strings.Contains(r.stderr, "warning: the brief does not answer for everything: not_checked (1), composer_listed_not_checked (1), themes_check_failed (1), partial_scan (1)") {
			t.Errorf("%v: stderr does not say what is missing: %s", args, r.stderr)
		}
	}
	one := runCmd("fleet", "brief", fleetDir+"/acme-shop.json")
	if one.code != 0 || !strings.Contains(one.stdout, `"totals": {"sites":1,`) {
		t.Errorf("one file: code %d\n%s", one.code, one.stdout)
	}
	noNames(t, "one file", one.stdout+one.stderr)
}

// TestFleetBriefCountsWhatItCannotRead: other fleet commands name such files,
// this one says how many there are and what names them.
func TestFleetBriefCountsWhatItCannotRead(t *testing.T) {
	dir := t.TempDir()
	good, err := os.ReadFile(fleetDir + "/acme-shop.json")
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"acme.json": string(good), "client-broken.json": `{"client-field":1}`, "client-upper.JSON": string(good),
		"client-gone.json.old": string(good), "acme.json.old": string(good), "notes-client.txt": "x"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r := runCmd("fleet", "brief", dir, filepath.Join(dir, "client-missing.json"))
	if r.code != 1 {
		t.Errorf("code %d, want 1", r.code)
	}
	if strings.Contains(r.stdout+r.stderr, "client") || strings.Contains(r.stdout+r.stderr, dir) {
		t.Errorf("names a file:\n%s%s", r.stdout, r.stderr)
	}
	for _, want := range []string{`{"id":"inventories_not_read","count":3,`, `{"id":"sites_not_scanned_again","count":1,`} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("no %s in\n%s", want, r.stdout)
		}
	}
	if !strings.Contains(r.stderr, "run fleetrune validate or fleet summary on the same folder. They print names") {
		t.Errorf("stderr %s", r.stderr)
	}
	for _, args := range [][]string{{filepath.Join(dir, "client-broken.json")}, {filepath.Join(dir, "client-missing.json")}, {t.TempDir()}} {
		r := runCmd(append([]string{"fleet", "brief"}, args...)...)
		if r.code != 4 || r.stdout != "" || strings.Contains(r.stderr, "client") || !strings.Contains(r.stderr, "no inventory could be loaded") {
			t.Errorf("%v: code %d, %q %q", args, r.code, r.stdout, r.stderr)
		}
	}
}

func TestFleetBriefUsage(t *testing.T) {
	file := briefFile(t, fleetDir)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"brief"}, "needs at least one inventory file or directory"},
		{[]string{"brief", fleetDir, "--format=text"}, "--format must be json or markdown"},
		{[]string{"brief", fleetDir, "--format=csv"}, "--format must be json or markdown"},
		{[]string{"brief", fleetDir, "--format="}, "--format must be json or markdown"},
		{[]string{"brief", fleetDir, "--min-severity=bad"}, "--min-severity must be"},
		{[]string{"brief", fleetDir, "--names-for="}, "--names-for needs a value"},
		{[]string{"brief", fleetDir, "--names-for=" + file, "--format=json"}, "--names-for cannot be combined"},
		{[]string{"brief", fleetDir, "--fail-on=high"}, "fail-on"},
		{[]string{"check-answer"}, "exactly two files"},
		{[]string{"check-answer", file}, "exactly two files"},
		{[]string{"check-answer", file, file, file}, "exactly two files"},
		{[]string{"check-answer", file, file, "--format=markdown"}, "add --work-list"},
		{[]string{"check-answer", file, file, "--work-list", "--format=json"}, "--format must be text or markdown"},
		{[]string{"check-answer", file, file, "--names-from="}, "--names-from needs a value"},
		{[]string{"check-answer", file, file, "--for-client", "--work-list"}, "--for-client cannot be combined"},
		{[]string{"check-answer", file, file, "--for-client", "--format=markdown"}, "--for-client cannot be combined"},
	} {
		r := runCmd(append([]string{"fleet"}, tc.args...)...)
		if r.code != 2 || r.stdout != "" || !strings.Contains(r.stderr, tc.want) || !strings.Contains(r.stderr, "Run 'fleetrune help brief' for usage.") {
			t.Errorf("%v: code %d, stderr %q, want %q", tc.args, r.code, r.stderr, tc.want)
		}
	}
	for _, args := range [][]string{{"fleet", "brief", "--help"}, {"fleet", "check-answer", "-h"}, {"help", "brief"}} {
		if r := runCmd(args...); r.code != 0 || !strings.HasPrefix(r.stdout, "Usage: fleetrune fleet brief") {
			t.Errorf("%v: code %d, %q", args, r.code, r.stdout)
		}
	}
}

// TestBriefNames: the names belong to the right sites, or are not given at all.
func TestBriefNames(t *testing.T) {
	file := briefFile(t, fleetDir, "--min-severity=high")
	r := runAttended(time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC), "fleet", "brief", fleetDir, "--names-for="+file)
	if r.code != 0 || !strings.HasPrefix(r.stdout, "LOCAL ONLY") || strings.Contains(r.stdout, "{") || !strings.Contains(r.stderr, "do not give it to an AI service") {
		t.Fatalf("code %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	// dental is the only site that was not checked.
	data, _ := os.ReadFile(file)
	b, err := brief.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range b.Sites {
		if s.Checked == brief.CheckedNo && !strings.Contains(r.stdout, "  "+s.ID+"  dental\n") {
			t.Errorf("%s is dental, but\n%s", s.ID, r.stdout)
		}
	}
	if strings.Count(r.stdout, "\n  site-") != 8 {
		t.Errorf("not 8 sites:\n%s", r.stdout)
	}

	other := t.TempDir()
	for _, n := range []string{"acme-shop", "bakery"} {
		c, err := os.ReadFile(fleetDir + "/" + n + ".json")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(other, n+".json"), c, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	answer := answerFile(t, file, nil)
	for _, args := range [][]string{{"brief", other, "--names-for=" + file}, {"check-answer", file, answer, "--names-from=" + other}} {
		r := runAttended(clocktest.Now(), append([]string{"fleet"}, args...)...)
		if r.code != 4 || r.stdout != "" || !strings.Contains(r.stderr, "these inventories do not make this brief") {
			t.Errorf("%v: code %d, %q %q", args, r.code, r.stdout, r.stderr)
		}
		noNames(t, "stderr", r.stderr)
	}
	changed := tempFile(t, "brief.json", strings.Replace(string(data), `"checked":"no"`, `"checked":"yes"`, 1))
	if r := runAttended(clocktest.Now(), "fleet", "brief", fleetDir, "--names-for="+changed); r.code != 4 || r.stdout != "" || !strings.Contains(r.stderr, "was changed after FleetRune made it") {
		t.Errorf("a changed brief: code %d, %q", r.code, r.stderr)
	}
}

// TestNamesOnlyInATerminal: the shell of an AI assistant usually has no terminal.
func TestNamesOnlyInATerminal(t *testing.T) {
	file := briefFile(t, fleetDir)
	answer := answerFile(t, file, nil)
	for _, args := range [][]string{{"brief", fleetDir, "--names-for=" + file}, {"check-answer", file, answer, "--names-from=" + fleetDir},
		{"check-answer", file, answer, "--names-from=" + fleetDir, "--work-list", "--format=markdown"}} {
		r := runCmd(append([]string{"fleet"}, args...)...)
		if r.code != 2 || r.stdout != "" || !strings.Contains(r.stderr, "only in a terminal") || !strings.Contains(r.stderr, "Run it yourself") {
			t.Errorf("%v: code %d, %q %q", args, r.code, r.stdout, r.stderr)
		}
		noNames(t, "the refusal", r.stderr)
	}
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	if isTerminal(null) {
		t.Error("/dev/null counts as a terminal")
	}
}

func TestBriefOfAnotherVersion(t *testing.T) {
	file := briefFile(t, fleetDir)
	old := buildinfo.Version
	defer func() { buildinfo.Version = old }()
	buildinfo.Version = "9.9.9"
	if r := runAttended(clocktest.Now(), "fleet", "brief", fleetDir, "--names-for="+file); r.code != 0 {
		t.Errorf("another version that makes the same brief: code %d, %s", r.code, r.stderr)
	}
	if r := runAttended(clocktest.Now(), "fleet", "brief", fleetDir+"/bakery.json", "--names-for="+file); r.code != 4 || !strings.Contains(r.stderr, "The brief was made by FleetRune "+old+", and this is 9.9.9.") {
		t.Errorf("code %d, %s", r.code, r.stderr)
	}
}

func TestCheckAnswerCommand(t *testing.T) {
	file := briefFile(t, fleetDir)
	answer := answerFile(t, file, nil)

	r := runCmd("fleet", "check-answer", file, answer)
	if r.code != 0 || r.stderr != "" || !strings.Contains(r.stdout, "9 batches with every open finding of the brief (8 findings, open 15 times) on 6 sites") ||
		!strings.Contains(r.stdout, "Not checked: whether the advice is good.") {
		t.Errorf("code %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	noNames(t, "check-answer", r.stdout)

	r = runCmd("fleet", "check-answer", file, answer, "--work-list")
	if r.code != 0 || !strings.HasPrefix(r.stdout, "WORK LIST") || !strings.Contains(r.stderr, "The answer matches brief") {
		t.Errorf("code %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	noNames(t, "--work-list", r.stdout+r.stderr)

	for _, format := range []string{"text", "markdown"} {
		r = runAttended(clocktest.Now(), "fleet", "check-answer", file, answer, "--names-from="+fleetDir, "--format="+format)
		if r.code != 0 || !strings.Contains(r.stdout, "acme-shop") || !strings.Contains(r.stdout, "Bäckerei Müller") || strings.Contains(r.stdout, "site-0") ||
			!strings.Contains(r.stderr, "do not give it to an AI service") {
			t.Errorf("%s: code %d\n%s%s", format, r.code, r.stdout, r.stderr)
		}
	}

	text, err := os.ReadFile(answer)
	if err != nil {
		t.Fatal(err)
	}
	for stdin, want := range map[string]int{string(text): 0, "": 4, strings.Repeat(" ", brief.MaxAnswerBytes) + string(text): 4} {
		if r := runStdin(stdin, clocktest.Now(), nil, false, "fleet", "check-answer", file, "-"); r.code != want || want == 4 && !strings.Contains(r.stderr, "the answer on standard input cannot be used") {
			t.Errorf("%d bytes on standard input: code %d, %s", len(stdin), r.code, r.stderr)
		}
	}

	bad := answerFile(t, file, func(a *brief.Answer) {
		a.Batches, a.Coverage, a.Summary = a.Batches[1:], a.Coverage[1:], "Read \x1b[31mCVE-1999-0001"
	})
	r = runAttended(clocktest.Now(), "fleet", "check-answer", file, bad, "--names-from="+fleetDir)
	if r.code != 4 || r.stdout != "" || strings.Contains(r.stderr, "\x1b") || !strings.Contains(r.stderr, "the answer does not match the brief (3 problems):") ||
		!strings.Contains(r.stderr, "is in no batch for") || !strings.Contains(r.stderr, "the warning not_checked (1) is left out") || !strings.Contains(r.stderr, `"CVE-1999-0001"`) {
		t.Errorf("code %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	noNames(t, "a refusal", r.stderr)

	many := answerFile(t, file, func(a *brief.Answer) {
		for range 200 {
			a.Batches[0].Findings = append(a.Batches[0].Findings, "f-00000000")
		}
	})
	if r := runCmd("fleet", "check-answer", file, many); r.code != 4 || strings.Count(r.stderr, "\n") != 52 || !strings.Contains(r.stderr, "- 150 more") {
		t.Errorf("200 problems: code %d, %d lines", r.code, strings.Count(r.stderr, "\n"))
	}
	for _, tc := range [][3]string{
		{"/nonexistent/x.json", answer, "the brief"}, {answer, answer, "not a FleetRune brief"}, {file, file, "not an answer to a brief"}, {file, "/nonexistent/y.json", "the answer"},
		{fleetDir + "/acme-shop.json", answer, "not a FleetRune brief"}, {file, fleetDir, "the answer"},
	} {
		if r := runCmd("fleet", "check-answer", tc[0], tc[1]); r.code != 4 || r.stdout != "" || !strings.Contains(r.stderr, tc[2]) {
			t.Errorf("%v: code %d, %q", tc, r.code, r.stderr)
		}
	}
}

// TestFleetBriefLarge warns when a brief is too large for common assistants.
func TestFleetBriefLarge(t *testing.T) {
	data, err := os.ReadFile(fleetDir + "/acme-shop.json")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for i := range 1800 {
		if err := os.WriteFile(filepath.Join(dir, "s"+strings.Repeat("x", i%40)+time.Duration(i).String()+".json"), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r := runCmd("fleet", "brief", dir)
	if r.code != 0 || !strings.Contains(r.stderr, "warning: the brief is large: about ") {
		t.Errorf("code %d, %d bytes, %s", r.code, len(r.stdout), r.stderr)
	}
}

// TestFleetBriefCountsEveryFile: neither the limit of files nor that of names to
// print makes a count too small, and whatever is not read gives exit code 1.
func TestFleetBriefCountsEveryFile(t *testing.T) {
	good, err := os.ReadFile(fleetDir + "/dental.json")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string) {
		if err := os.WriteFile(filepath.Join(dir, name), good, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("a.json")
	for i := range 1500 {
		if err := os.Symlink("a.json", filepath.Join(dir, fmt.Sprintf("l%d.json", i))); err != nil {
			t.Skip(err)
		}
		write(fmt.Sprintf("o%d.json.old", i))
	}
	r := runCmd("fleet", "brief", dir)
	for _, want := range []string{`{"id":"inventories_not_read","count":1500,`, `{"id":"sites_not_scanned_again","count":1500,`} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("no %s in %.1500s", want, r.stdout)
		}
	}
	if r.code != 1 {
		t.Errorf("code %d for files that were not read, want 1", r.code)
	}
	if testing.Short() {
		return
	}
	for i := range fleet.MaxFiles + 699 {
		write(fmt.Sprintf("s%d.json", i))
	}
	r = runCmd("fleet", "brief", dir)
	if want := `{"id":"inventories_not_read","count":2200,`; r.code != 1 || !strings.Contains(r.stdout, want) {
		t.Errorf("code %d, no %s in %.1500s", r.code, want, r.stdout)
	}
}

// TestPathsOfTheTwoFilesAreNotNamed: who gives an inventory in place of the brief
// would else show its name.
func TestPathsOfTheTwoFilesAreNotNamed(t *testing.T) {
	b := briefFile(t, fleetDir)
	inventory := tempFile(t, "zqclient.json", "{}")
	for _, args := range [][]string{{inventory, inventory}, {b, inventory}, {inventory, "-"}, {b, inventory + ".missing"}} {
		r := runCmd(append([]string{"fleet", "check-answer"}, args...)...)
		if r.code != 4 || strings.Contains(r.stderr+r.stdout, "zqclient") {
			t.Errorf("%v: code %d, %s", args, r.code, r.stderr)
		}
	}
}

// TestForClient: a draft for a client has no number of the brief, and the developer
// reads on stderr what is not in it.
func TestForClient(t *testing.T) {
	one := fleetDir + "/acme-shop.json"
	file := briefFile(t, one)
	answer := answerFile(t, file, nil)
	r := runCmd("fleet", "check-answer", file, answer, "--for-client")
	if r.code != 0 || !strings.HasPrefix(r.stdout, "# Security report for your website\n") || strings.Contains(r.stdout, "site-0") || strings.Contains(r.stdout, "b-") ||
		!strings.Contains(r.stderr, "The answer matches brief") || !strings.Contains(r.stderr, "Read it before you send it") {
		t.Errorf("code %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	noNames(t, "--for-client", r.stdout+r.stderr)
	if r := runCmd("fleet", "check-answer", file, answer, "--for-client", "--names-from="+one); r.code != 2 || r.stdout != "" {
		t.Errorf("names without a terminal: code %d\n%s", r.code, r.stdout)
	}
	if r := runAttended(clocktest.Now(), "fleet", "check-answer", file, answer, "--for-client", "--names-from="+one); r.code != 0 || !strings.HasPrefix(r.stdout, "# Security report for acme-shop\n") || strings.Contains(r.stderr, "Keep it to yourself") {
		t.Errorf("with the name: code %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	all := briefFile(t, fleetDir)
	if r := runCmd("fleet", "check-answer", all, answerFile(t, all, nil), "--for-client"); r.code != 4 || r.stdout != "" || !strings.Contains(r.stderr, "a report for a client is about one") {
		t.Errorf("a brief of many sites: code %d\n%s", r.code, r.stderr)
	}
}

// TestForClientTellsTheDeveloper: what the draft leaves out is said on stderr, and only there.
func TestForClientTellsTheDeveloper(t *testing.T) {
	saved, err := os.ReadFile(fleetDir + "/acme-shop.json")
	if err != nil {
		t.Fatal(err)
	}
	inv, err := report.Decode(bytes.NewReader(saved))
	if err != nil {
		t.Fatal(err)
	}
	inv.SchemaVersion, inv.AcceptedFile = model.SchemaVersionExtended, true
	for i := range inv.Findings { // 1.1 has this field, and the file is 1.0
		inv.Findings[i].OtherCVEs, inv.Findings[i].AlsoReported = []string{}, []model.OtherReport{}
	}
	inv.Findings[0].ExpiredAcceptance = &model.Acceptance{Reason: "canary", Expires: "2026-01-01"}
	inv.Findings[1].Accepted = &model.Acceptance{Reason: "canary", Expires: clocktest.Now().AddDate(0, 0, 5).Format(time.DateOnly)}
	data, err := report.MarshalJSON(inv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := report.Decode(bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	file := briefFile(t, tempFile(t, "one.json", string(data)))
	// Open findings come first in a brief, so the accepted one is the last batch.
	answer := answerFile(t, file, func(a *brief.Answer) { a.Batches = a.Batches[:len(a.Batches)-1] })
	r := runCmd("fleet", "check-answer", file, answer, "--for-client")
	for _, want := range []string{"1 accepted finding", "1 finding was accepted earlier", "acceptance_ends_soon"} {
		if r.code != 0 || !strings.Contains(r.stderr, want) {
			t.Errorf("code %d, no %q:\n%s", r.code, want, r.stderr)
		}
	}
	if !strings.Contains(r.stdout, "- 1 more known vulnerability was assessed separately and is not listed here.\n") ||
		!strings.Contains(r.stderr, "the draft gives only their number") {
		t.Errorf("no number of accepted findings:\n%s%s", r.stdout, r.stderr)
	}
	if strings.Contains(strings.ToLower(r.stdout), "accept") || strings.Contains(r.stdout+r.stderr, "canary") {
		t.Errorf("in the draft:\n%s", r.stdout)
	}
}

// TestForClientNeverSaysMoreThanWasChecked scans real folders: a brief with findings
// left out, one without a vulnerability check and one where nothing could be read give
// no draft, and stderr of every check says what is left out.
func TestForClientNeverSaysMoreThanWasChecked(t *testing.T) {
	data := []string{"--advisories=../../testdata/advisories/sample-advisories.json", "--exploited=../../testdata/advisories/sample-exploited.json"}
	scan := func(dir string, flags ...string) string {
		t.Helper()
		r := runCmd(append([]string{"scan", dir, "--format=json", "--max-advisory-age=3650d"}, flags...)...)
		if r.code != 0 && r.code != 1 {
			t.Fatalf("code %d: %s", r.code, r.stderr)
		}
		return tempFile(t, "site.json", r.stdout)
	}
	refused := func(file, want string) {
		t.Helper()
		if r := runCmd("fleet", "check-answer", file, answerFile(t, file, nil), "--for-client"); r.code != 4 || r.stdout != "" || !strings.Contains(r.stderr, want) {
			t.Errorf("code %d, no %q:\n%s%s", r.code, want, r.stdout, r.stderr)
		}
	}
	standard := scan(sites+"/standard", data...)
	for _, severity := range []string{"low", "medium", "high", "critical", "exploited"} {
		file := briefFile(t, standard, "--min-severity="+severity)
		refused(file, "--min-severity="+severity)
		if r := runCmd("fleet", "check-answer", file, answerFile(t, file, nil)); r.code != 0 || !strings.Contains(r.stdout, "--min-severity="+severity+" and leaves out ") {
			t.Errorf("%s: the verdict does not say what is left out: %s", severity, r.stdout)
		}
	}
	refused(briefFile(t, scan(sites+"/standard")), "nothing on this site was compared")

	broken := filepath.Join(t.TempDir(), "site")
	if err := os.CopyFS(broken, os.DirFS(sites+"/standard")); err != nil {
		t.Fatal(err)
	}
	version, content := filepath.Join(broken, "wp-includes", "version.php"), filepath.Join(broken, "wp-content")
	if err := os.Chmod(content, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(content, 0o700) })
	if _, err := os.ReadDir(content); err == nil {
		t.Skip("permissions do not count here")
	}
	// Only WordPress itself is left to compare.
	file := briefFile(t, scan(broken, data...))
	r := runCmd("fleet", "check-answer", file, answerFile(t, file, nil), "--for-client")
	if r.code != 0 || !strings.Contains(r.stdout, "vulnerabilities: WordPress itself. The exceptions") || !strings.Contains(r.stdout, "The plugins of the website could not be read") {
		t.Errorf("code %d:\n%s%s", r.code, r.stdout, r.stderr)
	}
	if err := os.WriteFile(version, []byte("<?php // nothing\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	refused(briefFile(t, scan(broken, data...)), "nothing on this site was compared")
}

// TestForClientUnreadableVersion: an unreadable version.php is no reason to hide the
// plugin that was compared.
func TestForClientUnreadableVersion(t *testing.T) {
	site := filepath.Join(t.TempDir(), "site")
	if err := os.CopyFS(site, os.DirFS(sites+"/standard")); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"plugins", "themes"} {
		entries, _ := os.ReadDir(filepath.Join(site, "wp-content", dir))
		for _, e := range entries {
			if e.Name() != "acme-premium" {
				os.RemoveAll(filepath.Join(site, "wp-content", dir, e.Name()))
			}
		}
	}
	if err := os.RemoveAll(filepath.Join(site, "wp-content", "mu-plugins")); err != nil {
		t.Fatal(err)
	}
	version := filepath.Join(site, "wp-includes", "version.php")
	if err := os.Chmod(version, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(version, 0o600) })
	if _, err := os.ReadFile(version); err == nil {
		t.Skip("permissions do not count here")
	}
	r := runCmd("scan", site, "--format=json", "--max-advisory-age=3650d", "--advisories=../../testdata/advisories/sample-advisories.json")
	file := briefFile(t, tempFile(t, "site.json", r.stdout))
	r = runCmd("fleet", "check-answer", file, answerFile(t, file, nil), "--for-client")
	if r.code != 0 || !strings.Contains(r.stdout, "acme-premium (plugin)") || !strings.Contains(r.stdout, "vulnerabilities: the plugins. The exceptions") {
		t.Errorf("code %d:\n%s%s", r.code, r.stdout, r.stderr)
	}
}
