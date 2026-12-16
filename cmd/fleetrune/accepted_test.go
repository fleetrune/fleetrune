package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/accepted"
	"github.com/fleetrune/fleetrune/internal/report"
)

// entry is one entry of an accepted file as a JSON object; more is added
// inside the object, such as `,"labels":["acme"]`.
func entry(id, typ, slug, expires, more string) string {
	return fmt.Sprintf(`{"advisory_id":%q,"component_type":%q,"slug":%q,"reason":"Reviewed, no fix.","expires":%q%s}`, id, typ, slug, expires, more)
}

func acceptedFile(t *testing.T, entries ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "accepted.json")
	doc := `{"format":"fleetrune-accepted","version":"1.0","accepted":[` + strings.Join(entries, ",") + `]}`
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func at(day, clock string) time.Time {
	v, err := time.Parse(time.RFC3339, day+"T"+clock+"Z")
	if err != nil {
		panic(err)
	}
	return v
}

// TestAcceptedGate is the reason for the file: the one finding that every
// WordPress site has and nobody can fix does not block --fail-on=medium
// until the acceptance has run out. The expiry day itself still counts.
func TestAcceptedGate(t *testing.T) {
	scanSupported(t)
	ds := "--advisories=" + manyFindings(t, 1)
	file := "--accepted=" + acceptedFile(t, entry("id-00", "core", "wordpress", "2026-12-31", ""))
	args := []string{"scan", sites + "/standard", ds, "--fail-on=medium", "--max-advisory-age=90d"}
	if r := runCmd(args...); r.code != exitThreshold {
		t.Fatalf("without the file: %+v", r)
	}
	for _, c := range []struct {
		now     time.Time
		code    int
		stderr  string
		expired bool
	}{
		{at("2026-12-15", "10:00:00"), exitOK, "none open at or above medium; 1 accepted and not counted", false},
		{at("2026-12-31", "23:59:59"), exitOK, "none open at or above medium; 1 accepted and not counted", false},
		{at("2027-01-01", "00:00:00"), exitThreshold, "1 possible known vulnerability at or above medium", true},
		// The same instant elsewhere: the day is the UTC one.
		{at("2026-12-31", "23:30:00").In(time.FixedZone("", 3*3600)), exitOK, "none open", false},
		{at("2027-01-01", "00:30:00").In(time.FixedZone("", -3*3600)), exitThreshold, "at or above medium", true},
	} {
		for _, format := range []string{"text", "json", "markdown"} {
			r := runAt(c.now, nil, false, append(args, file, "--format="+format)...)
			if r.code != c.code || !strings.Contains(r.stderr, c.stderr) {
				t.Errorf("%s %s: exit %d stderr %q", c.now, format, r.code, r.stderr)
			}
			// A Markdown report says only that an acceptance expired: its old
			// reason does not explain anything to a client.
			mark := "Reviewed, no fix."
			if format == "markdown" && c.expired {
				mark = "expired 2026-12-31"
			}
			if !strings.Contains(r.stdout, "finding-00") || !strings.Contains(r.stdout, mark) {
				t.Errorf("%s %s: finding or %q missing from the report", c.now, format, mark)
			}
			if got := strings.Contains(r.stderr, "acceptance has expired"); format != "text" && got != c.expired {
				t.Errorf("%s %s: expiry warning = %v: %q", c.now, format, got, r.stderr)
			}
		}
	}
}

// TestAcceptedChangesNothingElse: with the marks taken out, the inventory is
// the one a scan without the file gives.
func TestAcceptedChangesNothingElse(t *testing.T) {
	scanSupported(t)
	args := []string{"scan", sites + "/standard", "--advisories=" + sample, "--format=json"}
	plain := runCmd(args...)
	file := acceptedFile(t,
		entry("00000000-0000-4000-8000-000000000011", "plugin", "acme-premium", "2027-12-15", ""),
		entry("00000000-0000-4000-8000-000000000009", "core", "wordpress", "2026-01-01", ""))
	r := runCmd(append(args, "--accepted="+file)...)
	if r.code != plain.code {
		t.Errorf("exit %d, want %d as without the file", r.code, plain.code)
	}
	if strings.Contains(plain.stdout, "accept") || !strings.Contains(plain.stdout, `"schema_version": "1.0"`) {
		t.Error("a scan without --accepted must write the 1.0 format")
	}
	var a, b map[string]any
	if json.Unmarshal([]byte(plain.stdout), &a) != nil || json.Unmarshal([]byte(r.stdout), &b) != nil {
		t.Fatal("not JSON")
	}
	if b["schema_version"] != "1.1" {
		t.Errorf("schema_version %v", b["schema_version"])
	}
	b["schema_version"] = "1.0"
	if b["accepted_file"] != true || b["composer_advisories"] != nil || b["known_exploited"] != nil {
		t.Errorf("accepted_file %v, composer_advisories %v", b["accepted_file"], b["composer_advisories"])
	}
	delete(b, "accepted_file")
	delete(b, "composer_advisories")
	delete(b, "known_exploited")
	var marks []string
	for _, f := range b["findings"].([]any) {
		f := f.(map[string]any)
		for _, k := range []string{"accepted", "expired_acceptance"} {
			v, present := f[k]
			if !present {
				t.Errorf("%s missing", k)
			}
			if v != nil {
				marks = append(marks, fmt.Sprint(k, " ", f["slug"], " ", v.(map[string]any)["expires"]))
			}
			delete(f, k)
		}
		for _, k := range []string{"other_cves", "composer_group", "malicious", "installed_as", "also_reported", "known_exploited", "suspended_acceptance"} {
			if _, present := f[k]; !present {
				t.Errorf("%s missing", k)
			}
			delete(f, k)
		}
	}
	if got := strings.Join(marks, "; "); got != "expired_acceptance wordpress 2026-01-01; accepted acme-premium 2027-12-15" {
		t.Errorf("marks: %s", got)
	}
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if string(ja) != string(jb) {
		t.Errorf("the file changed more than the marks:\n%s\n%s", ja, jb)
	}
}

// TestAcceptedUnusedEntries: what matched nothing is reported in every
// format and never changes the exit code.
func TestAcceptedUnusedEntries(t *testing.T) {
	scanSupported(t)
	scan := []string{"scan", sites + "/standard", "--advisories=" + manyFindings(t, 1), "--format=json", "--fail-on=medium"}
	for name, c := range map[string]struct {
		entry string
		label string
		code  int
		want  string // in stderr; "" for no word about the file
	}{
		"no such finding": {entry("gone", "plugin", "akismet", "2027-01-01", ""), "", exitThreshold, "accepted file: matched nothing: entry 1 (plugin akismet, gone)"},
		"labels, no --label": {entry("id-00", "core", "wordpress", "2027-01-01", `,"labels":["acme"]`), "", exitThreshold,
			"entry 1 (WordPress core, id-00) not used: limited to site labels, and this scan has no --label"},
		"other label": {entry("id-00", "core", "wordpress", "2027-01-01", `,"labels":["acme"]`), "bakery", exitThreshold,
			"not used: for a finding of this site, but limited to other site labels"},
		"label in another case":          {entry("id-00", "core", "wordpress", "2027-01-01", `,"labels":["Acme"]`), "acme", exitThreshold, "limited to other site labels"},
		"other label, not a finding":     {entry("gone", "plugin", "akismet", "2027-01-01", `,"labels":["acme"]`), "bakery", exitThreshold, ""},
		"own label":                      {entry("id-00", "core", "wordpress", "2027-01-01", `,"labels":["bakery","acme"]`), "acme", exitOK, ""},
		"another component, same slug":   {entry("id-00", "theme", "wordpress", "2027-01-01", ""), "", exitThreshold, "matched nothing: entry 1 (theme wordpress, id-00)"},
		"an expired entry is not unused": {entry("id-00", "core", "wordpress", "2026-12-14", ""), "", exitThreshold, "an acceptance has expired, so its finding counts again: WordPress core, id-00 (2026-12-14)"},
	} {
		args := append(scan[:len(scan):len(scan)], "--accepted="+acceptedFile(t, c.entry))
		if c.label != "" {
			args = append(args, "--label="+c.label)
		}
		r := runCmd(args...)
		if r.code != c.code {
			t.Errorf("%s: exit %d, want %d: %s", name, r.code, c.code, r.stderr)
		}
		if c.want == "" && strings.Contains(r.stderr, "accepted file") || !strings.Contains(r.stderr, c.want) {
			t.Errorf("%s: stderr %q, want %q", name, r.stderr, c.want)
		}
	}
}

// TestAcceptedRefused: an unusable file is exit code 2 with nothing on
// stdout, and scan-all stops before it creates anything.
func TestAcceptedRefused(t *testing.T) {
	scanSupported(t)
	base := t.TempDir()
	site := filepath.Join(base, "site")
	if err := os.CopyFS(site, os.DirFS(sites+"/standard")); err != nil {
		t.Fatal(err)
	}
	good := entry("id-00", "core", "wordpress", "2027-01-01", "")
	write := func(name, entries string) string {
		p := filepath.Join(base, name)
		if err := os.WriteFile(p, []byte(`{"format":"fleetrune-accepted","version":"1.0","accepted":[`+entries+`]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	inside := write("site/accepted.json", good)
	ds := "--advisories=" + sample
	for _, c := range []struct{ name, path, want string }{
		{"missing", filepath.Join(base, "none.json"), "the accepted file was not found"},
		{"a directory", base, "not a regular file"},
		{"inside the site", inside, "the accepted file"},
		{"no reason", write("a.json", strings.Replace(good, `"reason":"Reviewed, no fix.",`, "", 1)), "entry 1: reason: missing required field"},
		{"no expiry", write("b.json", strings.Replace(good, `,"expires":"2027-01-01"`, "", 1)), "entry 1: expires: missing required field"},
		{"too far ahead", write("c.json", entry("id-00", "core", "wordpress", "2027-12-16", "")), "entry 1 (WordPress core): expires: is more than 12 months ahead; today the latest date is 2027-12-15"},
		{"second entry", write("d.json", good+","+entry("id*", "plugin", "akismet", "2027-01-01", "")), "entry 2 (plugin akismet): advisory_id: wildcards are not supported"},
		{"hostile reason", write("e.json", strings.Replace(good, "Reviewed", `\u001b[31m`+secret, 1)), "entry 1 (WordPress core): reason: must be"},
	} {
		out := filepath.Join(base, "out")
		for _, args := range [][]string{
			{"scan", site, ds, "--format=json", "--accepted=" + c.path},
			{"scan-all", "--out=" + out, ds, site, "--accepted=" + c.path},
		} {
			r := runCmd(args...)
			if r.code != exitUsage || r.stdout != "" || !strings.Contains(r.stderr, c.want) {
				t.Errorf("%s: %s: %+v", c.name, args[0], r)
			}
			for _, leak := range []string{base, secret, "\x1b", "no such file"} {
				if strings.Contains(r.stderr, leak) {
					t.Errorf("%s: %s: stderr shows %q: %s", c.name, args[0], leak, r.stderr)
				}
			}
		}
		if _, err := os.Stat(out); err == nil {
			t.Fatalf("%s: scan-all created its output directory", c.name)
		}
	}
}

// TestAcceptedScanAll: one file for the run, checked against every site; an
// entry is unused only when no site needed it.
func TestAcceptedScanAll(t *testing.T) {
	scanSupported(t)
	base := t.TempDir()
	list := filepath.Join(base, "sites.txt")
	abs, _ := filepath.Abs(sites)
	if err := os.WriteFile(list, []byte("acme\t"+abs+"/standard\nbakery\t"+abs+"/bedrock\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ds := "--advisories=" + manyFindings(t, 1)
	run := func(out, file string, more ...string) result {
		return runCmd(append([]string{"scan-all", "--out=" + filepath.Join(base, out), "--sites-file=" + list, ds, "--fail-on=medium", "--accepted=" + file}, more...)...)
	}
	acme := entry("id-00", "core", "wordpress", "2027-01-01", `,"labels":["acme"]`)
	both := entry("id-00", "core", "wordpress", "2027-01-01", `,"labels":["acme","bakery"]`)
	r := run("a", acceptedFile(t, acme))
	if r.code != exitThreshold || strings.Contains(r.stderr, "accepted file") ||
		!strings.Contains(r.stderr, "bakery: --fail-on=medium: 1 possible") || !strings.Contains(r.stderr, "acme: --fail-on=medium: none open") {
		t.Errorf("one site accepted: %+v", r)
	}
	if !regexp.MustCompile(`acme: .*1 accepted`).MatchString(r.stdout) {
		t.Errorf("status line of acme: %s", r.stdout)
	}
	r = run("b", acceptedFile(t, both, entry("gone", "plugin", "x", "2027-01-01", ""), entry("gone", "plugin", "y", "2027-01-01", `,"labels":["closed"]`)))
	if r.code != exitOK || strings.Count(r.stderr, "accepted file:") != 1 ||
		!strings.Contains(r.stderr, "matched nothing: entry 2 (plugin x, gone), entry 3 (plugin y, gone; no site here has its label)") {
		t.Errorf("both accepted: %+v", r)
	}
	r = run("c", acceptedFile(t, both, entry("gone", "plugin", "x", "2027-01-01", "")), base+"/no-such-site")
	if r.code != exitFatal || !strings.Contains(r.stderr, "Something could not be checked, so do not remove an entry for that reason alone") {
		t.Errorf("a site failed: %+v", r)
	}
	// A file inside the second site is refused for the whole run.
	site := filepath.Join(base, "third")
	if err := os.CopyFS(site, os.DirFS(sites+"/standard")); err != nil {
		t.Fatal(err)
	}
	in := filepath.Join(site, "wp-content", "a.json")
	b, _ := os.ReadFile(acceptedFile(t, both))
	if err := os.WriteFile(in, b, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, more := range [][]string{{site}, {site, "--dry-run"}} {
		if r := run("d", in, more...); r.code != exitUsage || r.stdout != "" || !strings.Contains(r.stderr, "third: the accepted file is inside this site directory") {
			t.Errorf("%q: %+v", more, r)
		}
	}
	if _, err := os.Stat(filepath.Join(base, "d")); err == nil {
		t.Error("the output directory was created")
	}
}

// TestAcceptedDryRun opens nothing: a file that does not exist is fine.
func TestAcceptedDryRun(t *testing.T) {
	oneLine := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	r := runCmd("scan", "somewhere", "--dry-run", "--advisories=elsewhere.json", "--accepted=accepted.json")
	if r.code != exitOK || !strings.Contains(oneLine(r.stdout), "Accepted vulnerabilities file: accepted.json, whole file") {
		t.Errorf("%+v", r)
	}
	r = runCmd("scan", "somewhere", "--dry-run", "--advisories=elsewhere.json", "--accepted=somewhere/accepted.json")
	if r.code != exitOK || !strings.Contains(oneLine(r.stdout), "accepted.json is inside the scan directory; the scan would refuse it") {
		t.Errorf("%+v", r)
	}
	if r := runCmd("scan", "somewhere", "--dry-run"); !strings.Contains(r.stdout, "Accepted vulnerabilities file: none") {
		t.Errorf("%+v", r)
	}
}

// TestAcceptedFleet: the views judge an acceptance by today, and only open
// findings count for --fail-on.
func TestAcceptedFleet(t *testing.T) {
	scanSupported(t)
	dir := t.TempDir()
	r := runCmd("scan", sites+"/standard", "--label=acme", "--advisories="+manyFindings(t, 1), "--format=json",
		"--accepted="+acceptedFile(t, entry("id-00", "core", "wordpress", "2026-12-20", "")))
	inv := filepath.Join(dir, "acme.json")
	if err := os.WriteFile(inv, []byte(r.stdout), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := runCmd("validate", inv); r.code != exitOK {
		t.Errorf("validate: %+v", r)
	}
	args := []string{"fleet", "findings", dir, "--fail-on=medium"}
	if r := runCmd(args...); r.code != exitOK || !strings.Contains(r.stderr, "none open at or above medium; 1 accepted and not counted") || !strings.Contains(r.stdout, "Reviewed, no fix.") {
		t.Errorf("before the expiry: %+v", r)
	}
	if r := runAt(at("2026-12-21", "00:00:00"), nil, false, args...); r.code != exitThreshold || !strings.Contains(r.stdout, "finding-00") {
		t.Errorf("after the expiry: %+v", r)
	}
	// A diff of a file with itself compares two equal scans, whatever the date.
	if r := runAt(at("2026-12-21", "00:00:00"), nil, false, "fleet", "diff", inv, inv); r.code != exitOK || strings.Contains(r.stdout, "expired") {
		t.Errorf("diff: %+v", r)
	}
}

// TestHelpExampleIsValid loads the file shown by 'fleetrune help accepted'.
func TestHelpExampleIsValid(t *testing.T) {
	page := runWith(map[string]string{"COLUMNS": "40"}, false, "help", "accepted").stdout
	from, to := strings.Index(page, "  {\n"), strings.Index(page, "\n  }\n")
	if from < 0 || to < 0 {
		t.Fatalf("no example on the page:\n%s", page)
	}
	if _, err := accepted.Parse([]byte(page[from:to+4]), at("2026-12-15", "00:00:00")); err != nil {
		t.Errorf("the example is refused: %v", err)
	}
	if !report.ValidDate(exampleExpiry) {
		t.Error("exampleExpiry is not a date")
	}
}

// TestExampleFile: examples/accepted.json accepts two advisories of the sample
// dataset on the standard fixture, and the site label matters for one entry.
func TestExampleFile(t *testing.T) {
	scanSupported(t)
	args := []string{"scan", sites + "/standard", "--advisories=" + sample, "--accepted=../../examples/accepted.json", "--fail-on=high"}
	if r := runCmd(append(args, "--label=acme")...); r.code != exitPartial || !strings.Contains(r.stderr, "none open at or above high; 3 accepted and not counted") {
		t.Errorf("with the label: %+v", r)
	}
	if r := runCmd(append(args, "--label=other")...); r.code != exitThreshold || !strings.Contains(r.stderr, "limited to other site labels") {
		t.Errorf("with another label: %+v", r)
	}
}

// TestExpiredNamedOnce: agency-tools has two entry files in the standard
// fixture, so one entry covers two findings.
func TestExpiredNamedOnce(t *testing.T) {
	scanSupported(t)
	file := acceptedFile(t, entry("00000000-0000-4000-8000-000000000010", "plugin", "agency-tools", "2026-12-14", ""))
	r := runCmd("scan", sites+"/standard", "--advisories="+sample, "--accepted="+file, "--format=json")
	want := "an acceptance has expired, so its 2 findings count again: plugin agency-tools, 00000000-0000-4000-8000-000000000010 (2026-12-14)\n"
	if r.code != exitPartial || !strings.Contains(r.stderr, want) {
		t.Errorf("%+v", r)
	}
	if r := runCmd("scan", sites+"/standard", "--advisories="+sample, "--accepted="+file); !strings.Contains(r.stdout, "2 findings count again, as their acceptance has expired") {
		t.Errorf("text: %+v", r)
	}
}

func TestFailOnText(t *testing.T) {
	for _, c := range []struct {
		open, accepted int
		want           string
	}{
		{0, 0, ""},
		{2, 0, "--fail-on=high: 2 findings at or above high"},
		{1, 3, "--fail-on=high: 1 finding at or above high; 3 accepted and not counted"},
		{0, 1, "--fail-on=high: none open at or above high; 1 accepted and not counted"},
	} {
		if got := (threshold{severity: "high"}).text(c.open, c.accepted, "finding", "findings"); got != c.want {
			t.Errorf("%d, %d: %q, want %q", c.open, c.accepted, got, c.want)
		}
	}
}
