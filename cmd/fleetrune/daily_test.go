package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// has fails unless s has every one of wants.
func has(t *testing.T, name, s string, wants ...string) {
	t.Helper()
	flat := flatten(s)
	for _, w := range wants {
		if !strings.Contains(flat, w) {
			t.Errorf("%s lacks %q:\n%s", name, w, s)
		}
	}
}

func flatten(s string) string { return strings.Join(strings.Fields(s), " ") }

// TestMinSeverityValues: --min-severity takes what --fail-on takes, and what
// it took before.
func TestMinSeverityValues(t *testing.T) {
	high := runCmd("fleet", "findings", fleetDir, "--min-severity=high", "--format=json")
	if high.code != exitOK {
		t.Fatalf("%+v", high)
	}
	if r := runCmd("fleet", "findings", fleetDir, "--min-severity=exploited,high", "--format=json"); r.stdout != high.stdout {
		t.Errorf("exploited,high differs from high, which shows them too:\n%s", r.stdout)
	}
	r := runCmd("fleet", "findings", fleetDir, "--min-severity=exploited")
	has(t, "exploited", r.stdout, "No possible known vulnerabilities that are known to be exploited on the sites that were checked (2 of them only partly).",
		"16 other open findings are not shown because of --min-severity=exploited.", "No site was compared with the list of known exploited vulnerabilities")
	if r := runCmd("fleet", "findings", fleetDir, "--min-severity=informational"); r.code != exitOK {
		t.Errorf("informational: %+v", r)
	}
	for _, v := range []string{"high,critical", "exploited,exploited", "high,", "informational,exploited", "unknown", "unrated", "high, exploited"} {
		if r := runCmd("fleet", "findings", fleetDir, "--min-severity="+v); r.code != exitUsage || r.stdout != "" || !strings.Contains(r.stderr, "--min-severity must be") {
			t.Errorf("%q: %+v", v, r)
		}
	}
}

// copyInv copies a sample inventory to a path below dir, with replacements.
func copyInv(t *testing.T, sample, path string, oldnew ...string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fleetDir, sample))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(oldnew); i += 2 {
		if !strings.Contains(string(b), oldnew[i]) {
			t.Fatalf("%s has no %q", sample, oldnew[i])
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.NewReplacer(oldnew...).Replace(string(b))), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestReport: the report of a saved inventory is the one scan printed, but for
// the confirmed update targets, which an inventory of schema 1.0 does not hold.
func TestReport(t *testing.T) {
	scanSupported(t)
	dir := t.TempDir()
	site := []string{"scan", sites + "/standard", "--advisories=" + sample}
	inv := writeFile(t, "acme.json", runCmd(append(site, "--format=json")...).stdout)
	for _, format := range []string{"text", "markdown"} {
		scan, saved := runCmd(append(site, "--format="+format)...), runCmd("report", inv, "--format="+format)
		if saved.code != exitOK || saved.stderr != "" {
			t.Fatalf("%s: %+v", format, saved)
		}
		const note = ` Where it says "at least", one of the findings may still cover that version, so a later one can be needed.`
		if a, b := flatten(scan.stdout), strings.ReplaceAll(strings.Replace(flatten(saved.stdout), note, "", 1), "at least ", ""); a != b {
			t.Errorf("%s differs:\n%s\n%s", format, a, b)
		}
	}

	// Schema 1.1 holds them.
	ext := append(site, "--exploited=../../testdata/advisories/sample-exploited.json")
	inv11 := writeFile(t, "acme11.json", runCmd(append(ext, "--format=json")...).stdout)
	for _, format := range []string{"text", "markdown"} {
		a, b := runCmd(append(ext, "--format="+format)...).stdout, runCmd("report", inv11, "--format="+format).stdout
		if a != b || strings.Contains(b, "at least") {
			t.Errorf("schema 1.1, %s differs:\n%s\n%s", format, a, b)
		}
	}

	// Colour and width.
	if r := runCmd("report", inv, "--color"); !strings.Contains(r.stdout, "\x1b[") {
		t.Error("--color gives no colour")
	}
	if r := runWith(nil, true, "report", inv, "--no-color"); strings.Contains(r.stdout, "\x1b[") {
		t.Error("--no-color gives colour")
	}
	if r := runCmd("report", inv, "--format=markdown", "--color"); strings.Contains(r.stdout, "\x1b[") {
		t.Error("colour in Markdown")
	}
	for _, w := range []string{"40", "200"} {
		if a, b := runCmd("report", inv, "--width="+w), runWith(map[string]string{"COLUMNS": w}, false, "report", inv); a != b {
			t.Errorf("--width=%s differs from COLUMNS=%s", w, w)
		}
	}

	// What cannot be shown.
	if err := os.WriteFile(filepath.Join(dir, "bad.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	accepted := writeFile(t, "accepted.json", `{"format":"fleetrune-accepted","version":"1.0","accepted":[]}`)
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{}, exitUsage, "report needs the inventory file"},
		{[]string{inv, inv}, exitUsage, "for several sites use: fleetrune fleet summary"},
		{[]string{inv, "--format=json"}, exitUsage, "the inventory file itself is the JSON"},
		{[]string{inv, "--width=39"}, exitUsage, "--width must be a number from 40 to 300"},
		{[]string{inv, "--width=x"}, exitUsage, "invalid value for --width"},
		{[]string{inv, "--color", "--no-color"}, exitUsage, "use one of --color and --no-color"},
		{[]string{dir}, exitFatal, "fleetrune fleet summary"},
		{[]string{filepath.Join(dir, "none.json")}, exitFatal, "none.json: file not found"},
		{[]string{filepath.Join(dir, "bad.json")}, exitFatal, "bad.json: not valid JSON"},
		{[]string{sample}, exitFatal, "not a valid FleetRune inventory"},
		{[]string{accepted}, exitFatal, "is an accepted vulnerabilities file, not an inventory"},
	} {
		r := runCmd(append([]string{"report"}, c.args...)...)
		if r.code != c.code || r.stdout != "" || !strings.Contains(r.stderr, c.want) {
			t.Errorf("%v: %+v, want exit %d and %q", c.args, r, c.code, c.want)
		}
	}
}

// TestReportExpiredAcceptance: what was accepted at the scan counts again once
// the acceptance has run out, and a later look never changes the scan's date.
func TestReportExpiredAcceptance(t *testing.T) {
	scanSupported(t)
	file := acceptedFile(t, entry("00000000-0000-4000-8000-000000000010", "plugin", "agency-tools", "2026-12-20", ""))
	inv := writeFile(t, "acme.json", runCmd("scan", sites+"/standard", "--advisories="+sample, "--accepted="+file, "--format=json").stdout)
	for _, format := range []string{"text", "markdown"} {
		on := func(day int) string {
			r := runAt(time.Date(2026, 12, day, 23, 0, 0, 0, time.UTC), nil, false, "report", inv, "--format="+format)
			if r.code != exitOK {
				t.Fatalf("%+v", r)
			}
			return r.stdout
		}
		before, after := on(20), on(21)
		if strings.Contains(strings.ToLower(before), "expired") || !strings.Contains(strings.ToLower(after), "expired") {
			t.Errorf("%s on the last day:\n%s\nand after it:\n%s", format, before, after)
		}
		if !strings.Contains(after, "2026-12-15") {
			t.Errorf("%s: not dated by the scan", format)
		}
	}
}

// TestFleetDiffDirectories: two folders are compared by label, and the exit
// code says when something is new or was not answered.
func TestFleetDiffDirectories(t *testing.T) {
	root := t.TempDir()
	older, newer := filepath.Join(root, "2026-12-14"), filepath.Join(root, "2026-12-15")
	const day = `"collected_at": "2026-12-15T09:00:00Z"`
	const dayBefore = `"collected_at": "2026-12-14T09:00:00Z"`
	reset := func() {
		t.Helper()
		for _, d := range []string{older, newer} {
			if err := os.RemoveAll(d); err != nil {
				t.Fatal(err)
			}
		}
		copyInv(t, "acme-shop.json", filepath.Join(older, "acme-shop.json"), day, dayBefore)
		copyInv(t, "acme-shop.json", filepath.Join(newer, "other-name.json"))
	}
	run := func(more ...string) result {
		return runCmd(append([]string{"fleet", "diff", older, newer}, more...)...)
	}
	reset()
	// A gap that both scans have is not new, but never goes without a word.
	if r := run("--new-only", "--fail-on=low,exploited"); r.code != exitOK || r.stdout != "Nothing new (1 site compared; 1 not fully checked, as in the old scan).\n" ||
		!strings.Contains(r.stderr, "note: --fail-on=low,exploited: scanned now without --exploited, so nothing is known about exploited findings, as in the old scan: acme-shop") {
		t.Errorf("no list in both scans: %+v", r)
	}
	copyInv(t, "acme-shop.json", filepath.Join(newer, "new-shop.json"), `"label": "acme-shop"`, `"label": "new-shop"`)
	if r := run("--new-only", "--fail-on=low,exploited"); !strings.Contains(r.stderr, "warning: --fail-on=low,exploited: scanned now without --exploited, so nothing is known about exploited findings: new-shop") {
		t.Errorf("no list, new site: %+v", r)
	}
	reset()
	if r := run("--new-only", "--fail-on=low"); r.code != exitOK || r.stdout != "Nothing new (1 site compared).\n" || r.stderr != "" {
		t.Errorf("nothing new: %+v", r)
	}

	// A finding that only the new scan has.
	copyInv(t, "acme-shop.json", filepath.Join(older, "acme-shop.json"), day, dayBefore, "wf-woo-0001", "wf-woo-0009")
	r := run("--new-only", "--fail-on=high")
	if r.code != exitThreshold || !strings.Contains(r.stderr, "--fail-on=high: 1 new finding at or above high") {
		t.Errorf("new finding: %+v", r)
	}
	has(t, "new finding", r.stdout, "NEW FINDINGS (1)", "CVE-2023-52222", "Attribution required")
	if strings.Contains(r.stdout, "resolved") {
		t.Errorf("--new-only shows what was resolved:\n%s", r.stdout)
	}
	has(t, "without --new-only", run().stdout, "1 resolved")
	// The filter does not change what --fail-on counts.
	if r := run("--new-only", "--min-severity=critical", "--fail-on=high"); r.code != exitThreshold || !strings.HasPrefix(r.stdout, "Nothing new at critical or above (1 site compared; 1 other finding left out") {
		t.Errorf("hidden finding: %+v", r)
	}
	if r := run("--fail-on=critical"); r.code != exitOK {
		t.Errorf("below the level: %+v", r)
	}

	// 5 wins over 1.
	copyInv(t, "bakery.json", filepath.Join(older, "bakery.json"))
	if r := run("--fail-on=high"); r.code != exitThreshold || !strings.Contains(r.stderr, "not scanned now: Bäckerei Müller") {
		t.Errorf("both: %+v", r)
	}
	reset()
	copyInv(t, "bakery.json", filepath.Join(older, "bakery.json"))
	if r := run("--new-only", "--fail-on=high"); r.code != exitPartial || !strings.Contains(r.stdout, "Not scanned now: Bäckerei Müller") {
		t.Errorf("not scanned: %+v", r)
	}
	if r := run("--new-only"); r.code != exitOK || !strings.Contains(r.stdout, "Not scanned now: Bäckerei Müller") {
		t.Errorf("not scanned, no --fail-on: %+v", r)
	}

	// A file that does not load is never silent.
	reset()
	if err := os.WriteFile(filepath.Join(newer, "broken.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := run("--new-only"); r.code != exitPartial || !strings.Contains(r.stderr, "skipped broken.json") || !strings.Contains(r.stdout, "2026-12-15/broken.json") {
		t.Errorf("broken file: %+v", r)
	}

	// What cannot be compared.
	empty := t.TempDir()
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{older, filepath.Join(newer, "other-name.json")}, exitUsage, "not one of each"},
		{[]string{older, older + "/."}, exitUsage, "the same directory twice"},
		{[]string{empty, newer}, exitFatal, filepath.Base(empty) + ": no inventory could be loaded"},
		{[]string{older, root}, exitFatal, "such as the newest: " + filepath.Base(root) + "/2026-12-15"},
		{[]string{older, newer, "--fail-on="}, exitUsage, "--fail-on needs a value"},
		{[]string{older, newer, "--min-severity=" + secret}, exitUsage, "--min-severity must be"},
		{[]string{older, newer, "--fail-on=" + secret}, exitUsage, "--fail-on must be"},
	} {
		r := runCmd(append([]string{"fleet", "diff"}, c.args...)...)
		if r.code != c.code || r.stdout != "" || !strings.Contains(r.stderr, c.want) || strings.Contains(r.stderr, secret) {
			t.Errorf("%v: %+v, want exit %d and %q", c.args, r, c.code, c.want)
		}
	}
}

// TestFleetDiffFilesKeepTheirView: --fail-on alone does not change what two
// files print; --new-only does.
func TestFleetDiffFilesKeepTheirView(t *testing.T) {
	b, a := fleetDir+"/gallery-before.json", fleetDir+"/gallery-after.json"
	for _, format := range []string{"text", "markdown", "csv", "json"} {
		plain, gate := runCmd("fleet", "diff", b, a, "--format="+format), runCmd("fleet", "diff", b, a, "--format="+format, "--fail-on=low")
		if strings.Contains(plain.stdout, "FLEET CHANGES") || strings.Contains(plain.stdout, "across the fleet") || strings.Contains(plain.stdout, "not_scanned_now") {
			t.Errorf("%s: two files without a filter show the view for a fleet", format)
		}
		if plain.code != exitOK || plain.stdout != gate.stdout || gate.code != exitThreshold {
			t.Errorf("%s: exit %d and %d", format, plain.code, gate.code)
		}
	}
	if r := runCmd("fleet", "diff", b, a, "--new-only"); !strings.HasPrefix(r.stdout, "FLEET CHANGES") || strings.Contains(r.stdout, "COMPONENTS\n") {
		t.Errorf("--new-only: %s", r.stdout)
	}
}

// TestHelpfulRefusals: common mistakes are answered with what to do instead.
func TestHelpfulRefusals(t *testing.T) {
	root := t.TempDir()
	copyInv(t, "acme-shop.json", filepath.Join(root, "inventories", "2026-12-09", "a.json"))
	copyInv(t, "acme-shop.json", filepath.Join(root, "inventories", "2026-12-15", "a.json"))
	if err := os.MkdirAll(filepath.Join(root, "inventories", "2026-12-16"), 0o700); err != nil { // empty
		t.Fatal(err)
	}
	list := writeFile(t, "sites.txt", "a\t/srv/a\n# x\nb ~/sites/b\n")
	newest := filepath.Base(root) + "/inventories/2026-12-15"
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"fleet", "summary", root}, exitFatal, newest},
		{[]string{"fleet", "findings", filepath.Join(root, "inventories")}, exitFatal, "such as the newest: inventories/2026-12-15"},
		{[]string{"fleet", "find", fleetDir, "akismet"}, exitUsage, "the plugin name comes first"},
		{[]string{"fleet", "find", fleetDir}, exitUsage, "the plugin name comes first"},
		{[]string{"fleet", "find", fleetDir + "/acme-shop.json", "akismet"}, exitUsage, "the plugin name comes first"},
		{[]string{"fleet", "finding", fleetDir}, exitUsage, "did you mean: fleetrune fleet findings?"},
		{[]string{"scan", "x", "--advisories=~/a.json"}, exitUsage, `--advisories starts with ~`},
		{[]string{"scan", "x", "--exploited", "~/a.json"}, exitUsage, `--exploited starts with ~`},
		{[]string{"scan-all", "x", "--out=~/o"}, exitUsage, `--out starts with ~`},
		{[]string{"scan-all", "--out=o", "--sites-file=" + list}, exitUsage, "--sites-file line 3: the directory starts with ~"},
		{[]string{"report", "~/a.json"}, exitUsage, `write "$HOME/..." instead`},
		{[]string{"findings", fleetDir}, exitUsage, "Did you mean: fleetrune fleet findings"},
		{[]string{"fetch"}, exitUsage, "fleetrune-advisories fetch"},
		{[]string{"sacn", "x"}, exitUsage, "Did you mean: fleetrune scan\n"},
		{[]string{"/var/www/example.com"}, exitUsage, "fleetrune scan DIR"},
		{[]string{"acme.json"}, exitUsage, "fleetrune report FILE"},
		{[]string{"scan", "x", "--json"}, exitUsage, "use --format=json"},
		{[]string{"scan", "x", "--output=" + secret}, exitUsage, "use a redirect"},
		{[]string{"scan-all", "x", "--output=" + secret}, exitUsage, "use --out=DIR"},
		{[]string{"fleet", "findings", "x", "--severity=" + secret}, exitUsage, "use --min-severity=LEVEL"},
		{[]string{"scan", "x", "--severity=" + secret}, exitUsage, "use --fail-on=LEVEL"},
		{[]string{"scan", "x", "--advisorys=" + secret}, exitUsage, "did you mean --advisories?"},
		{[]string{"scan-all", "x", "--out=" + filepath.Join(root, "no", "such")}, exitUsage, "mkdir -p -m 700"},
	} {
		r := runCmd(c.args...)
		if r.code != c.code || r.stdout != "" || !strings.Contains(r.stderr, c.want) || strings.Contains(r.stderr, secret) || strings.Contains(r.stderr, root) {
			t.Errorf("%v: %+v, want exit %d and %q", c.args, r, c.code, c.want)
		}
	}
	// A package name with a slash is no swapped argument, and nothing is
	// suggested for a name that is like none.
	if r := runCmd("fleet", "find", "acme/forms", fleetDir); r.code != exitOK || !strings.Contains(r.stdout, "No match in 1 inventory") {
		t.Errorf("package: %+v", r)
	}
	if r := runCmd("scan", "x", "--frobnicate"); strings.Contains(r.stderr, "mean") {
		t.Errorf("%+v", r)
	}
	if r := runCmd("fleet", "find", "no-such", fleetDir, "--format=csv"); r.code != exitOK || !strings.Contains(r.stderr, "no match in 8 inventories") {
		t.Errorf("csv without a match: %+v", r)
	}
}

// TestScanHints: the messages of scan for the wrong folder or a raw feed.
func TestScanHints(t *testing.T) {
	scanSupported(t)
	feeds := "../../testdata/advisories/"
	zip := writeFile(t, "all.zip", "PK\x03\x04rest")
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"scan", sites + "/standard/wp-content"}, "Give the directory above it"},
		{[]string{"scan", sites}, "fleetrune scan-all --out=DIR " + sites + "/*/"},
		{[]string{"scan", sites + "/standard", "--advisories=" + feeds + "wordfence-sample-feed.json"}, "convert --source=wordfence"},
		{[]string{"scan", sites + "/standard", "--advisories=" + feeds + "cisa-kev-sample.json"}, "convert --source=cisa-kev"},
		{[]string{"scan", sites + "/standard", "--advisories=" + zip}, "convert --source=osv-packagist"},
		{[]string{"scan", sites + "/standard", "--advisories=" + feeds + "osv-sample/GHSA-0000-0000-0001.json"}, "Copy the whole file again"},
	} {
		if r := runCmd(c.args...); r.code == exitOK || r.stdout != "" || !strings.Contains(r.stderr, c.want) {
			t.Errorf("%v: %+v, want %q", c.args, r, c.want)
		}
	}
	// A partial scan names the component.
	r := runCmd("scan", sites+"/standard", "--advisories="+sample, "--format=json")
	if !strings.Contains(r.stderr, "cache-control (must-use plugin) has no usable version") {
		t.Errorf("partial: %s", r.stderr)
	}
	// scan-all names acceptances that expire soon, at its end.
	file := acceptedFile(t, entry("00000000-0000-4000-8000-000000000010", "plugin", "agency-tools", "2027-01-05", ""))
	out := filepath.Join(t.TempDir(), "out")
	r = runCmd("scan-all", "--out="+out, "--advisories="+sample, "--accepted="+file, sites+"/standard")
	has(t, "scan-all", r.stdout, "expires within 30 days", "agency-tools", "2027-01-05")
}
