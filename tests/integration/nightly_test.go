package integration

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// nightly runs examples/nightly.sh on a folder of its own.
type nightly struct {
	t    *testing.T
	run  func(env []string, args ...string) (string, int)
	base string
}

func newNightly(t *testing.T) *nightly {
	return &nightly{t, exampleScript(t, "nightly.sh"), filepath.Join(t.TempDir(), "fleetrune")}
}

// next makes today's results those of an earlier day.
func (n *nightly) next() {
	n.t.Helper()
	dir := filepath.Join(n.base, "inventories")
	old := filepath.Join(dir, "2026-01-01")
	if err := os.RemoveAll(old); err != nil {
		n.t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, time.Now().Format("2006-01-02")), old); err != nil {
		n.t.Fatal(err)
	}
}

func (n *nightly) check(step string, env []string, want int, has, hasNot []string) {
	n.t.Helper()
	out, code := n.run(env, n.base)
	if code != want {
		n.t.Fatalf("%s: exit %d, want %d\n%s", step, code, want, out)
	}
	if want == 0 && out != "" {
		n.t.Errorf("%s: printed\n%s", step, out)
	}
	// What was printed can be read later, with the day it is from.
	if last, _ := os.ReadFile(filepath.Join(n.base, "last-report.txt")); want != 0 && !strings.Contains(out, "ALERT_ON") &&
		(string(last) != out || !strings.HasPrefix(out, "FleetRune: "+time.Now().Format("2006-01-02"))) {
		n.t.Errorf("%s: last-report.txt has\n%s\nprinted was\n%s", step, last, out)
	}
	flat := strings.Join(strings.Fields(out), " ")
	for _, w := range has {
		if !strings.Contains(flat, w) {
			n.t.Errorf("%s: no %q in\n%s", step, w, out)
		}
	}
	for _, w := range hasNot {
		if strings.Contains(flat, w) {
			n.t.Errorf("%s: %q in\n%s", step, w, out)
		}
	}
}

func (n *nightly) list(lines ...string) {
	writeFile(n.t, filepath.Join(n.base, "sites.txt"), strings.Join(lines, "\n")+"\n")
}

// acmePremium writes the one plugin of testdata that has a critical finding.
func acmePremium(t *testing.T, site, version string) {
	writeFile(t, filepath.Join(site, "web", "app", "plugins", "acme-premium", "acme-premium.php"), "<?php\n/*\nPlugin Name: Acme\nVersion: "+version+"\n*/\n")
}

// examples/nightly.sh prints only what is new, and nothing when nothing is.
func TestNightlyExample(t *testing.T) {
	n := newNightly(t)
	base, next, check := n.base, n.next, n.check

	shop := filepath.Join(t.TempDir(), "shop")
	copyTree(t, site("bedrock"), shop)
	list := filepath.Join(base, "sites.txt")
	writeFile(t, list, "bakery "+site("standard")+"\nshop "+shop+"\n")
	log := "The complete output of this run is in " + filepath.Join(base, "last-run.log")
	check("no data", nil, 2, []string{"the check could not run (exit code 2). check-sites.sh: ", "wordfence.json is missing", log}, nil)

	sampleData(t, filepath.Join(base, "data"), time.Hour)
	exploited := filepath.Join(base, "data", "cisa-kev.json")
	list1, err := os.ReadFile(exploited)
	if err != nil {
		t.Fatal(err)
	}
	// Before attackers were known to use the WordPress core finding.
	writeFile(t, exploited, strings.ReplaceAll(string(list1), "CVE-2026-90009", "CVE-2026-80009"))
	check("first run", nil, 5, []string{"local, the first run", "acme-premium", "vlucas/phpdotenv"}, nil)
	next()
	check("nothing new", nil, 0, nil, nil)
	next()

	writeFile(t, exploited, string(list1))
	check("now exploited", nil, 5, []string{"FLEET CHANGES:", " (UTC)", "compared with the run of " + time.Now().Format("2006-01-02"), "CVE-2026-90009"}, []string{"acme-premium"})
	next()
	check("the day after", nil, 0, nil, nil)
	next()

	acmePremium(t, shop, "3.1.0")
	check("new finding", nil, 5, []string{"shop", "acme-premium"}, []string{"NOT CHECKED", "vlucas/phpdotenv"})
	next()

	// An accepted finding is silent until its acceptance ends.
	accepted := filepath.Join(base, "accepted.json")
	entry := func(expires time.Time) {
		t.Helper()
		writeFile(t, accepted, `{"format":"fleetrune-accepted","version":"1.0","accepted":[{"advisory_id":"00000000-0000-4000-8000-000000000011","component_type":"plugin","slug":"acme-premium","reason":"Patched.","expires":"`+expires.Format("2006-01-02")+`"}]}`)
	}
	entry(time.Now().AddDate(0, 1, 0))
	check("accepted", nil, 0, nil, nil)
	next()
	entry(time.Now().AddDate(0, 0, -2))
	check("acceptance ended", nil, 5, []string{"acme-premium"}, nil)
	next()
	check("ended the day before", nil, 0, nil, nil)
	next()

	writeFile(t, list, "bakery "+site("standard")+"\nshop "+shop+"-moved\n")
	gone := []string{"NOT CHECKED:", "shop: the scan directory does not exist"}
	check("site gone", nil, 4, append(gone, "Not scanned now: shop."), []string{"acme-premium"})
	check("still listed, still gone", nil, 4, gone, []string{"Not scanned now"})
	writeFile(t, list, "bakery "+site("standard")+"\nshop "+shop+"\n")
	check("site back", nil, 0, nil, nil)
	next()

	sampleData(t, filepath.Join(base, "data"), 9*24*time.Hour)
	check("old data", nil, 3, []string{"THE VULNERABILITY DATA IS OLD", "advisory dataset is older than the allowed age"}, []string{"acme-premium"})
	next()
	writeFile(t, accepted, "{")
	// With a site that was copied: the error is there, not what went well before it.
	writeFile(t, filepath.Join(base, "hosting.txt"), "copied rsync "+site("standard")+"\n")
	check("broken accepted file", nil, 2, []string{"the check could not run (exit code 2). fleetrune: error: ", "accepted file", log}, []string{"snapshot in"})
}

// The mail says why a site could not be copied, and nothing about flags that the
// person who reads it never gave.
func TestNightlyMailText(t *testing.T) {
	n := newNightly(t)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	hosting := filepath.Join(n.base, "hosting.txt")
	log := "The complete output of this run is in " + filepath.Join(n.base, "last-run.log")
	rsh := filepath.Join(t.TempDir(), "rsh")
	writeFile(t, rsh, "#!/bin/sh\nprintf 'Welcome\\033[31m to web1\\n' >&2\necho 'deploy@web1: Permission denied (publickey).' >&2\nexit 255\n")
	if err := os.Chmod(rsh, 0o700); err != nil {
		t.Fatal(err)
	}
	env := []string{"RSYNC_RSH=" + rsh}
	empty := t.TempDir()
	failed := []string{"NOT CHECKED:", "shop: COPY FAILED", "deploy@web1: Permission denied (publickey).", "cannot list web1:shop/",
		"old: COPY FAILED", "no wp-includes/version.php in " + empty + "/", log}
	not := []string{"the scan directory does not exist", "snapshot in", "--fail-on", "\x1b"}

	writeFile(t, hosting, "shop rsync web1:shop\nold rsync "+empty+"\n")
	n.check("no site", env, 4, append([]string{"no site could be checked"}, failed...), not)
	writeFile(t, hosting, "bakery rsync "+site("standard")+"\nshop rsync web1:shop\nold rsync "+empty+"\n")
	n.list("gone " + empty + "/gone")
	n.check("some sites", env, 5, append(failed, "gone: the scan directory does not exist", "not shown because of the alert level.", "Only partly checked"), []string{"--min-severity", "--fail-on", "shop: the scan", "snapshot in", "fleetrune: ", "\x1b"})
	n.next()
	// Each reason stands under its own site, and only there.
	out, _ := n.run(env, n.base)
	shop, old := strings.Index(out, "shop: COPY FAILED"), strings.Index(out, "old: COPY FAILED")
	if denied, missing := strings.Index(out, "Permission denied"), strings.Index(out, "no wp-includes"); shop < 0 || denied < shop || old < denied || missing < old || strings.Count(out, "Permission denied") != 1 {
		t.Errorf("order:\n%s", out)
	}
	n.next()

	// What the program could not use is still said.
	writeFile(t, hosting, "bakery rsync "+site("standard")+"\n")
	if err := os.Remove(filepath.Join(n.base, "sites.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(n.base, "data", "cisa-kev.json")); err != nil {
		t.Fatal(err)
	}
	n.check("a level that asks for a list", []string{"ALERT_ON=critical,exploited"}, 5, []string{"No site was compared with the list of known exploited vulnerabilities", "data/cisa-kev.json"}, []string{"--fail-on", "--exploited"})
	n.check("narrow terminal", []string{"ALERT_ON=medium,exploited", "COLUMNS=40"}, 5, []string{"ALERT_ON=medium,exploited", "data/cisa-kev.json"}, []string{"--min-severity", "--fail-on", "--exploited"})
}

// examples/nightly.sh is silent only when nothing got worse, and that includes
// what is known about a site. Each loss is said once.
func TestNightlyLostChecks(t *testing.T) {
	n := newNightly(t)
	shop, data := filepath.Join(t.TempDir(), "shop"), filepath.Join(n.base, "data")
	copyTree(t, site("bedrock"), shop)
	acmePremium(t, shop, "3.1.0")
	bakery, listed := "bakery "+site("standard"), "shop "+shop
	n.list(bakery, listed)
	sampleData(t, data, time.Hour)
	quiet := func(step string) {
		t.Helper()
		n.next()
		n.check(step+", the day after", nil, 0, nil, nil)
		n.next()
	}
	n.check("first run", nil, 5, []string{"the first run", "Only partly checked"}, nil)
	quiet("first run") // both sites are partial, as they were

	// A critical finding that can no longer be verified.
	acmePremium(t, shop, "")
	n.check("version gone", nil, 4, []string{"Only partly checked now (acme-premium (plugin) has no usable version): shop.", "1 finding of the old scan could not be checked now", "Severity then: 1 critical. On: shop."}, []string{"checked now (cache-control"})
	quiet("version gone")
	acmePremium(t, shop, "3.1.0")
	n.check("version back", nil, 5, []string{"acme-premium"}, nil)
	quiet("version back")

	// Data that the last run had.
	for _, c := range []struct {
		file, want, back string
		code             int
	}{
		{"cisa-kev.json", "Scanned now without the list, so nothing is known about exploited findings: bakery, shop.", "NOW KNOWN TO BE EXPLOITED", 5},
		{"osv-packagist.json", "Composer packages no longer checked: bakery, shop.", "2 open findings could not be compared and may be new.", 4},
	} {
		file, path := c.file, filepath.Join(data, c.file)
		if err := os.Rename(path, path+".away"); err != nil {
			t.Fatal(err)
		}
		n.check("without "+file, nil, 4, []string{c.want}, []string{"--exploited"})
		quiet("without " + file)
		if err := os.Rename(path+".away", path); err != nil {
			t.Fatal(err)
		}
		n.check("with "+file, nil, c.code, []string{c.back}, []string{"--exploited"})
		quiet("with " + file)
	}

	// A site that is off the list, by mistake or not.
	n.list(bakery)
	n.check("off the list", nil, 4, []string{"Not scanned now: shop."}, []string{"NOT CHECKED"})
	quiet("off the list")
	// Back after days: compared with its last result, not taken for a new site.
	n.list(bakery, listed)
	n.check("back unchanged", nil, 0, nil, nil)
	n.next()
	n.list(bakery)
	n.check("off again", nil, 4, []string{"Not scanned now: shop."}, nil)
	quiet("off again")
	acmePremium(t, shop, "")
	n.list(bakery, listed)
	n.check("back with less", nil, 4, []string{"Severity then: 1 critical. On: shop."}, []string{"New, with nothing to compare with"})
	quiet("back with less")

	// Stopped while it replaced what it remembers: the old folder is used.
	state := filepath.Join(n.base, "reported", "high,exploited")
	if err := os.Rename(state, state+".old"); err != nil {
		t.Fatal(err)
	}
	n.check("stopped while saving", nil, 0, nil, nil)
	n.next()
	n.check("not a level", []string{"ALERT_ON=../high"}, 2, []string{"ALERT_ON must be"}, nil)

	// Two runs on one day: a site that only the first had, and a finding that a
	// run for another level does not show.
	late := filepath.Join(t.TempDir(), "late")
	copyTree(t, site("bedrock"), late)
	acmePremium(t, late, "3.1.0")
	n.list(bakery, listed, "late "+late)
	n.check("another level first", []string{"ALERT_ON=exploited"}, 5, []string{"the first run"}, nil)
	n.check("new site", nil, 5, []string{"late", "acme-premium"}, nil)
	n.list(bakery, listed)
	n.check("second run, site missing", nil, 4, []string{"Not scanned now: late."}, nil)
	quiet("second run")
}

// The first run names the sites that are only partly checked, also when there
// is no finding.
func TestNightlyFirstRunPartial(t *testing.T) {
	n := newNightly(t)
	n.list("shop " + site("bedrock"))
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	env := []string{"ALERT_ON=critical"}
	n.check("first run", env, 4, []string{"the first run", "Only partly checked (acme/private-toolkit (Composer package) has a version that cannot be compared (dev-main)): shop"}, []string{"NOT CHECKED"})
	n.next()
	n.check("the day after", env, 0, nil, nil)
}

// Plugins that only composer.lock has were not checked. The first mail says so,
// although "fleet findings" ends with 0 for them.
func TestNightlyFirstRunMissing(t *testing.T) {
	n := newNightly(t)
	shop := filepath.Join(t.TempDir(), "shop")
	emptySite(t, shop)
	writeFile(t, filepath.Join(shop, "composer.lock"), `{"packages": [{"name": "wpackagist-plugin/shop-extra", "version": "1.0"}], "packages-dev": []}`)
	n.list("shop " + shop)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	// Nothing else is worth a word, so the mail comes for this alone, once.
	level := []string{"ALERT_ON=critical"}
	n.check("first run", level, 4, []string{"the first run", "composer.lock names plugins or themes that were not found, so not checked (wpackagist-plugin/shop-extra): shop."}, nil)
	n.next()
	n.check("the day after", level, 0, nil, nil)
}

// A run that never told its result is not what the next one compares with.
func TestNightlyStoppedRun(t *testing.T) {
	n := newNightly(t)
	shop := filepath.Join(t.TempDir(), "shop")
	copyTree(t, site("bedrock"), shop)
	both := []string{"bakery " + site("standard"), "shop " + shop}
	n.list(both...)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	n.check("first run", nil, 5, nil, nil)
	n.next()

	// Stopped after the first of two sites, on a day with a new finding.
	acmePremium(t, shop, "3.1.0")
	scripts := t.TempDir()
	raw, err := os.ReadFile(filepath.Join(repoRoot, "examples", "nightly.sh"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(scripts, "nightly.sh"), string(raw))
	writeFile(t, filepath.Join(scripts, "check-sites.sh"), "#!/bin/sh\nday=\"$1/inventories/$(date +%F)\"\nmkdir -p \"$day\"\ncp \"$1/inventories/2026-01-01/bakery.json\" \"$day/\"\nkill -9 $PPID\n")
	if err := os.Chmod(filepath.Join(scripts, "check-sites.sh"), 0o700); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("bash", filepath.Join(scripts, "nightly.sh"), n.base).CombinedOutput()
	if err == nil || len(out) > 0 {
		t.Fatalf("the stopped run: %v\n%s", err, out)
	}
	n.next()

	// The list was cut short as well.
	n.list(both[0])
	n.check("after the stop, one site listed", nil, 4, []string{"Not scanned now: shop."}, nil)
	n.next()
	n.list(both...)
	n.check("after the stop, both sites", nil, 5, []string{"NEW FINDINGS (1)", "acme-premium"}, nil)
	n.next()

	// A result that could not be printed is told by the next run.
	acmePremium(t, shop, "")
	cmd := exec.Command("bash", "-c", `exec bash "$0" "$1" >&-`, filepath.Join(repoRoot, "examples", "nightly.sh"), n.base)
	cmd.Env = append(cleanEnv(), "PATH="+filepath.Dir(scanBin)+string(os.PathListSeparator)+os.Getenv("PATH"))
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("without an output: no error\n%s", out)
	}
	n.next()
	n.check("after a run without an output", nil, 4, []string{"Severity then: 1 critical. On: shop."}, nil)
	n.next()

	// Saved results that cannot be read are never taken for "nothing new".
	saved, err := filepath.Glob(filepath.Join(n.base, "reported", "*", "last", "*.json"))
	if err != nil || len(saved) != 2 {
		t.Fatalf("%q %v", saved, err)
	}
	writeFile(t, saved[0], "{")
	n.check("one saved result broken", nil, 5, []string{"Files that could not be used"}, nil)
	n.next()
	for _, f := range saved {
		writeFile(t, f, "{")
	}
	n.check("all broken", nil, 2, []string{"no inventory could be loaded", "start again"}, nil)
}

// Midnight can come between the start of nightly.sh and that of check-sites.sh.
// The results are then not in the folder of the day before, where those of an
// earlier run would pass for new ones.
func TestNightlyMidnight(t *testing.T) {
	n := newNightly(t)
	shop := filepath.Join(t.TempDir(), "shop")
	copyTree(t, site("bedrock"), shop)
	n.list("bakery "+site("standard"), "shop "+shop)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	asked := filepath.Join(t.TempDir(), "asked")
	// The day ends after the first question which day it is.
	env := append(fakeProgram(t, "date", `if [ "$*" = +%F ]; then if [ -e "$ASKED" ]; then echo 2026-03-02; else : > "$ASKED"; echo 2026-03-01; fi; exit; fi; exec "$REAL" "$@"`), "ASKED="+asked)
	env[0] = strings.Replace(env[0], "PATH=", "PATH="+filepath.Dir(scanBin)+string(os.PathListSeparator), 1)
	n.check("first run", env, 5, nil, nil)
	acmePremium(t, shop, "3.1.0")
	if err := os.Remove(asked); err != nil {
		t.Fatal(err)
	}
	n.check("a new finding at midnight", env, 5, []string{"NEW FINDINGS (1)", "acme-premium"}, nil)
	if days, _ := filepath.Glob(filepath.Join(n.base, "inventories", "*")); len(days) != 1 || filepath.Base(days[0]) != "2026-03-01" {
		t.Errorf("results in %q", days)
	}
	// A day of its own must be a day.
	run := exampleScript(t, "check-sites.sh")
	if out, code := run([]string{"RUN_DATE=../../x"}, n.base); code != 2 || !strings.Contains(out, "RUN_DATE") {
		t.Errorf("exit %d\n%s", code, out)
	}
}

func TestNightlyChecksums(t *testing.T) {
	n := newNightly(t)
	shop := filepath.Join(t.TempDir(), "shop")
	copyTree(t, site("bedrock"), shop)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	file := filepath.Join(n.base, "checksums-6.6.2.json")
	writeFile(t, file, `{"checksums":{"wp-login.php":"d41d8cd98f00b204e9800998ecf8427e"}}`)
	n.list("shop\t" + shop + "\t--core-checksums=" + file)
	level := []string{"ALERT_ON=critical,checksums"}
	n.check("missing", level, 5, []string{"shop", "wp-login.php"}, nil)
	n.next()
	n.check("still missing", level, 0, nil, nil)
	n.next()
	login := filepath.Join(shop, "web/wp/wp-login.php")
	writeFile(t, login, "")
	n.check("restored", level, 0, nil, nil)
	n.next()
	writeFile(t, login, "local edit")
	n.check("changed", level, 5, []string{"shop", "wp-login.php"}, nil)
	n.next()
	n.check("checksums alone", []string{"ALERT_ON=checksums"}, 5, []string{"wp-login.php"}, nil)
}

func TestNightlyChecksumCoverage(t *testing.T) {
	n := newNightly(t)
	shop := filepath.Join(t.TempDir(), "shop")
	copyTree(t, site("bedrock"), shop)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	file := filepath.Join(n.base, "checksums-6.6.2.json")
	writeFile(t, file, `{"checksums":{"wp-login.php":"d41d8cd98f00b204e9800998ecf8427e"}}`)
	n.list("shop\t" + shop + "\t--content-dir=web/app\t--core-checksums=" + file)
	n.check("default", nil, 5, []string{"high,exploited,checksums", "wp-login.php"}, nil)
	n.next()
	n.list("shop\t" + shop + "\t--content-dir=web/app\t--core-checksums=" + t.TempDir())
	n.check("no release", nil, 4, []string{"shop", "no_checksums_for_version"}, nil)
	n.next()
	n.check("still no release", nil, 0, nil, nil)
}

func TestNightlyPrograms(t *testing.T) {
	n := newNightly(t)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	writeFile(t, filepath.Join(n.base, "hosting.txt"), "shop rsync "+site("standard")+"\n")
	for _, tc := range []struct{ program, variable string }{
		{"fleetrune", "FLEETRUNE"}, {"rsync", "FLEETRUNE_RSYNC"},
	} {
		n.check(tc.program, []string{tc.variable + "=" + filepath.Join(n.base, "missing")}, 2,
			[]string{tc.program, tc.variable + "=", "PATH"}, nil)
		if raw, err := os.ReadFile(filepath.Join(n.base, "last-run.log")); err != nil || strings.Contains(string(raw), "copying") {
			t.Errorf("started a copy without %s: %v\n%s", tc.program, err, raw)
		}
	}
	// The same program for scan-all, findings and diff, even with spaces.
	path := filepath.Join(n.base, "my scanner")
	writeFile(t, path, "#!/bin/sh\necho \"$1 $2\" >> \"$0.calls\"\nexec '"+scanBin+"' \"$@\"\n")
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	env := []string{"FLEETRUNE=" + path, "FLEETRUNE_ADVISORIES=/missing", "ALERT_ON=critical"}
	n.check("custom path", env, 5, []string{"ALERT_ON=critical"}, []string{"--min-severity", "--fail-on"})
	n.check("again", env, 0, nil, nil)
	raw, err := os.ReadFile(path + ".calls")
	if err != nil || strings.Count(string(raw), "scan-all ") != 2 || !strings.Contains(string(raw), "fleet findings\n") || !strings.Contains(string(raw), "fleet diff\n") {
		t.Errorf("calls: %v\n%s", err, raw)
	}
}

func TestNightlyAttribution(t *testing.T) {
	n := newNightly(t)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	n.list("shop " + site("standard"))
	out, code := n.run(nil, n.base)
	if code != 5 || strings.Contains(out, "--min-severity") || strings.Contains(out, "ALERT_ON=") {
		t.Errorf("exit %d\n%s", code, out)
	}
	raw, err := os.ReadFile(sampleDS)
	if err != nil {
		t.Fatal(err)
	}
	data := decodeOne(t, string(raw))
	flat := strings.Join(strings.Fields(out), " ")
	if !strings.Contains(flat, data["attribution"].(string)) {
		t.Errorf("incomplete attribution:\n%s", out)
	}
}

func TestSystemdFetch(t *testing.T) {
	unit := readTemplate(t, "systemd/fleetrune-fetch.service")
	const fetch = "ExecStart=/usr/local/bin/fleetrune-advisories fetch "
	const out = " --out-dir=/var/lib/fleetrune/data "
	if !strings.Contains(unit, "Type=oneshot\n") || !strings.Contains(unit,
		fetch+"--source=all"+out+"--timeout=15m\n"+
			fetch+"--source=releases"+out+"--timeout=30m\n") {
		t.Error("fleetrune-fetch.service must fetch vulnerability data and releases separately")
	}
}

func TestScheduledFetch(t *testing.T) {
	needTool(t, "sh")
	home := t.TempDir()
	path := filepath.Join(home, "my fetcher")
	writeFile(t, path, `#!/bin/sh
case "$2" in
  --source=all) [ "$WORDFENCE_API_KEY" = synthetic ] || exit 1 ;;
  --source=releases) [ -z "$WORDFENCE_API_KEY" ] || exit 1 ;;
esac
echo "$*" >> "$HOME/calls"
echo "progress" >&2
if [ -f "$HOME/$2" ]; then exit 4; fi
`)
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	run := func(bin string) result {
		t.Helper()
		return runBin(t, "sh", runOpts{env: append(cleanEnv(), "HOME="+home, "FLEETRUNE_ADVISORIES="+bin)}, "examples/fetch-data.sh")
	}
	if r := run(path + ".missing"); r.code != 2 || !strings.Contains(r.out(), "fleetrune-advisories") || !strings.Contains(r.out(), "FLEETRUNE_ADVISORIES=") {
		t.Errorf("before reading the key: %d %s", r.code, r.out())
	}
	writeFile(t, filepath.Join(home, "fleetrune/wordfence.env"), "WORDFENCE_API_KEY=synthetic\n")
	if r := run(path); r.code != 0 || r.stdout+r.stderr != "" {
		t.Fatalf("fetch: %d %s", r.code, r.out())
	}
	want := "fetch --source=all --out-dir=" + home + "/fleetrune/data --timeout=15m\n" +
		"fetch --source=releases --out-dir=" + home + "/fleetrune/data --timeout=30m\n"
	calls := filepath.Join(home, "calls")
	if raw, err := os.ReadFile(calls); err != nil || string(raw) != want {
		t.Errorf("fetch: %v %q", err, raw)
	}
	for _, source := range []string{"all", "releases"} {
		writeFile(t, calls, "")
		fail := filepath.Join(home, "--source="+source)
		writeFile(t, fail, "")
		if r := run(path); r.code != 4 || !strings.Contains(r.stderr, source) {
			t.Errorf("failed %s: %d %s", source, r.code, r.out())
		}
		if raw, err := os.ReadFile(calls); err != nil || string(raw) != want {
			t.Errorf("fetch with failed %s: %v %q", source, err, raw)
		}
		if err := os.Remove(fail); err != nil {
			t.Fatal(err)
		}
	}
}

// A flag name in an advisory is part of the title. Filtering the report
// must not change the text or the link.
func TestNightlyAdvisoryText(t *testing.T) {
	n := newNightly(t)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	n.list("shop " + site("standard"))
	path := filepath.Join(n.base, "data/wordfence.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	const title = "A problem with --min-severity=high"
	body := string(raw)
	for _, v := range decodeOne(t, body)["records"].([]any) {
		r := v.(map[string]any)
		if r["severity"] == "critical" {
			body = strings.ReplaceAll(body, r["title"].(string), title)
			body = strings.ReplaceAll(body, r["reference"].(string), "https://example.com/--min-severity")
		}
	}
	writeFile(t, path, body)
	n.check("advisory text", nil, 5, []string{title, "https://example.com/--min-severity"}, []string{"because of --min-severity"})
}

func TestNightlyIncomplete(t *testing.T) {
	n := newNightly(t)
	shop := filepath.Join(t.TempDir(), "shop")
	emptySite(t, shop)
	writeFile(t, filepath.Join(shop, "wp-content", "plugins", "tools.php"), "<?php\n/*\nPlugin Name: Tools\n*/\n")
	n.list("shop " + shop)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	env := []string{"ALERT_ON=critical", "FAIL_ON_INCOMPLETE=1"}
	n.check("first", env, 6, []string{"INCOMPLETE COVERAGE:", "shop: tools (plugin)", "unknown version"}, []string{"--fail-on", "Composer skipped"})
	n.next()
	n.check("still incomplete", env, 0, nil, nil)
	n.next()
	dir := filepath.Join(shop, "wp-content", "plugins")
	if err := os.Rename(filepath.Join(dir, "tools.php"), filepath.Join(dir, "extra.php")); err != nil {
		t.Fatal(err)
	}
	n.check("same count, different gap", env, 6, []string{"shop: extra (plugin)", "No longer listed", "shop: tools (plugin)"}, nil)
	n.next()
	writeFile(t, filepath.Join(dir, "extra.php"), "<?php\n/*\nPlugin Name: Extra\nVersion: 1.0\n*/\n")
	n.check("last gap gone", env, 6, []string{"No longer listed", "shop: extra (plugin)"}, nil)
	n.next()
	n.check("no lockfile", env, 0, nil, nil)
	n.next()
	n.check("optional", []string{"ALERT_ON=critical"}, 0, nil, nil)
}

func TestNightlyUncheckedGaps(t *testing.T) {
	n := newNightly(t)
	dir := t.TempDir()
	for _, name := range []string{"shop", "old", "closed"} {
		root := filepath.Join(dir, name)
		emptySite(t, root)
		writeFile(t, filepath.Join(root, "wp-content", "plugins", "tools.php"), "<?php\n/*\nPlugin Name: Tools\n*/\n")
	}
	shop := "shop " + filepath.Join(dir, "shop")
	old := "shop: old\t" + filepath.Join(dir, "old")
	closed := "closed " + filepath.Join(dir, "closed")
	n.list(shop, old, closed)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	env := []string{"ALERT_ON=critical", "FAIL_ON_INCOMPLETE=1"}
	n.check("first", env, 6, []string{"shop: tools", "shop: old: tools", "closed: tools"}, nil)
	n.next()
	n.list(shop, closed+"-moved")
	writeFile(t, filepath.Join(dir, "shop", "wp-content", "plugins", "tools.php"), "<?php\n/*\nPlugin Name: Tools\nVersion: 1.0\n*/\n")
	n.check("removed and failed", env, 4, []string{"No longer listed", "shop: tools", "COVERAGE: Not checked tonight: closed shop: old"},
		[]string{"shop: old: tools", "closed: tools"})
	n.next()
	n.list(shop)
	n.check("still away", env, 0, nil, nil)
}

func TestNightlyCoverageSummaryFailure(t *testing.T) {
	n := newNightly(t)
	shop := filepath.Join(t.TempDir(), "shop")
	emptySite(t, shop)
	n.list("shop " + shop)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	env := []string{"ALERT_ON=critical", "FAIL_ON_INCOMPLETE=1"}
	plugin := filepath.Join(shop, "wp-content", "plugins", "tools.php")
	writeFile(t, plugin, "<?php\n/*\nPlugin Name: Tools\n*/\n")
	n.check("first", env, 6, []string{"shop: tools"}, nil)
	n.next()
	scanner := filepath.Join(t.TempDir(), "scanner")
	writeFile(t, scanner, `#!/bin/sh
if [ "$2" = summary ]; then exit 4; fi
exec fleetrune "$@"
`)
	if err := os.Chmod(scanner, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, plugin, "<?php\n/*\nPlugin Name: Tools\nVersion: 1.0\n*/\n")
	n.check("failed summary", append(env, "FLEETRUNE="+scanner), 2, []string{"could not list the sites checked tonight"}, []string{"No longer listed"})
	n.next()
	n.check("retry", env, 6, []string{"No longer listed", "shop: tools"}, nil)
}

func TestNightlyIncompletePreview(t *testing.T) {
	n := newNightly(t)
	n.list("shop " + site("bedrock"))
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	writeFile(t, filepath.Join(n.base, "upload-list.txt"), "shop.json\t01jfz3k8r2x9q4m7v6c5b1n0tb\tshop\n")
	run := exampleScript(t, "upload-nightly.sh")
	env := []string{"ALERT_ON=critical", "FAIL_ON_INCOMPLETE=1"}
	for _, want := range []int{4, 0} {
		out, code := run(env, n.base, "--url=https://example.com", "--remove-composer")
		if code != want || !strings.Contains(out, "Preview. Nothing has been sent.") {
			t.Fatalf("exit %d, want %d: %s", code, want, out)
		}
	}
}

func TestNightlyCoverageFailure(t *testing.T) {
	n := newNightly(t)
	shop := filepath.Join(t.TempDir(), "shop")
	emptySite(t, shop)
	n.list("shop " + shop)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	scanner := filepath.Join(t.TempDir(), "scanner")
	writeFile(t, scanner, `#!/bin/sh
case "$*" in *--fail-on=incomplete*) exit 4 ;; esac
exec fleetrune "$@"
`)
	if err := os.Chmod(scanner, 0o700); err != nil {
		t.Fatal(err)
	}
	env := []string{"ALERT_ON=critical", "FAIL_ON_INCOMPLETE=1", "FLEETRUNE=" + scanner}
	n.check("failed check", env, 2, []string{"could not check coverage", "FINDINGS"}, nil)
	n.next()
	writeFile(t, filepath.Join(shop, "wp-content", "plugins", "acme-premium.php"), "<?php\n/*\nPlugin Name: Example\nVersion: 3.1.0\n*/\n")
	n.check("new finding too", env, 5, []string{"could not check coverage", "acme-premium", "last-run.log"}, nil)
	n.next()
	writeFile(t, filepath.Join(shop, "wp-content", "plugins", "tools.php"), "<?php\n/*\nPlugin Name: Tools\n*/\n")
	n.check("first good coverage check", env[:2], 6, []string{"tools (plugin)"}, nil)
	n.next()
	n.check("failure with saved gaps", env, 2, []string{"could not check coverage"}, nil)
	n.next()
	n.check("same gaps after failure", env[:2], 0, nil, nil)
	n.next()
	writeFile(t, scanner, `#!/bin/sh
if [ "$2" = diff ]; then exit 2; fi
exec fleetrune "$@"
`)
	writeFile(t, filepath.Join(shop, "wp-content", "plugins", "more.php"), "<?php\n/*\nPlugin Name: More\n*/\n")
	n.check("gap and comparison error", env, 6, []string{"more (plugin)", "Nothing was compared"}, nil)
}

func TestNightlyMissingSoftwareCoverage(t *testing.T) {
	n := newNightly(t)
	shop := filepath.Join(t.TempDir(), "shop")
	emptySite(t, shop)
	writeFile(t, filepath.Join(shop, "composer.lock"), `{"packages":[{"name":"wpackagist-plugin/acme-premium","version":"3.1.0"}]}`)
	n.list("shop " + shop)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	env := []string{"ALERT_ON=critical", "FAIL_ON_INCOMPLETE=1"}
	n.check("missing plugin", env, 4, []string{"INCOMPLETE COVERAGE:", "shop: wpackagist-plugin/acme-premium", "not found on disk"}, []string{"--fail-on=incomplete"})
	n.next()
	n.check("same plugin", env, 0, nil, nil)
}

func TestNightlyReleaseAlerts(t *testing.T) {
	n := newNightly(t)
	n.list("shop " + site("bedrock"))
	data := filepath.Join(n.base, "data")
	sampleData(t, data, time.Hour)
	raw, err := os.ReadFile(filepath.Join(repoRoot, "testdata/advisories/sample-releases.json"))
	if err != nil {
		t.Fatal(err)
	}
	current := strings.Replace(string(raw), "2026-12-15T00:00:00Z", time.Now().UTC().Format(time.RFC3339), 1)
	writeFile(t, filepath.Join(data, "releases.json"), current)
	n.check("findings only", nil, 5, nil, []string{"6.9"})
	n.next()
	alert := []string{"ALERT_ON=updates"}
	n.check("updates", alert, 5, []string{"6.9", "shop", "fleetrune fleet updates DIR --all"}, []string{"new since the previous run"})
	n.next()
	n.check("same release", alert, 0, nil, nil)
	n.next()
	writeFile(t, filepath.Join(data, "releases.json"), strings.ReplaceAll(current, `:"6.9"`, `:"6.9.1"`))
	n.check("later release", alert, 5, []string{"6.9.1", "shop", "new since the previous run"}, []string{"release could not be checked", "not listed ("})
	n.next()
	n.check("later release without opt-in", nil, 0, nil, nil)
	n.next()
	stale := strings.Replace(string(raw), "2026-12-15T00:00:00Z", time.Now().UTC().AddDate(0, 0, -9).Format(time.RFC3339), 1)
	writeFile(t, filepath.Join(data, "releases.json"), strings.ReplaceAll(stale, `:"6.9"`, `:"6.9.1"`))
	n.check("stale release data", alert, 3, []string{"release data is older", "0 confirmed updates", "1 update from stale data not counted"}, nil)
	n.next()
	n.check("stale release data without opt-in", nil, 0, nil, nil)
	n.next()
	writeFile(t, filepath.Join(data, "releases.json"), strings.ReplaceAll(stale, `:"6.9"`, `:"6.9.2"`))
	n.check("new but stale", alert, 3, []string{"shop: not counted: release data is stale", "6.9.2"}, []string{"Nothing was compared", "shop*"})
	n.next()
	writeFile(t, filepath.Join(data, "releases.json"), strings.ReplaceAll(current, `:"6.9"`, `:"6.9.2"`))
	n.check("confirmed", alert, 5, []string{"6.9.2", "shop*"}, nil)
	n.next()
	writeFile(t, filepath.Join(data, "releases.json"), stale)
	n.check("old copy", alert, 3, []string{"shop: not counted"}, nil)
	n.next()
	writeFile(t, filepath.Join(data, "releases.json"), strings.ReplaceAll(current, `:"6.9"`, `:"6.9.2"`))
	n.check("already confirmed", alert, 0, nil, nil)

	n = newNightly(t)
	shop := filepath.Join(t.TempDir(), "shop")
	emptySite(t, shop)
	writeFile(t, filepath.Join(shop, "composer.lock"), `{"packages":[{"name":"wpackagist-plugin/sample","version":"1.0"}]}`)
	n.list("shop " + shop)
	data = filepath.Join(n.base, "data")
	sampleData(t, data, time.Hour)
	writeFile(t, filepath.Join(data, "releases.json"), stale)
	n.check("missing plugin and stale data", alert, 4, []string{"shop: not counted"}, nil)
}

func TestNightlyWorkListVersions(t *testing.T) {
	n := newNightly(t)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	root := filepath.Join(t.TempDir(), "shop")
	copyTree(t, site("standard"), root)
	writeFile(t, filepath.Join(root, "wp-content/plugins/acme-forms.php"), "<?php\nPlugin Name: Forms\nVersion: 1.4.0\n")
	n.list("shop " + root)
	n.check("first run", nil, 5, []string{"4 possible known vulnerabilities", "1 informational notice", "2 findings are known to be exploited", "Update acme-forms (plugin) 1.4.0 → 2.3.2"}, []string{"→ at least 1.5.0"})
}

func TestNightlyFleetCounts(t *testing.T) {
	n := newNightly(t)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	var sites []string
	for i, name := range []string{"shop", "news", "library", "bakery"} {
		root := filepath.Join(t.TempDir(), name)
		copyTree(t, site("standard"), root)
		for _, file := range []string{"one.php", "two.php", "three.php"}[:i] {
			writeFile(t, filepath.Join(root, "wp-content/plugins/agency-tools", file), "<?php\nPlugin Name: Tools\nVersion: 2.0.0\n")
		}
		sites = append(sites, name+" "+root)
	}
	n.list(sites...)
	n.check("first run", []string{"ALERT_ON=low"}, 5, []string{"20 possible known vulnerabilities", "8 findings are known to be exploited"}, nil)
}

func TestNightlyUnreadableDirectory(t *testing.T) {
	n := newNightly(t)
	shop := filepath.Join(t.TempDir(), "shop")
	emptySite(t, shop)
	themes := filepath.Join(shop, "wp-content", "themes")
	if err := os.MkdirAll(themes, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(themes, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(themes, 0755) })
	if _, err := os.ReadDir(themes); err == nil {
		t.Skip("permissions do not count here")
	}
	n.list("shop " + shop)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	n.check("unreadable themes", []string{"FAIL_ON_INCOMPLETE=1"}, 4, []string{"INCOMPLETE COVERAGE:", "shop: themes failed (unreadable): wp-content/themes"}, nil)
}

func TestNightlyClientSections(t *testing.T) {
	n := newNightly(t)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	n.list("shop\t"+site("bedrock")+"\t--client=north", "gallery\t"+site("standard")+"\t--client=south")
	env := []string{"BY_CLIENT=1"}
	n.check("sections", env, 5, []string{"Client ID: north", "Client ID: south"}, nil)
	mail, err := os.ReadFile(filepath.Join(n.base, "last-report.txt"))
	if err != nil {
		t.Fatal(err)
	}
	flat := strings.Join(strings.Fields(string(mail)), " ")
	legend := "- means not available:"
	if strings.Count(flat, legend) != 1 || strings.Index(flat, legend) < strings.LastIndex(flat, "WORDPRESS VERSIONS") {
		t.Error("want one legend after all clients")
	}
	for _, file := range []string{"wordfence.json", "osv-packagist.json"} {
		raw, err := os.ReadFile(filepath.Join(n.base, "data", file))
		if err != nil {
			t.Fatal(err)
		}
		credit := decodeOne(t, string(raw))["attribution"].(string)
		if strings.Count(flat, credit) != 1 || strings.Index(flat, credit) < strings.Index(flat, legend) {
			t.Errorf("want one full attribution for %s after the legend", file)
		}
	}
	n.next()
	n.check("nothing new", env, 0, nil, nil)
	if out, code := n.run([]string{"BY_CLIENT=yes"}, n.base); code != 2 || !strings.Contains(out, "BY_CLIENT must be 0 or 1") {
		t.Fatalf("bad option: exit %d: %s", code, out)
	}
	// A new core advisory affects both sites on a night with no fresh scans.
	path := filepath.Join(n.base, "data", "wordfence.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, strings.ReplaceAll(string(raw), "000000000009", "000000000099"))
	n.list("shop\t"+site("bedrock")+"\t--copy-failed", "gallery\t"+site("standard")+"\t--copy-failed")
	for _, settings := range [][]string{env, nil} {
		out, code := n.run(settings, n.base)
		if code != 5 || strings.Count(out, "Saved in ") != 2 || strings.Count(out, "Attribution required by the advisory data source:") != 1 ||
			strings.Index(out, "Attribution required") < strings.LastIndex(out, "Saved in ") {
			t.Errorf("want one notice per dataset after both rematches, exit %d\n%s", code, out)
		}
	}
}

func TestNightlyWPCLI(t *testing.T) {
	n := newNightly(t)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	file := filepath.Join(n.base, "list.json")
	writeFile(t, file, `[{"name":"acme-premium","status":"inactive"}]`)
	n.list("shop\t" + site("standard") + "\t--wp-cli=" + file)
	n.check("inactive", []string{"ALERT_ON=critical"}, 5, []string{"acme-premium", "inactive", "Delete it if not needed"}, nil)
}
