package integration

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// copiedSite has everything that a scan skips, and that the copying scripts put
// a stand-in for: links, pipes and names that are not accepted.
func copiedSite(t *testing.T, dir string) {
	t.Helper()
	emptySite(t, dir)
	c := filepath.Join(dir, "wp-content")
	for name, version := range map[string]string{"plugins/acme-premium/acme-premium.php": "3.2.0", "plugins/one/one.php": "1.0", "plugins/uploads/a.php": "1.0", "plugins/nothing/nothing.php": "",
		"plugins/foo.php": "1.0", "mu-plugins/foo.php": "2.0", "mu-plugins/loader.php": "1.0", "plugins/a b/a.php": "1.0", "plugins/one/b c.php": "1.0"} {
		writeFile(t, filepath.Join(c, name), pluginHeader(version))
	}
	writeFile(t, filepath.Join(c, "plugins", "one", "wp-config.php"), "<?php\n")
	writeFile(t, filepath.Join(c, "themes", "group", "child", "style.css"), themeHeader("1.0"))
	for _, name := range []string{"plugins/shared", "plugins/one/lib.php", "mu-plugins/drop.php", "themes/linked", "themes/group/linked"} {
		link(t, filepath.Join(c, name))
	}
	mkfifo(t, filepath.Join(c, "plugins", "pipe.php"))
	mkfifo(t, filepath.Join(c, "themes", "pipe"))
	lock, err := os.ReadFile(filepath.Join(site("bedrock"), "composer.lock"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "composer.lock"), string(lock))
}

// A week of examples/nightly.sh with one site that is scanned in its place and
// copied with each script. The copies hold stand-ins for what the scan skips.
// All three must give the same result every day, so that the mail is empty when
// nothing changed on the site, and names all three when something did.
func TestNightlyWeekOfCopies(t *testing.T) {
	n := newNightly(t)
	shop := filepath.Join(t.TempDir(), "shop")
	copiedSite(t, shop)
	content := filepath.Join(shop, "wp-content")
	n.list("local "+shop, "bakery "+site("standard"))
	copies, all := "rsynced rsync "+shop+"\n", "local, rsynced"
	labels := []string{"local", "rsynced"}
	if _, err := exec.LookPath("sftp"); err == nil && localSftpServer() {
		copies, all = copies+"sftped sftp "+shop+"\n", all+", sftped"
		labels = append(labels, "sftped")
	} else {
		t.Log("without sftp")
	}
	hosting := filepath.Join(n.base, "hosting.txt")
	writeFile(t, hosting, copies)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)

	same := func(step string) {
		t.Helper()
		var first string
		for _, label := range labels {
			raw, err := os.ReadFile(filepath.Join(n.base, "inventories", testNow.Format("2006-01-02"), label+".json"))
			if err != nil {
				t.Fatal(err)
			}
			var inv map[string]any
			if err := json.Unmarshal(raw, &inv); err != nil {
				t.Fatal(err)
			}
			delete(inv, "collected_at")
			delete(inv, "label")
			if s := mustJSON(inv); first == "" {
				first = s
			} else if s != first {
				t.Errorf("%s: %s differs from local:\n%s\n%s", step, label, first, s)
			}
		}
	}
	day := func(step string, want int, has ...string) {
		t.Helper()
		n.check(step, nil, want, has, nil)
		same(step)
		n.next()
	}
	replace := func(name string) { // a link in its place
		t.Helper()
		if err := os.RemoveAll(filepath.Join(content, name)); err != nil {
			t.Fatal(err)
		}
		link(t, filepath.Join(content, name))
	}
	remove := func(name string) {
		t.Helper()
		if err := os.RemoveAll(filepath.Join(content, name)); err != nil {
			t.Fatal(err)
		}
	}

	day("monday", 5, "the first run", "vlucas/phpdotenv", "Only partly checked")
	day("tuesday, nothing changed", 0)

	// What is skipped is another thing of the same sort, and what is listed is
	// newer. Nothing got worse.
	remove("plugins/a b")
	writeFile(t, filepath.Join(content, "plugins", "c d", "c.php"), pluginHeader("1.0"))
	remove("themes/linked")
	link(t, filepath.Join(content, "themes", "another"))
	writeFile(t, filepath.Join(content, "plugins", "one", "one.php"), pluginHeader("1.1"))
	day("wednesday, others skipped", 0)

	// One link for another, but this one took the place of a plugin.
	remove("plugins/shared")
	replace("plugins/uploads")
	day("thursday, a plugin is a link now", 4, "uploads (plugin) is not in the incomplete list", all)
	day("friday, as thursday", 0)

	// composer.lock has a plugin that was never installed. It was not checked.
	lock := filepath.Join(shop, "composer.lock")
	raw, err := os.ReadFile(lock)
	if err != nil {
		t.Fatal(err)
	}
	with := strings.Replace(string(raw), `"packages": [`, `"packages": [{"name": "wpackagist-plugin/shop-extra", "version": "1.0"},`, 1)
	if with == string(raw) {
		t.Fatal("composer.lock was not changed")
	}
	writeFile(t, lock, with)
	day("a plugin only in composer.lock", 4, "were not found, so not checked (wpackagist-plugin/shop-extra): "+all+".")
	day("the same plugin the day after", 0)

	// One more link, and a vulnerable version.
	replace("themes/group/child")
	writeFile(t, filepath.Join(content, "plugins", "acme-premium", "acme-premium.php"), pluginHeader("3.1.0"))
	day("saturday, a new finding", 5, "NEW FINDINGS (", "critical acme-premium (plugin)", "local 3.1.0, rsynced 3.1.0", "group/child (theme) is not in the incomplete list", "themes check: symlink_skipped", all)

	// The server does not answer. Then it does, and all is as before.
	if err := os.Rename(shop, shop+".away"); err != nil {
		t.Fatal(err)
	}
	n.check("sunday, no server", nil, 4, []string{"NOT CHECKED:", "rsynced: COPY FAILED", "no wp-includes/version.php in " + shop + "/", "local: the scan directory does not exist", "Not scanned now: " + all + "."}, []string{"NEW FINDINGS", "rsynced: the scan directory"})
	n.next()
	n.check("still no server", nil, 4, []string{"rsynced: COPY FAILED"}, []string{"Not scanned now"})
	n.next()
	if err := os.Rename(shop+".away", shop); err != nil {
		t.Fatal(err)
	}
	day("monday, the server is back", 0)
}

// localSftpServer looks where examples/snapshot-sftp.sh does.
func localSftpServer() bool {
	for _, s := range []string{"/usr/libexec/sftp-server", "/usr/lib/openssh/sftp-server", "/usr/libexec/openssh/sftp-server", "/usr/lib/ssh/sftp-server"} {
		if _, err := os.Stat(s); err == nil {
			return true
		}
	}
	return false
}

// A copy can succeed and still leave a site or a plugin out. Say which
// copy, without putting names from the server in a mail or a webhook.
func TestNightlyCopyWarnings(t *testing.T) {
	n := newNightly(t)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	shop, plain := t.TempDir(), t.TempDir()
	emptySite(t, plain)
	emptySite(t, shop)
	emptySite(t, filepath.Join(shop, "private-folder"))
	writeFile(t, filepath.Join(shop, "wp-content/plugins/old/wp-config.php"), canary)
	link(t, filepath.Join(shop, "wp-content/mu-plugins"))
	writeFile(t, filepath.Join(n.base, "hosting.txt"), "shop rsync "+shop+"\nplain rsync "+plain+"\n")
	want := []string{"COPY WARNINGS:", "shop:", "nested WordPress", "wp-config.php", "symbolic links", "last-run.log"}
	not := []string{"private-folder", "plain:", canary, "--min-severity", "--new-only", "--fail-on"}
	n.check("also a partial scan", nil, 4, want, not)
	n.check("quiet by default", nil, 0, nil, nil)
	opt := []string{"ALERT_COPY_WARNINGS=1"}
	n.check("warnings alone", opt, 4, want, not)
	raw, err := os.ReadFile(filepath.Join(n.base, "last-run.log"))
	if err != nil || !strings.Contains(string(raw), "private-folder") {
		t.Errorf("no detail in the log: %v\n%s", err, raw)
	}
	writeFile(t, filepath.Join(shop, "wp-content/plugins/acme-premium/acme-premium.php"), pluginHeader("3.1.0"))
	n.check("also a new finding", opt, 5, append(want, "NEW FINDINGS"), not)
	writeFile(t, filepath.Join(n.base, "accepted.json"), "{")
	n.check("scan stopped", nil, 2, append(want, "accepted file"), not)
}

func TestNightlyWarningLimit(t *testing.T) {
	n := newNightly(t)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	shop := t.TempDir()
	emptySite(t, shop)
	// A repeated message, a long line and a server banner.
	env := fakeProgram(t, "rsync", `printf 'banner\033[31m\nsnapshot-rsync.sh: warning: %0900d\n' 0 >&2
exec "$REAL" "$@"`)
	env = append(env, "FLEETRUNE="+scanBin, "ALERT_COPY_WARNINGS=1")
	var list strings.Builder
	for i := 0; i < 22; i++ {
		list.WriteString("site-" + string(rune('a'+i)) + " rsync " + shop + "\n")
	}
	writeFile(t, filepath.Join(n.base, "hosting.txt"), list.String())
	out, code := n.run(env, n.base)
	if code != 4 || strings.Count(out, "site-") != 20 || strings.Count(out, "site-a:") != 1 ||
		!strings.Contains(out, "2 more") || strings.Contains(out, "banner") || strings.ContainsAny(out, "\x1b\r") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for line := range strings.SplitSeq(out, "\n") {
		if strings.Contains(line, "site-") && len(line) > 256 {
			t.Errorf("long warning: %q", line)
		}
	}
}

// The collector and scanner run as separate users. A warning from the
// collector must reach the scan with this list only.
func TestNightlyCollectorWarning(t *testing.T) {
	copyOnly := exampleScript(t, "check-sites.sh")
	n := newNightly(t)
	base, src := t.TempDir(), t.TempDir()
	sampleData(t, filepath.Join(base, "data"), time.Hour)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	emptySite(t, src)
	emptySite(t, filepath.Join(src, "private-folder"))
	writeFile(t, filepath.Join(base, "hosting.txt"), "shop rsync "+src+"\r\n")
	if err := os.Symlink(filepath.Join(base, "snapshots/.sites.txt"), filepath.Join(n.base, "sites.txt")); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int{4, 0} {
		if out, code := copyOnly([]string{"FLEETRUNE=/missing"}, "--copy-only", base); code != 0 || strings.Contains(out, "COPY FAILED") {
			t.Fatalf("exit %d\n%s", code, out)
		}
		var has []string
		if want == 4 {
			has = []string{"COPY WARNINGS:", "shop:", "nested WordPress"}
		}
		n.check("separate scan", []string{"ALERT_COPY_WARNINGS=1"}, want, has, []string{"private-folder"})
		if err := os.RemoveAll(filepath.Join(src, "private-folder")); err != nil {
			t.Fatal(err)
		}
	}
}

func TestNightlySFTPWarnings(t *testing.T) {
	n := newNightly(t)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	jail, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	shop := filepath.Join(jail, "site")
	emptySite(t, shop)
	writeFile(t, filepath.Join(shop, "wp-content/themes/extra/Style.css"), themeHeader("1.0"))
	writeFile(t, filepath.Join(n.base, "hosting.txt"), "shared sftp example.org:site\r\n")
	env := append(jailedSFTP(t, jail, ""), "FLEETRUNE="+scanBin, "ALERT_COPY_WARNINGS=1")
	n.check("names left out", env, 4, []string{"COPY WARNINGS:", "shared: names with other capitals"}, []string{"Style.css", "NOT CHECKED"})
}

// A missing content directory makes the copy fail. Fix the list once
// for both steps. Never scan yesterday's copy in the meantime.
func TestNightlyMovedContent(t *testing.T) {
	n := newNightly(t)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	shop := t.TempDir()
	emptySite(t, shop)
	list := filepath.Join(n.base, "hosting.txt")
	writeFile(t, list, "shop rsync "+shop+"\n")
	n.check("standard", nil, 0, nil, nil)
	if err := os.Rename(filepath.Join(shop, "wp-content"), filepath.Join(shop, "app")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(shop, "app/plugins/acme-premium/acme-premium.php"), pluginHeader("3.1.0"))
	n.check("moved", nil, 4, []string{"shop: COPY FAILED", "--content-dir", "hosting.txt"}, nil)
	writeFile(t, list, "shop rsync --content-dir=app "+shop+"\n")
	n.check("custom", nil, 5, []string{"acme-premium"}, []string{"COPY FAILED"})
}

// A new advisory can concern a site even on the night its copy fails.
// Compare with the scan again when the site comes back.
func TestNightlyRematchFailed(t *testing.T) {
	n := newNightly(t)
	shop, data := t.TempDir(), filepath.Join(n.base, "data")
	emptySite(t, shop)
	writeFile(t, filepath.Join(shop, "wp-content/plugins/acme-premium.php"), pluginHeader("3.1.0"))
	writeFile(t, filepath.Join(shop, "wp-content/plugins/cache-control.php"), pluginHeader(""))
	hosting := filepath.Join(n.base, "hosting.txt")
	writeFile(t, hosting, "shop rsync "+shop+"\n")
	sampleData(t, data, time.Hour)
	path := filepath.Join(data, "wordfence.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, strings.Replace(string(raw), `"slug":"acme-premium"`, `"slug":"other"`, 1))
	env := []string{"FAIL_ON_INCOMPLETE=1"}
	n.check("partial scan", env, 4, []string{"cache-control (plugin)"}, nil)
	n.next()
	before := filepath.Join(n.base, "inventories/2026-01-01/shop.json")
	original, err := os.ReadFile(before)
	if err != nil {
		t.Fatal(err)
	}
	date := decodeOne(t, string(original))["collected_at"].(string)[:10]
	writeFile(t, hosting, "shop rsync "+shop+".away\n")
	writeFile(t, path, string(raw))
	n.check("off", append(env, "REMATCH_FAILED=0"), 4, []string{"shop: COPY FAILED"}, []string{"rematch", "acme-premium"})
	want := []string{"shop: COPY FAILED", "Not checked tonight: shop: copy failed", "rematched copy of " + date,
		"shop: copy failed tonight; findings below are from the copy of " + date + " (0 days old), checked against tonight's advisory data",
		"NEW FINDINGS (1)", "acme-premium"}
	n.check("every copy failed", env, 5, want, []string{"No longer listed", "--fail-on", "--min-severity"})
	files, err := filepath.Glob(filepath.Join(n.base, "rematch.*", "shop.json"))
	if err != nil || len(files) != 1 {
		t.Fatalf("rematches: %q, %v", files, err)
	}
	b, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if inv := decodeOne(t, string(b)); inv["rematched"] != true || inv["known_exploited"] == nil {
		t.Errorf("missing rematch or exploited list: %s", b)
	}
	if b, err := os.ReadFile(before); err != nil || string(b) != string(original) {
		t.Errorf("the original changed: %v", err)
	}
	writeFile(t, hosting, "shop rsync "+shop+"\n")
	n.check("copied again", env, 5, []string{"NEW FINDINGS (1)", "acme-premium"}, []string{"copy failed"})
}

// The date in the inventory decides, even when it came from check-sites.sh
// alone. A later rematch and a different label are not scans of this site.
func TestNightlyRematchAge(t *testing.T) {
	n := newNightly(t)
	data, shop := filepath.Join(n.base, "data"), t.TempDir()
	emptySite(t, shop)
	sampleData(t, data, time.Hour)
	n.list("shop\t" + shop + "\t--copy-failed")
	original := scan(t, shop, "--format=json", "--label=shop")
	if original.code != 0 {
		t.Fatal(original.out())
	}
	inv := decodeOne(t, original.stdout)
	now := testNow
	put := func(day string, age time.Duration) string {
		t.Helper()
		at := now.Add(-age).Format(time.RFC3339)
		inv["collected_at"] = at
		writeFile(t, filepath.Join(n.base, "inventories", day, "shop.json"), mustJSON(inv))
		return at[:10]
	}
	old := put("2026-01-01", 7*24*time.Hour+time.Minute)
	inv["label"] = "other"
	put("2026-01-02", time.Hour)
	again := filepath.Join(n.base, "inventories/2026-01-03/shop.json")
	writeFile(t, again, original.stdout)
	r := fleetrune(t, "rematch", again, "--advisories="+filepath.Join(data, "wordfence.json"), "--format=json")
	if r.code != 0 {
		t.Fatal(r.out())
	}
	writeFile(t, again, r.stdout)
	n.check("too old", nil, 4, []string{"shop: copy failed", old, "older than 7 days"}, []string{"findings below"})
	if files, _ := filepath.Glob(filepath.Join(n.base, "rematch.*", "*.json")); len(files) != 0 {
		t.Errorf("rematched: %q", files)
	}
	inv = decodeOne(t, original.stdout)
	date := put("2026-01-02", 6*24*time.Hour+time.Hour)
	n.check("within the limit", nil, 4, []string{"copy of " + date + " (6 days old)"}, []string{"older than 7 days"})
	n.check("updates only", []string{"ALERT_ON=updates"}, 4, []string{"Not checked tonight", "shop"}, []string{"new since the previous run"})
	if out, code := n.run([]string{"REMATCH_FAILED=maybe"}, n.base); code != 2 || !strings.Contains(out, "REMATCH_FAILED") {
		t.Errorf("invalid REMATCH_FAILED: exit %d: %s", code, out)
	}
}

func TestNightlyRematchCleanup(t *testing.T) {
	n := newNightly(t)
	sampleData(t, filepath.Join(n.base, "data"), time.Hour)
	n.list("shop " + site("standard"))
	put := func(name string, days int) string {
		t.Helper()
		dir := filepath.Join(n.base, name)
		writeFile(t, filepath.Join(dir, "shop.json"), "{\n  \"rematched\": true\n}\n")
		// find -mmin compares with the system clock.
		at := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
		if err := os.Chtimes(dir, at, at); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	old := put("rematch.aB012345", 9)
	recent := put("rematch.01234567", 3)
	other := put("rematch.archive", 10)
	writeFile(t, filepath.Join(n.base, "rematch.12345678", "notes"), "keep")
	extra := put("rematch.12345678", 10)
	link := filepath.Join(n.base, "rematch.abcdefgh")
	if err := os.Symlink(other, link); err != nil {
		t.Fatal(err)
	}
	if out, code := n.run([]string{"REMATCH_KEEP_DAYS=-1"}, n.base); code != 2 || !strings.Contains(out, "REMATCH_KEEP_DAYS") {
		t.Errorf("invalid retention: exit %d: %s", code, out)
	}
	n.check("keep all", []string{"REMATCH_KEEP_DAYS=0"}, 5, nil, nil)
	if _, err := os.Stat(old); err != nil {
		t.Error(err)
	}
	n.check("default", nil, 0, nil, nil)
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Error("old rematch still there")
	}
	if _, err := os.Stat(recent); err != nil {
		t.Error(err)
	}
	n.check("shorter", []string{"REMATCH_KEEP_DAYS=2"}, 0, nil, nil)
	if _, err := os.Stat(recent); !os.IsNotExist(err) {
		t.Error("three-day-old rematch still there")
	}
	for _, dir := range []string{other, link, extra} {
		if _, err := os.Stat(filepath.Join(dir, "shop.json")); err != nil {
			t.Error(err)
		}
	}
}

func TestNightlyRematchCoverage(t *testing.T) {
	n := newNightly(t)
	data, plain := filepath.Join(n.base, "data"), t.TempDir()
	emptySite(t, plain)
	sampleData(t, data, time.Hour)
	shop := "shop\t" + site("standard")
	local := "local " + plain
	n.list(local, shop)
	env := []string{"FAIL_ON_INCOMPLETE=1"}
	n.check("gaps", env, 5, []string{"INCOMPLETE COVERAGE:"}, nil)
	n.next()
	n.list(local, shop+"\t--copy-failed")
	out, code := n.run(env, n.base)
	if code != 4 || strings.Count(out, "Not checked tonight:") != 1 || !strings.Contains(out, "shop: copy failed, rematched copy of") ||
		strings.Contains(out, "No longer listed") || strings.Contains(out, "NEW FINDINGS") {
		t.Errorf("missing from the scan: exit %d\n%s", code, out)
	}
	writeFile(t, filepath.Join(data, "wordfence.json"), "{")
	n.list(shop + "\t--copy-failed")
	n.check("unusable data", env, 4, []string{"could not rematch", "last-run.log"}, []string{"findings below"})
}

func TestNightlyRematchUpdates(t *testing.T) {
	n := newNightly(t)
	data := filepath.Join(n.base, "data")
	sampleData(t, data, time.Hour)
	raw, err := os.ReadFile(filepath.Join(repoRoot, "testdata/advisories/sample-releases.json"))
	if err != nil {
		t.Fatal(err)
	}
	current := strings.Replace(string(raw), "2026-12-15T00:00:00Z", testNow.Format(time.RFC3339), 1)
	writeFile(t, filepath.Join(data, "releases.json"), current)
	shop := "shop\t" + site("bedrock")
	alert := []string{"ALERT_ON=updates"}
	n.list(shop)
	n.check("updates", alert, 5, []string{"6.9"}, nil)
	n.next()
	writeFile(t, filepath.Join(data, "releases.json"), strings.ReplaceAll(current, `:"6.9"`, `:"6.9.1"`))
	n.list(shop + "\t--copy-failed")
	n.check("no copy", alert, 4, []string{"shop: copy failed", "rematched copy of", "no fresh update data"}, []string{"6.9.1", "shop*"})
	n.list(shop)
	n.check("fresh scan", alert, 5, []string{"6.9.1", "shop*"}, nil)
}

func TestNightlySeveralDatasets(t *testing.T) {
	n := newNightly(t)
	shop, data := t.TempDir(), filepath.Join(n.base, "data")
	emptySite(t, shop)
	sampleData(t, data, time.Hour)
	raw, err := os.ReadFile(filepath.Join(data, "wordfence.json"))
	if err != nil {
		t.Fatal(err)
	}
	extra := filepath.Join(data, "local notices.json")
	writeFile(t, extra, strings.Replace(string(raw), `"source":"wordfence"`, `"source":"local"`, 1))
	env := []string{"FLEETRUNE_EXTRA_ADVISORIES=" + extra}
	specific := filepath.Join(data, "specific.json")
	file := strings.Replace(string(raw), `"source":"wordfence"`, `"source":"specific"`, 1)
	writeFile(t, specific, file)
	line := "shop\t" + shop + "\t--advisories=" + specific
	n.list(line)
	n.check("scan", env, 0, nil, nil)
	n.next()
	n.list(line + " --copy-failed")
	n.check("rematch", env, 4, []string{"rematched copy"}, nil)
	for _, pattern := range []string{"inventories/2026-01-01/shop.json", "rematch.*/shop.json"} {
		files, err := filepath.Glob(filepath.Join(n.base, pattern))
		if err != nil || len(files) != 1 {
			t.Fatalf("%v: %v", files, err)
		}
		b, err := os.ReadFile(files[0])
		if err != nil || !strings.Contains(string(b), `"source": "specific"`) || !strings.Contains(string(b), `"source": "local"`) {
			t.Errorf("%s: extra dataset missing (%v)", pattern, err)
		}
	}
	n.next()
	n.list(line)
	old := testNow.AddDate(0, 0, -30).Format(time.RFC3339)
	writeFile(t, specific, dataDates.ReplaceAllString(file, `"$1":"`+old+`"`))
	n.check("old site data", env, 3, []string{"specific advisory dataset is older than the allowed age"}, nil)
	n.next()
	env = append(env, "FLEETRUNE_ADVISORY_AGES=local:7d\nspecific:60d")
	n.check("site age limit", env, 0, nil, nil)
	n.next()
	n.list(line + " --copy-failed")
	n.check("site age on rematch", env, 4, []string{"rematched copy"}, nil)
	files, err := filepath.Glob(filepath.Join(n.base, "rematch.*/shop.json"))
	if err != nil || len(files) != 2 {
		t.Fatalf("%v: %v", files, err)
	}
	for _, path := range files {
		b, err := os.ReadFile(path)
		if err != nil || strings.Contains(string(b), `"stale": true`) {
			t.Errorf("%s: wrong age (%v)", path, err)
		}
	}
}
