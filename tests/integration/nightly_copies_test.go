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
			raw, err := os.ReadFile(filepath.Join(n.base, "inventories", time.Now().Format("2006-01-02"), label+".json"))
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
