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
