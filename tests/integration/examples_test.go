package integration

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// examples/snapshot-rsync.sh copies what the scanner reads, including
// must-use subfolders, and warns about symlinks near the top of the
// snapshot (a symlinked web/app hides every plugin and theme).
func TestSnapshotRsyncExample(t *testing.T) {
	needScan(t)
	if _, err := exec.LookPath("rsync"); err != nil {
		t.Skip("rsync not installed")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	script := filepath.Join(repoRoot, "examples", "snapshot-rsync.sh")
	base := t.TempDir()
	src := filepath.Join(base, "site")
	copyTree(t, site("bedrock"), src)
	writeFile(t, filepath.Join(src, "web", "app", "mu-plugins", "loader", "loader.php"), "<?php\n/*\nPlugin Name: Loader\nVersion: 1.0\n*/\n")
	writeFile(t, filepath.Join(src, "web", "app", "uploads", "secret.txt"), "customer data")

	// Leftovers seen on real sites, next to the plugins.
	stray := []string{"plugins/old-plugin.1.4.zip", "plugins/notes", "plugins/backup.tar.gz", "mu-plugins/readme.txt", "themes/theme.zip"}
	for _, f := range stray {
		writeFile(t, filepath.Join(src, "web", "app", filepath.FromSlash(f)), "leftover")
	}
	writeFile(t, filepath.Join(src, "web", "app", "plugins", "folder.zip", "folder.php"), "<?php\n/*\nPlugin Name: Folder\nVersion: 1.0\n*/\n")

	snap := filepath.Join(base, "snap")
	out, err := exec.Command("bash", script, src+"/", snap).CombinedOutput()
	if err != nil {
		t.Fatalf("snapshot: %v\n%s", err, out)
	}
	if strings.Contains(string(out), "warning") {
		t.Errorf("warning without symlinks: %s", out)
	}
	if _, err := os.Stat(filepath.Join(snap, "web", "app", "mu-plugins", "loader", "loader.php")); err != nil {
		t.Errorf("must-use subfolder not copied: %v", err)
	}
	if _, err := os.Stat(filepath.Join(snap, "web", "app", "uploads")); err == nil {
		t.Error("uploads copied")
	}
	for _, f := range stray {
		if _, err := os.Lstat(filepath.Join(snap, "web", "app", filepath.FromSlash(f))); err == nil {
			t.Errorf("%s copied: the scanner does not read it", f)
		}
	}
	if _, err := os.Stat(filepath.Join(snap, "web", "app", "plugins", "folder.zip", "folder.php")); err != nil {
		t.Errorf("a plugin folder with an archive-like name was not copied: %v", err)
	}
	a, b := scan(t, src, "--format=json"), scan(t, snap, "--format=json")
	ia, ib := decodeOne(t, a.stdout), decodeOne(t, b.stdout)
	if mustJSON(ia["plugins"]) != mustJSON(ib["plugins"]) || mustJSON(ia["themes"]) != mustJSON(ib["themes"]) {
		t.Error("the snapshot scan lists different plugins or themes than the site scan")
	}

	// A symlinked content directory is copied as a link and named.
	app := filepath.Join(src, "web", "app")
	real := filepath.Join(base, "realapp")
	if err := os.Rename(app, real); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, app); err != nil {
		t.Skip("symlinks not supported")
	}
	out, err = exec.Command("bash", script, src+"/", filepath.Join(base, "snap2")).CombinedOutput()
	if err != nil {
		t.Fatalf("snapshot: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "warning: the snapshot has symbolic links near the top") || !strings.Contains(string(out), "    web/app\n") {
		t.Errorf("no symlink warning:\n%s", out)
	}
}

// examples/snapshot-sftp.sh gives the same scan as the site, copies nothing
// else, and never replaces a good snapshot with an incomplete one.
func TestSnapshotSFTPExample(t *testing.T) {
	needScan(t)
	for _, name := range []string{"sftp", "bash"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skip(name + " not installed")
		}
	}
	found := false
	for _, p := range []string{"/usr/libexec/sftp-server", "/usr/lib/openssh/sftp-server", "/usr/libexec/openssh/sftp-server", "/usr/lib/ssh/sftp-server"} {
		if _, err := os.Stat(p); err == nil {
			found = true
		}
	}
	if !found {
		t.Skip("no local sftp-server")
	}
	script := filepath.Join(repoRoot, "examples", "snapshot-sftp.sh")
	run := func(src, dst string) (string, error) {
		out, err := exec.Command("bash", script, src, dst).CombinedOutput()
		return string(out), err
	}

	base := t.TempDir()
	src := filepath.Join(base, "site")
	copyTree(t, site("standard"), src)
	content := filepath.Join(src, "wp-content")
	header := "<?php\n/*\nPlugin Name: X\nVersion: 1.2\n*/\n"
	writeFile(t, filepath.Join(content, "plugins", "with space", "a b.php"), header)
	writeFile(t, filepath.Join(content, "plugins", "big", "includes", "deep.php"), header)
	writeFile(t, filepath.Join(content, "plugins", "big", "backup.sql"), "customer data")
	writeFile(t, filepath.Join(content, "plugins", "old.zip"), "leftover")
	writeFile(t, filepath.Join(content, "uploads", "secret.txt"), "customer data")
	writeFile(t, filepath.Join(content, "themes", "group", "inner", "style.css"), "/*\nTheme Name: Inner\nVersion: 3.1\n*/\n")
	writeFile(t, filepath.Join(src, "wp-config.php"), "<?php // SECRET-IN-CONFIG\n")
	// Links must not be followed: one of them leads to the configuration.
	for _, l := range [][2]string{
		{"../../../wp-config.php", filepath.Join(content, "plugins", "akismet", "linked.php")},
		{"../../wp-config.php", filepath.Join(content, "plugins", "linked.php")},
		{"../..", filepath.Join(content, "plugins", "linked-folder")},
		{"../../../wp-config.php", filepath.Join(content, "themes", "linked-style", "style.css")},
	} {
		if err := os.MkdirAll(filepath.Dir(l[1]), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(l[0], l[1]); err != nil {
			t.Skip("symlinks not supported")
		}
	}

	snap := filepath.Join(base, "snap")
	for i := 0; i < 2; i++ { // the second run replaces the first
		if out, err := run(src, snap); err != nil {
			t.Fatalf("run %d: %v\n%s", i+1, err, out)
		}
	}
	a, b := scan(t, src, "--format=json", "--label=x"), scan(t, snap, "--format=json", "--label=x")
	ia, ib := decodeOne(t, a.stdout), decodeOne(t, b.stdout)
	delete(ia, "collected_at")
	delete(ib, "collected_at")
	if mustJSON(ia) != mustJSON(ib) {
		t.Errorf("the snapshot scan differs from the site scan:\n%s\n%s", mustJSON(ia), mustJSON(ib))
	}
	err := filepath.Walk(snap, func(p string, info os.FileInfo, err error) error {
		if err != nil || !info.Mode().IsRegular() {
			return err
		}
		data, err := os.ReadFile(p)
		if strings.Contains(string(data), "SECRET-IN-CONFIG") {
			t.Errorf("%s holds the configuration of the site", p)
		}
		if ext := filepath.Ext(p); ext != ".php" && filepath.Base(p) != "style.css" {
			t.Errorf("copied %s", p)
		}
		if strings.Contains(p, "includes/deep.php") || strings.Contains(p, "uploads") {
			t.Errorf("copied %s", p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	// Failures keep the earlier snapshot and leave nothing behind.
	before := scan(t, snap, "--format=json").stdout
	fails := func(name, src, dst, want string) {
		t.Helper()
		out, err := run(src, dst)
		if err == nil || !strings.Contains(out, want) {
			t.Errorf("%s: err=%v, want %q in:\n%s", name, err, want, out)
		}
	}
	fails("no WordPress", base, snap, "cannot list 'wp-includes'")
	fails("a site as DEST", src, src, "is not a snapshot")
	fails("other files in DEST", src, filepath.Join(content, "uploads"), "is not a snapshot")
	if os.Getuid() != 0 {
		locked := filepath.Join(content, "plugins", "big")
		if err := os.Chmod(locked, 0); err != nil {
			t.Fatal(err)
		}
		fails("unreadable folder", src, snap, "cannot list 'wp-content/plugins/big'")
		if err := os.Chmod(locked, 0o755); err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(content, "plugins", "akismet", "akismet.php")
		if err := os.Chmod(file, 0); err != nil {
			t.Fatal(err)
		}
		fails("unreadable file", src, snap, "not everything could be copied")
	}
	after := decodeOne(t, scan(t, snap, "--format=json").stdout)
	old := decodeOne(t, before)
	delete(after, "collected_at")
	delete(old, "collected_at")
	if mustJSON(after) != mustJSON(old) {
		t.Error("a failed run changed the earlier snapshot")
	}
	entries, err := os.ReadDir(base)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Errorf("temporary files left behind: %v", entries)
	}
}

// Shared hosting often has a second site in a folder of the first. Neither
// script copies it, so both must say that it is there.
func TestSnapshotNamesOtherSites(t *testing.T) {
	const note = "note: these folders hold WordPress sites of their own"
	for _, tool := range []string{"rsync", "sftp"} {
		t.Run(tool, func(t *testing.T) {
			for _, name := range []string{tool, "bash"} {
				if _, err := exec.LookPath(name); err != nil {
					t.Skip(name + " not installed")
				}
			}
			base := t.TempDir()
			src := filepath.Join(base, "site")
			copyTree(t, site("standard"), src)
			run := func(dst string) string {
				out, err := exec.Command("bash", filepath.Join(repoRoot, "examples", "snapshot-"+tool+".sh"), src+"/", filepath.Join(base, dst)).CombinedOutput()
				if err != nil {
					if strings.Contains(string(out), "no local sftp-server") {
						t.Skip("no local sftp-server")
					}
					t.Fatalf("%v\n%s", err, out)
				}
				return string(out)
			}
			if out := run("alone"); strings.Contains(out, note) {
				t.Errorf("a note without other sites:\n%s", out)
			}
			// sftp writes the name of the third one in its own way.
			if err := os.MkdirAll(filepath.Join(src, "caf\u00e9"), 0o755); err != nil {
				t.Fatal(err)
			}
			for _, d := range []string{"blog", "old shop"} {
				writeFile(t, filepath.Join(src, d, "wp-includes", "version.php"), "<?php\n")
			}
			writeFile(t, filepath.Join(src, "photos", "index.php"), "<?php\n")
			out := run("several")
			if !strings.HasSuffix(out, "not in this copy:\n    blog\n    old shop\n") {
				t.Errorf("the other sites are not named:\n%s", out)
			}
			if _, err := os.Stat(filepath.Join(base, "several", "blog")); err == nil {
				t.Error("the other site was copied")
			}
		})
	}
}

// examples/check-sites.sh uses DIR/accepted.json and DIR/cisa-kev.json when they
// are there, and stops instead of going on without one that is wrong.
func TestCheckSitesExampleOptionalFiles(t *testing.T) {
	needScan(t)
	for _, name := range []string{"rsync", "bash"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skip(name + " not installed")
		}
	}
	base := t.TempDir()
	copyTree(t, site("standard"), filepath.Join(base, "site"))
	data, err := os.ReadFile(filepath.Join(repoRoot, "testdata", "advisories", "sample-advisories.json"))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "fleet")
	writeFile(t, filepath.Join(dir, "advisories.json"), string(data))
	writeFile(t, filepath.Join(dir, "hosting.txt"), "bakery rsync "+filepath.Join(base, "site")+"\n")
	run := func() (string, int) {
		cmd := exec.Command("bash", filepath.Join(repoRoot, "examples", "check-sites.sh"), dir)
		cmd.Env = append(os.Environ(), "PATH="+filepath.Dir(scanBin)+string(os.PathListSeparator)+os.Getenv("PATH"))
		out, _ := cmd.CombinedOutput()
		return string(out), cmd.ProcessState.ExitCode()
	}
	if out, code := run(); code != 1 || !strings.Contains(out, "5 possible known vulnerabilities") || strings.Contains(out, "accepted") || strings.Contains(out, "exploited") {
		t.Errorf("with neither file: exit %d\n%s", code, out)
	}
	list, err := os.ReadFile(filepath.Join(repoRoot, "testdata", "advisories", "sample-exploited.json"))
	if err != nil {
		t.Fatal(err)
	}
	exploited := filepath.Join(dir, "cisa-kev.json")
	writeFile(t, exploited, string(list))
	if out, code := run(); code != 1 || !strings.Contains(out, "known to be exploited") || strings.Contains(out, "accepted") {
		t.Errorf("with the list of exploited vulnerabilities: exit %d\n%s", code, out)
	}
	writeFile(t, exploited, "{")
	if out, code := run(); code != 2 {
		t.Errorf("with a broken list: exit %d\n%s", code, out)
	}
	writeFile(t, exploited, string(list))
	file := filepath.Join(dir, "accepted.json")
	writeFile(t, file, `{"format":"fleetrune-accepted","version":"1.0","accepted":[{"advisory_id":"00000000-0000-4000-8000-000000000010","component_type":"plugin","slug":"agency-tools","reason":"Blocked at the server.","expires":"`+time.Now().AddDate(0, 1, 0).Format("2006-01-02")+`"}]}`)
	if out, code := run(); code != 1 || !strings.Contains(out, "accepted") || !strings.Contains(out, "known to be exploited") {
		t.Errorf("with both files: exit %d\n%s", code, out)
	}
	writeFile(t, file, "{")
	if out, code := run(); code != 2 {
		t.Errorf("with a broken accepted file: exit %d\n%s", code, out)
	}
	// Somebody moved the file that the link led to: not a run without it.
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	link(t, file)
	if out, code := run(); code != 2 || !strings.Contains(out, "accepted file was not found") {
		t.Errorf("with a link that leads nowhere: exit %d\n%s", code, out)
	}
}

// examples/check-sites.sh reads the data folder that --source=all fills, still
// finds the files where older versions had them, and never goes on quietly
// without one of them.
func TestCheckSitesExampleDataFolder(t *testing.T) {
	needScan(t)
	for _, name := range []string{"rsync", "bash"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skip(name + " not installed")
		}
	}
	base := t.TempDir()
	copyTree(t, site("standard"), filepath.Join(base, "site"))
	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join(repoRoot, "testdata", "advisories", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	good, list := read("sample-advisories.json"), read("sample-exploited.json")
	const marked, older = "known to be exploited", "not the older place"
	for i, tc := range []struct {
		name  string
		files map[string]string
		code  int
		want  []string
		not   []string
	}{
		{"data folder", map[string]string{"data/wordfence.json": good, "data/cisa-kev.json": list, "data/osv-packagist.json": read("sample-composer-advisories.json")},
			1, []string{"5 possible known vulnerabilities", marked}, []string{older}},
		{"old places", map[string]string{"advisories.json": good, "cisa-kev.json": list}, 1, []string{"5 possible known vulnerabilities", marked}, []string{older}},
		{"one of each", map[string]string{"data/wordfence.json": good, "cisa-kev.json": list}, 1, []string{marked}, []string{older}},
		{"both: the new place", map[string]string{"data/wordfence.json": good, "advisories.json": "{", "data/cisa-kev.json": list, "cisa-kev.json": "{"},
			1, []string{"using data/wordfence.json, not the older place advisories.json", "using data/cisa-kev.json, not the older place cisa-kev.json", marked}, nil},
		{"broken in the new place", map[string]string{"data/wordfence.json": "{", "advisories.json": good}, 2, []string{"not a valid FleetRune dataset"}, nil},
		{"broken list", map[string]string{"data/wordfence.json": good, "data/cisa-kev.json": "{"}, 2, []string{"exploited"}, nil},
		{"a link to nothing", map[string]string{"data/wordfence.json": good, "data/cisa-kev.json": "->"}, 2, []string{"exploited"}, nil},
		{"no data", map[string]string{"data/cisa-kev.json": list}, 2, []string{"data/wordfence.json is missing"}, nil},
	} {
		dir := filepath.Join(base, "fleet", string(rune('a'+i)))
		writeFile(t, filepath.Join(dir, "hosting.txt"), "bakery rsync "+filepath.Join(base, "site")+"\n")
		if err := os.MkdirAll(filepath.Join(dir, "data"), 0o700); err != nil {
			t.Fatal(err)
		}
		for name, text := range tc.files {
			path := filepath.Join(dir, filepath.FromSlash(name))
			if text != "->" {
				writeFile(t, path, text)
			} else if err := os.Symlink("nowhere.json", path); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command("bash", filepath.Join(repoRoot, "examples", "check-sites.sh"), dir)
		cmd.Env = append(os.Environ(), "PATH="+filepath.Dir(scanBin)+string(os.PathListSeparator)+os.Getenv("PATH"))
		b, _ := cmd.CombinedOutput()
		out := string(b)
		if code := cmd.ProcessState.ExitCode(); code != tc.code {
			t.Errorf("%s: exit %d, want %d\n%s", tc.name, code, tc.code, out)
		}
		for _, w := range tc.want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: lacks %q:\n%s", tc.name, w, out)
			}
		}
		for _, w := range tc.not {
			if strings.Contains(out, w) {
				t.Errorf("%s: has %q:\n%s", tc.name, w, out)
			}
		}
	}
}

// Every example script explains itself with --help and changes nothing.
func TestExampleScriptsHelp(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	scripts, err := filepath.Glob(filepath.Join(repoRoot, "examples", "*.sh"))
	if err != nil || len(scripts) == 0 {
		t.Fatalf("no scripts: %v", err)
	}
	for _, s := range scripts {
		name, home := filepath.Base(s), t.TempDir()
		for _, flag := range []string{"--help", "-h"} {
			cmd := exec.Command("bash", s, flag)
			cmd.Env = append(os.Environ(), "HOME="+home)
			out, err := cmd.Output()
			if err != nil || !strings.HasPrefix(string(out), name+":") || !strings.Contains(string(out), "\nUsage:\n") || strings.Contains(string(out), "pipefail") {
				t.Errorf("%s %s: %v\n%s", name, flag, err, out)
			}
		}
		cmd := exec.Command("bash", s, "--no-such-option")
		cmd.Env = append(os.Environ(), "HOME="+home)
		if out, err := cmd.CombinedOutput(); err == nil || cmd.ProcessState.ExitCode() != 2 {
			t.Errorf("%s with an unknown option: %v\n%s", name, err, out)
		}
		if left, err := os.ReadDir(home); err != nil || len(left) > 0 {
			t.Errorf("%s --help left %v (%v)", name, left, err)
		}
	}
}
