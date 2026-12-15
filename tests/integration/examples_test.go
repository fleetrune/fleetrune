package integration

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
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
