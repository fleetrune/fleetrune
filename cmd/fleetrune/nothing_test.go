package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestFolderWithoutInventories: a folder that contributes nothing is named,
// whatever the reason, and --fail-on is not a pass because of it.
func TestFolderWithoutInventories(t *testing.T) {
	dir := t.TempDir()
	clean := copyInv(t, "bakery.json", filepath.Join(dir, "clean.json"))
	mk := func(name string, fill func(path string) error) string {
		p := filepath.Join(dir, name)
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := fill(p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	copied := func(name string) func(string) error {
		return func(p string) error { copyInv(t, "acme-shop.json", filepath.Join(p, name)); return nil }
	}
	folders := []struct{ path, want string }{
		{mk("empty", func(string) error { return nil }), "skipped empty: no inventory files in it"},
		{mk("links", func(p string) error { return os.Symlink(clean, filepath.Join(p, "a.json")) }), "skipped links: no inventory files in it. Not read: a.json (a symbolic link)"},
		{mk("upper", copied("a.JSON")), `skipped upper: no inventory files in it. Not read: a.JSON (the name must end in ".json")`},
		{mk("hidden", copied(".a.json")), "skipped hidden: no inventory files in it. Not read: .a.json (hidden)"},
		{mk("nested", copied("2026-12-15/a.json")), "skipped nested: no inventory files in it. The inventories are in dated folders below it. Give one of them, such as the newest: nested/2026-12-15"},
	}
	base := map[string][]string{
		"findings":   {"fleet", "findings"},
		"summary":    {"fleet", "summary"},
		"components": {"fleet", "components"},
		"find":       {"fleet", "find", "contact-form-7"},
	}
	for _, f := range folders {
		for name, args := range base {
			if name == "findings" {
				args = append(args[:len(args):len(args)], "--fail-on=critical")
			}
			want := runCmd(append(args[:len(args):len(args)], clean)...)
			r := runCmd(append(args[:len(args):len(args)], clean, f.path)...)
			if r.code != exitPartial || r.stdout != want.stdout {
				t.Errorf("%s with %s: exit %d, want 1; stderr %q", name, filepath.Base(f.path), r.code, r.stderr)
			}
			has(t, name, r.stderr, f.want)
		}
		// Alone it is an error, as before, and the reason is given too.
		r := runCmd("fleet", "findings", f.path, "--fail-on=critical")
		if r.code != exitFatal || r.stdout != "" {
			t.Errorf("%s alone: %+v", f.path, r)
		}
		r = runCmd("fleet", "diff", f.path, filepath.Dir(clean), "--fail-on=critical")
		if r.code != exitFatal || r.stdout != "" {
			t.Errorf("diff with %s: %+v", f.path, r)
		}
	}
	for path, want := range map[string]string{folders[1].path: "a.json (a symbolic link)", folders[2].path: "a.JSON (the name must", folders[3].path: ".a.json (hidden)"} {
		for _, args := range [][]string{{"fleet", "summary", path}, {"fleet", "diff", path, fleetDir}, {"validate", path}} {
			has(t, strings.Join(args, " "), runCmd(args...).stderr, want)
		}
	}
	// A threshold that is hit still wins.
	if r := runCmd("fleet", "findings", "--fail-on=low", filepath.Join(fleetDir, "acme-shop.json"), folders[0].path); r.code != exitThreshold || !strings.Contains(r.stderr, "skipped empty") {
		t.Errorf("5 over 1: %+v", r)
	}
}

// TestFolderWithIgnoredFiles: next to inventories, what looks like one and is
// not read is named as well. It may be a site that is missing from the view.
func TestFolderWithIgnoredFiles(t *testing.T) {
	dir := t.TempDir()
	a := copyInv(t, "bakery.json", filepath.Join(dir, "a.json"))
	copyInv(t, "acme-shop.json", filepath.Join(dir, "shop.JSON"))
	copyInv(t, "acme-shop.json", filepath.Join(dir, "._a.json")) // as macOS writes them
	copyInv(t, "acme-shop.json", filepath.Join(dir, "old", "b.json"))
	if err := os.Symlink(a, filepath.Join(dir, "latest.json")); err != nil {
		t.Fatal(err)
	}
	const want = "fleetrune: warning: " + `: not read: latest.json (a symbolic link), shop.JSON (the name must end in ".json")` + "\n"
	r := runCmd("fleet", "findings", dir)
	if got := strings.Replace(r.stderr, filepath.Base(dir), "", 1); r.code != exitOK || !strings.Contains(got, want) || strings.Contains(r.stderr, "._a") {
		t.Errorf("exit %d, stderr %q", r.code, r.stderr)
	}
}

// TestUnreadableFolder: a folder that cannot be opened makes the answer
// incomplete.
func TestUnreadableFolder(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read every folder")
	}
	dir := t.TempDir()
	clean := copyInv(t, "bakery.json", filepath.Join(dir, "clean.json"))
	shut := filepath.Join(dir, "shut")
	copyInv(t, "acme-shop.json", filepath.Join(shut, "a.json"))
	if err := os.Chmod(shut, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(shut, 0o700) })
	for _, args := range [][]string{{"fleet", "summary"}, {"fleet", "findings", "--fail-on=critical"}} {
		r := runCmd(append(args, clean, shut)...)
		if r.code != exitPartial || !strings.Contains(r.stderr, "skipped shut: directory could not be read") {
			t.Errorf("%v: %+v", args, r)
		}
	}
	if r := runCmd("validate", shut); r.code != exitFatal {
		t.Errorf("validate: %+v", r)
	}
}
