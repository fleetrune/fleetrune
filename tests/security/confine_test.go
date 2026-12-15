//go:build unix

package security_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestSymlinkMatrix places a symlink at every position the scanner looks at
// and checks that nothing behind it is read (A-08, S-05): the canary never
// appears, the scan never claims "complete", and the affected check names
// the refusal.
func TestSymlinkMatrix(t *testing.T) {
	type setup func(t *testing.T, site, out string)
	replaceWithLink := func(rel string, target func(out string) string) setup {
		return func(t *testing.T, site, out string) {
			p := filepath.Join(site, rel)
			if err := os.RemoveAll(p); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target(out), p); err != nil {
				t.Fatal(err)
			}
		}
	}
	at := func(sub string) func(string) string { return func(o string) string { return filepath.Join(o, sub) } }
	cases := []struct {
		name  string
		site  string
		setup setup
		// wantExit is 1 (partial) or 3 (layout refused); never 0.
		wantExit int
		check    string // check that must not be ok
	}{
		{"wp-content dir", "standard", replaceWithLink("wp-content", at("content")), 1, "plugins"},
		{"plugins dir", "standard", replaceWithLink("wp-content/plugins", at("content/plugins")), 1, "plugins"},
		{"mu-plugins dir", "standard", replaceWithLink("wp-content/mu-plugins", at("plugdir")), 1, "plugins"},
		{"themes dir", "standard", replaceWithLink("wp-content/themes", at("content/themes")), 1, "themes"},
		{"plugin dir", "standard", replaceWithLink("wp-content/plugins/evil", at("plugdir")), 1, "plugins"},
		{"plugin entry file", "standard", replaceWithLink("wp-content/plugins/akismet/akismet.php", at("canary-file.php")), 1, "plugins"},
		{"single-file plugin", "standard", replaceWithLink("wp-content/plugins/evil.php", at("canary-file.php")), 1, "plugins"},
		{"mu-plugin file", "standard", replaceWithLink("wp-content/mu-plugins/evil.php", at("canary-file.php")), 1, "plugins"},
		{"theme dir", "standard", replaceWithLink("wp-content/themes/evil", at("themes/canary-theme")), 1, "themes"},
		{"style.css", "standard", replaceWithLink("wp-content/themes/agency-base/style.css", at("themes/canary-theme/style.css")), 1, "themes"},
		{"nested theme dir", "standard", replaceWithLink("wp-content/themes/group/evil", at("themes/canary-theme")), 1, "themes"},
		{"version.php", "standard", replaceWithLink("wp-includes/version.php", at("wpinc/version.php")), 3, ""},
		{"wp-includes dir", "standard", replaceWithLink("wp-includes", at("wpinc")), 3, ""},
		{"bedrock web dir", "bedrock", replaceWithLink("web", at("content")), 3, ""},
		{"bedrock app dir", "bedrock", replaceWithLink("web/app", at("content")), 1, "plugins"},
		{"dangling", "standard", replaceWithLink("wp-content/plugins/dangling", at("does-not-exist")), 1, "plugins"},
		{"loop", "standard", func(t *testing.T, site, out string) {
			p := filepath.Join(site, "wp-content", "plugins")
			if err := os.Symlink("l2", filepath.Join(p, "l1")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("l1", filepath.Join(p, "l2")); err != nil {
				t.Fatal(err)
			}
		}, 1, "plugins"},
		{"chain via outside link", "standard", func(t *testing.T, site, out string) {
			if err := os.Symlink(filepath.Join(out, "plugdir"), filepath.Join(out, "hop")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(out, "hop"), filepath.Join(site, "wp-content", "plugins", "chain")); err != nil {
				t.Fatal(err)
			}
		}, 1, "plugins"},
		{"link inside root to sibling", "standard", func(t *testing.T, site, out string) {
			if err := os.Symlink("akismet", filepath.Join(site, "wp-content", "plugins", "alias")); err != nil {
				t.Fatal(err)
			}
		}, 1, "plugins"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			site := copySite(t, tc.site)
			out := outsideCanaries(t)
			tc.setup(t, site, out)
			for _, args := range [][]string{{"--format=json"}, {"--format=text"}, {"--format=markdown"}, {"--format=json", "--include-composer"}} {
				r := scan(t, append([]string{site}, args...)...)
				noCanary(t, tc.name, r)
				if r.timedOut || r.code != tc.wantExit {
					t.Errorf("%v: %s, want exit %d", args, r, tc.wantExit)
				}
				if args[0] == "--format=json" && tc.check != "" && r.code == 1 {
					inv := parseInv(t, r.stdout)
					if st, _ := inv.check(tc.check); st == "ok" {
						t.Errorf("%s check is ok although a symlink was refused", tc.check)
					}
					if inv.Status != "partial" {
						t.Errorf("status %q, want partial", inv.Status)
					}
				}
			}
		})
	}
}

// TestComposerLockSymlink: composer.lock as a symlink is refused, not read.
func TestComposerLockSymlink(t *testing.T) {
	site := copySite(t, "bedrock")
	out := outsideCanaries(t)
	os.Remove(filepath.Join(site, "composer.lock"))
	if err := os.Symlink(filepath.Join(out, "composer.lock"), filepath.Join(site, "composer.lock")); err != nil {
		t.Fatal(err)
	}
	r := scan(t, site, "--format=json", "--include-composer")
	noCanary(t, "composer.lock symlink", r)
	inv := parseInv(t, r.stdout)
	if st, reason := inv.check("composer"); st != "failed" || reason != "symlink_skipped" {
		t.Errorf("composer check = %s/%s, want failed/symlink_skipped", st, reason)
	}
}

// TestHardLinkResidualRisk confirms the documented residual risk: a hard
// link inside the root to a file elsewhere is read like any regular file.
// The test passes when behaviour matches the documentation (root_doc.go).
func TestHardLinkResidualRisk(t *testing.T) {
	site := copySite(t, "standard")
	out := outsideCanaries(t)
	if err := os.Link(filepath.Join(out, "canary-file.php"), filepath.Join(site, "wp-content", "plugins", "hard.php")); err != nil {
		t.Skipf("hard link not possible here: %v", err)
	}
	r := scan(t, site, "--format=json")
	if !strings.Contains(string(r.stdout), `"hard"`) {
		t.Errorf("documented behaviour changed: hard-linked plugin not listed: %s", r)
	}
	doc, _ := os.ReadFile(filepath.Join(repoRoot, "internal", "fsread", "root_doc.go"))
	if !strings.Contains(string(doc), "Hard links") {
		t.Errorf("root_doc.go no longer documents the hard-link residual risk")
	}
}

// TestOverrideValues: --core-dir and --content-dir accept only clean
// root-relative paths; everything else is a usage error that echoes no
// control characters.
func TestOverrideValues(t *testing.T) {
	site := copySite(t, "subdir")
	out := outsideCanaries(t)
	bad := []string{"..", "../x", "/etc", "/", "./content", "content/", "./", "content//plugins",
		"content/./plugins", "content/../..", `content\..\..`, `..\..`, strings.Repeat("a/", 3000),
		out, out + "/content", "C:\\wp", "\\\\server\\share"}
	for _, flag := range []string{"--core-dir", "--content-dir"} {
		for _, v := range bad {
			args := []string{site, flag + "=" + v, "--format=json"}
			if flag == "--content-dir" {
				args = append(args, "--core-dir=wp")
			}
			r := scan(t, args...)
			noCanary(t, flag+"="+v, r)
			if r.code != 2 || len(r.stdout) != 0 {
				t.Errorf("%s=%q: %s (stdout %d bytes), want exit 2 and no output", flag, trim([]byte(v), 40), r, len(r.stdout))
			}
			assertTerminalSafe(t, flag+" stderr", r.stderr, false)
		}
	}
	// Values that are valid paths but name nothing useful, including
	// control characters and look-alikes: no escape, no raw echo.
	for _, v := range []string{"\x1b]0;PWNED\x07", "x\x1b[31mRED", "\u202ewp", "wp\u2010content", "\xff\xfe", "\x9b31m", "content\u200b"} {
		r := scan(t, site, "--core-dir="+v, "--format=json")
		noCanary(t, "core-dir", r)
		if r.code != 3 {
			t.Errorf("--core-dir=%q: %s, want exit 3", v, r)
		}
		assertTerminalSafe(t, "--core-dir stderr", r.stderr, false)
		r = scan(t, site, "--core-dir=wp", "--content-dir="+v, "--format=json")
		if r.code != 1 {
			t.Errorf("--content-dir=%q: %s, want exit 1 (content missing)", v, r)
		}
		assertTerminalSafe(t, "--content-dir stderr", r.stderr, false)
	}
	// "." is the only dot form allowed.
	r := scan(t, copySite(t, "standard"), "--core-dir=.", "--content-dir=wp-content", "--format=json")
	if r.code != 0 {
		t.Errorf("--core-dir=. : %s", r)
	}
}

// TestScanRoots: unsafe roots fail closed (exit 4), non-directories are
// usage errors, nothing is printed to stdout.
func TestScanRoots(t *testing.T) {
	home, _ := os.UserHomeDir()
	tmp := t.TempDir()
	link := filepath.Join(tmp, "rootlink")
	if err := os.Symlink("/", link); err != nil {
		t.Fatal(err)
	}
	homelink := filepath.Join(tmp, "homelink")
	if err := os.Symlink(home, homelink); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(tmp, "file")
	writeFile(t, file, "x")
	cases := []struct {
		root string
		dir  string
		want int
	}{
		{"/", "", 4}, {"//", "", 4}, {"/./", "", 4}, {link, "", 4}, {link + "/", "", 4},
		{home, "", 4}, {home + "/", "", 4}, {home + "/.", "", 4}, {homelink, "", 4}, {filepath.Dir(home), "", 4},
		{".", home, 4}, {"..", home, 4},
		{file, "", 2}, {"/dev/null", "", 2}, {filepath.Join(tmp, "missing"), "", 2},
	}
	if runtime.GOOS == "linux" {
		cases = append(cases, struct {
			root string
			dir  string
			want int
		}{"/proc/self/root", "", 4}, struct {
			root string
			dir  string
			want int
		}{"/proc/self/cwd", "/", 4}, struct {
			root string
			dir  string
			want int
		}{"/proc/self/root/" + strings.TrimPrefix(home, "/"), "", 4})
	}
	for _, c := range cases {
		r := run(t, runOpts{dir: c.dir}, scanBin, "scan", c.root, "--format=json")
		if r.code != c.want || len(r.stdout) != 0 {
			t.Errorf("scan %q (cwd %q): %s, want exit %d and no stdout", c.root, c.dir, r, c.want)
		}
		if strings.Contains(string(r.stderr), home) && home != "/" {
			t.Errorf("scan %q: stderr reveals the home path: %s", c.root, r.stderr)
		}
	}
}

// TestHomeGuardFollowsEnvironment: the "home
// directory" refusal does not depend on $HOME alone: with HOME pointing
// elsewhere, the real home directory is still refused. (Scanning is confined to
// the plan's paths; this is a guard against mistakes, not a boundary.)
func TestHomeGuardFollowsEnvironment(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil || home == "/" {
		t.Skip("no home directory")
	}
	c := track(t, "")
	r := run(t, runOpts{env: []string{"HOME=/nonexistent-home"}}, scanBin, "scan", home, "--format=json")
	// The minimal env in run sets HOME first; the later entry wins.
	if r.code != 4 {
		c.Errorf("with HOME changed, scanning the real home directory gives %s, want exit 4", r)
	}
	c.done()
}

// TestAdvisoriesPath: the dataset must be a regular file outside the scan
// root, named directly or through at most 8 symbolic links; the location
// rule applies to the file a link names. FIFOs, devices, directories,
// dangling links and loops are refused without blocking (S-12, A-17).
func TestAdvisoriesPath(t *testing.T) {
	tmp := t.TempDir()
	site := filepath.Join(tmp, "site")
	copyTree(t, filepath.Join(sitesDir, "standard"), site)
	ds, err := os.ReadFile(sampleDS)
	if err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(tmp, "ds.json")
	writeFile(t, good, string(ds))
	inside := filepath.Join(site, "adv.json")
	writeFile(t, inside, string(ds))
	mustMkfifo(t, filepath.Join(tmp, "fifo.json"))
	symlink := func(name, target string) string {
		p := filepath.Join(tmp, name)
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := []struct {
		path string
		want int
	}{
		{good, 1}, // partial: the fixture core version is not in every range
		{inside, 2},
		{"site/adv.json", 2},
		{filepath.Join(site, "sub", "..", "adv.json"), 2},
		{symlink("into-root.json", inside), 2},
		{symlink("into-root-chain.json", "into-root.json"), 2},
		{symlink("into-root-dots.json", "site/sub/../adv.json"), 2},
		{filepath.Join(symlink("sitelink", site), "adv.json"), 2},
		{symlink("sitelink-file.json", "sitelink/adv.json"), 2},
		{symlink("advisories.json", "ds.json"), 1}, // the common "current" link
		{symlink("out.json", good), 1},
		{symlink("latest.json", "advisories.json"), 1},
		{symlink("dangling.json", "nope.json"), 2},
		{symlink("loop-a.json", "loop-b.json"), 2},
		{symlink("loop-b.json", "loop-a.json"), 2},
		{filepath.Join(tmp, "fifo.json"), 2},
		{symlink("fifo-link.json", filepath.Join(tmp, "fifo.json")), 2},
		{symlink("fifo-link-chain.json", "fifo-link.json"), 2},
		{"/dev/zero", 2}, {"/dev/stdin", 2}, {"/dev/fd/0", 2}, {"/dev/null", 2}, {"/dev/random", 2},
		{symlink("zero-link", "/dev/zero"), 2},
		{tmp, 2}, {filepath.Join(tmp, "missing.json"), 2},
	}
	for _, c := range cases {
		// stdin is a pipe that never closes: a read of /dev/stdin would hang.
		pr, pw, _ := os.Pipe()
		r := run(t, runOpts{dir: tmp, stdin: pr}, scanBin, "scan", site, "--advisories="+c.path, "--format=json")
		pw.Close()
		pr.Close()
		if r.timedOut || r.code != c.want {
			t.Errorf("--advisories=%s: %s, want exit %d", c.path, r, c.want)
		}
		if c.want == 2 && len(r.stdout) != 0 {
			t.Errorf("--advisories=%s: stdout not empty on a dataset error", c.path)
		}
		if strings.Contains(string(r.stderr), tmp) {
			t.Errorf("--advisories=%s: stderr reveals an absolute path: %s", c.path, r.stderr)
		}
	}
}

// TestAdvisoriesInsideRootCaseFold: on a
// case-insensitive filesystem (macOS default) a differently-cased path to a
// dataset inside the scan root used to pass the "outside the scan
// directory" check, so a site could supply its own advisory data. The check
// now compares device and inode, so it must be refused.
func TestAdvisoriesInsideRootCaseFold(t *testing.T) {
	tmp := t.TempDir()
	site := filepath.Join(tmp, "site")
	copyTree(t, filepath.Join(sitesDir, "standard"), site)
	if !caseInsensitive(site) {
		t.Skip("filesystem is case-sensitive")
	}
	ds, _ := os.ReadFile(sampleDS)
	writeFile(t, filepath.Join(site, "adv.json"), string(ds))
	c := track(t, "")
	r := scan(t, site, "--advisories="+filepath.Join(tmp, "SITE", "adv.json"), "--format=json")
	if r.code != 2 {
		c.Errorf("dataset inside the root reached through a case-folded path was accepted: %s", r)
	}
	c.done()
}
