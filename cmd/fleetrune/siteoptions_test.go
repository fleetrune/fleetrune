package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSitesFileOptions: after LABEL<TAB>DIR, another tab can give a site its own
// --core-dir, --content-dir or --copy-failed. Lines without it read as before,
// and nothing else is taken.
func TestSitesFileOptions(t *testing.T) {
	for _, tc := range []struct {
		name, line          string
		label, dir          string
		core, content, fail string // fail: "copy" for --copy-failed
		err                 string
	}{
		{"plain tab", "a\t/srv/a", "a", "/srv/a", "", "", "", ""},
		{"plain space", "a /srv/a b", "a", "/srv/a b", "", "", "", ""},
		{"space form takes no options", "a /srv/a --core-dir=wp", "a", "/srv/a --core-dir=wp", "", "", "", ""},
		{"both", "a\t/srv/a\t--core-dir=wp --content-dir=content", "a", "/srv/a", "wp", "content", "", ""},
		{"tabs between", "a\t/srv/my site\t--core-dir=public/wp\t--content-dir=public/content", "a", "/srv/my site", "public/wp", "public/content", "", ""},
		{"core at the root", "a\t/srv/a\t--core-dir=.", "a", "/srv/a", ".", "", "", ""},
		{"copy failed", "a\t/srv/a\t--copy-failed", "a", "/srv/a", "", "", "copy", ""},
		{"a tab in the directory", "a\t/srv/x\ty", "a", "/srv/x\ty", "", "", "", ""},
		{"unknown", "a\t/srv/a\t--label=b", "", "", "", "", "", "line 1: unknown option after the directory"},
		{"no value", "a\t/srv/a\t--core-dir=", "", "", "", "", "", "line 1: --core-dir must be a relative path"},
		{"absolute", "a\t/srv/a\t--core-dir=/etc", "", "", "", "", "", "line 1: --core-dir must be a relative path"},
		{"up", "a\t/srv/a\t--content-dir=../x", "", "", "", "", "", "line 1: --content-dir must be a relative path"},
		{"flag as value", "a\t/srv/a\t--core-dir=--x", "", "", "", "", "", "line 1: --core-dir must be a relative path"},
		{"twice", "a\t/srv/a\t--core-dir=wp --core-dir=x", "", "", "", "", "", "line 1: --core-dir is there twice"},
		{"no directory", "a\t\t--core-dir=wp", "", "", "", "", "", "line 1: no directory after the label"},
		{"not a word", "a\t/srv/a\t-- core-dir=wp", "", "", "", "", "", "line 1: unknown option after the directory"},
	} {
		path := tempFile(t, "sites.txt", tc.line+"\n")
		got, err := readSitesFile(path, "--sites-file", false)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%s: error %v, want %q", tc.name, err, tc.err)
			}
			if err != nil && strings.Contains(err.Error(), "srv") {
				t.Errorf("%s: the error names content: %v", tc.name, err)
			}
			continue
		}
		if err != nil || len(got) != 1 {
			t.Errorf("%s: %v %v", tc.name, got, err)
			continue
		}
		s := got[0]
		if s.label != tc.label || s.dir != tc.dir || s.coreDir != tc.core || s.contentDir != tc.content || s.copyFailed != (tc.fail == "copy") {
			t.Errorf("%s: got %+v", tc.name, s)
		}
	}
}

// TestSitesFileOptionsHosting: scan-all --missing still reads hosting.txt of
// check-sites.sh by its first word when a line gives options to the copy.
func TestSitesFileOptionsHosting(t *testing.T) {
	path := tempFile(t, "hosting.txt", "# LABEL HOW [OPTIONS] FROM\nplain rsync u@h:/a\n"+
		"custom rsync --core-dir=wp --content-dir=content u@h:/b\n"+
		"tabbed\trsync\t--core-dir=wp u@h:/c\n"+
		"mixed rsync --core-dir=wp\tu@h:/d\n"+
		"restricted\trsync\t--identity=/keys/read --port=2222 --ssh-config=/keys/config reader@example.com:./\n")
	got, err := readSitesFile(path, "--sites-file", true)
	if err != nil {
		t.Fatal(err)
	}
	var labels []string
	for _, s := range got {
		labels = append(labels, s.label)
	}
	if strings.Join(labels, " ") != "plain custom tabbed mixed restricted" {
		t.Errorf("labels %q", labels)
	}
	// The same file is not a list of sites to scan.
	if _, err := readSitesFile(path, "--sites-file", false); err == nil {
		t.Error("a hosting list was taken for a list of directories with options")
	}
}

// TestScanAllSiteOptions: a site with its own layout is scanned in the same run as
// the others, and one whose copy failed is reported as such, without the hint
// for a directory that was mistyped.
func TestScanAllSiteOptions(t *testing.T) {
	scanSupported(t)
	base := t.TempDir()
	out := filepath.Join(base, "out")
	list := filepath.Join(base, "sites.txt")
	writeList := func(text string) {
		t.Helper()
		if err := os.WriteFile(list, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeList("standard\t" + sites + "/standard\n" +
		"custom\t" + sites + "/subdir\t--core-dir=wp --content-dir=content\n")
	r := runCmd("scan-all", "--out="+out, "--sites-file="+list, "--dry-run", "--verbose")
	if r.code != 0 || !strings.Contains(r.stdout, "given with --core-dir") || !strings.Contains(r.stdout, "content/plugins") {
		t.Errorf("dry run, code %d:\n%s%s", r.code, r.stdout, r.stderr)
	}
	r = runCmd("scan-all", "--out="+out, "--sites-file="+list)
	if r.code != 0 && r.code != 1 {
		t.Fatalf("code %d:\n%s%s", r.code, r.stdout, r.stderr)
	}
	raw, err := os.ReadFile(filepath.Join(out, "custom.json"))
	if err != nil {
		t.Fatalf("%v\n%s%s", err, r.stdout, r.stderr)
	}
	var inv struct {
		WordPress struct {
			Layout  string `json:"layout"`
			CoreDir string `json:"core_dir"`
		} `json:"wordpress"`
	}
	if err := json.Unmarshal(raw, &inv); err != nil || inv.WordPress.Layout != "custom" {
		t.Errorf("custom.json: %v %+v", err, inv)
	}

	// Without the options the same site is not scanned, and the hint says how to
	// give them in the list.
	writeList("custom\t" + sites + "/subdir\n")
	r = runCmd("scan-all", "--out="+out, "--sites-file="+list)
	if r.code != 4 || !strings.Contains(r.stderr, "--core-dir=wp --content-dir=content") || strings.Contains(r.stderr, "--content-dir=wp-content") || !strings.Contains(r.stderr, "LABEL<TAB>DIR<TAB>--core-dir") {
		t.Errorf("no options, code %d:\n%s", r.code, r.stderr)
	}

	writeList("standard\t" + sites + "/standard\n" + "gone\t" + filepath.Join(base, "snapshots", "gone") + "\t--copy-failed\n")
	r = runCmd("scan-all", "--out="+out, "--sites-file="+list)
	if r.code != 4 || !strings.Contains(r.stderr, "fleetrune: error: gone: not scanned, because the copy of this site failed") ||
		!strings.Contains(r.stderr, "https://docs.fleetrune.com/troubleshooting/") || !strings.Contains(r.stdout, "gone: not scanned (see the error above)") {
		t.Errorf("copy failed, code %d:\n%s%s", r.code, r.stdout, r.stderr)
	}
	if strings.Contains(r.stderr, "does not exist") || strings.Contains(r.stderr, "example.com") {
		t.Errorf("copy failed, the wrong cause:\n%s", r.stderr)
	}
	// A directory that is not there, from a list: the line, not "fleetrune scan".
	writeList("standard\t" + sites + "/standard\n" + "typo\t" + filepath.Join(base, "nowhere") + "\n")
	r = runCmd("scan-all", "--out="+out, "--sites-file="+list)
	if r.code != 4 || !strings.Contains(r.stderr, "typo: the scan directory does not exist") || !strings.Contains(r.stderr, "--sites-file line 2") ||
		strings.Contains(r.stderr, "fleetrune scan ./example.com") {
		t.Errorf("missing directory, code %d:\n%s", r.code, r.stderr)
	}
}

// TestSitesFileOptionAfterSpace: options after the directory need a tab. A
// directory that is not there and ends in what looks like one after a space
// gets a hint that says so, and nothing of the line.
func TestSitesFileOptionAfterSpace(t *testing.T) {
	dir, _ := filepath.Abs(sites + "/standard")
	for _, line := range []string{"acme\t" + dir + " --core-dir=wp", "acme " + dir + " --content-dir=content --copy-failed", "acme\t" + dir + "  --copy-failed", "acme\t" + dir + " --core-checksums=/x/checksums-6.7.1.json"} {
		list := tempFile(t, "sites.txt", line+"\n")
		r := runCmd("scan-all", "--out="+filepath.Join(t.TempDir(), "o"), "--sites-file="+list)
		if r.code != exitFatal || !strings.Contains(r.stderr, "the scan directory does not exist") ||
			!strings.Contains(r.stderr, "Options after the directory must follow a tab, not a space") {
			t.Errorf("%q: exit %d\n%s", line, r.code, r.stderr)
		}
	}
	// A directory that is not there for another reason gets the usual hint.
	list := tempFile(t, "sites.txt", "acme\t"+dir+"-gone\n")
	if r := runCmd("scan-all", "--out="+filepath.Join(t.TempDir(), "o"), "--sites-file="+list); strings.Contains(r.stderr, "tab") {
		t.Errorf("hint without need:\n%s", r.stderr)
	}
}

func TestLayoutHints(t *testing.T) {
	scanSupported(t)
	for _, tc := range []struct{ core, content string }{
		{"wp", "app"}, {"wordpress", "wp-content"}, {"public/wp", "public/content"},
		{"public", "public/wp-content"}, {"wp", "wp/wp-content"},
	} {
		s := gapSite{t, t.TempDir()}
		s.write(tc.core+"/wp-includes/version.php", "<?php\n")
		s.must(os.MkdirAll(s.path(tc.content+"/plugins"), 0755))
		want := "--core-dir=" + tc.core + " --content-dir=" + tc.content
		r := runCmd("scan", s.dir)
		if r.code != exitLayout || !strings.Contains(r.stderr, want) || strings.Count(r.stderr, "--content-dir=") != 1 {
			t.Errorf("%s: %s", want, r.stderr)
		}
		s.link(tc.core)
		if r := runCmd("scan", s.dir); r.code != exitLayout || strings.Contains(r.stderr, "Found core") {
			t.Errorf("link: %s", r.stderr)
		}
	}
}
