package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMissing: --missing names every site without a usable result, whatever the length
// of its name, and says so in words when there is none.
func TestMissing(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	if err := os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	standard, _ := filepath.Abs(sites + "/standard")
	long := strings.Repeat("very-long-name-of-a-client-", 3) + "example"
	spaced := "Harbour & Sons of the very long street name, main website in three languages"
	list := tempFile(t, "sites.txt", fmt.Sprintf("# a comment\n\nshort %s\n%s\t%s\n%s %s\n%s\ngone.example /nonexistent/x\n", standard, spaced, standard, long, standard, standard))
	hosting := tempFile(t, "hosting.txt", "# LABEL HOW FROM\nwww.example.com    rsync   deploy@web1.example.com:/var/www\nflorist.example\tsftp\tflorist:public_html\nshort rsync x:/y\nmix sftp\tu@h:/m\n")
	missing := func(lists ...string) result {
		args := []string{"scan-all", "--missing", "--out=" + out}
		for _, l := range lists {
			args = append(args, "--sites-file="+l)
		}
		return runCmd(args...)
	}
	r := missing(list)
	for _, want := range []string{"5 of 5 sites", "\n  short (short.json): ", "\n  " + spaced + " (", "\n  " + long + " (" + long + ".json): ", "\n  standard (standard.json): ", "\n  gone.example ("} {
		if r.code != 1 || !strings.Contains(r.stdout, want) {
			t.Errorf("code %d, no %q in\n%s%s", r.code, want, r.stdout, r.stderr)
		}
	}
	if entries, _ := os.ReadDir(out); len(entries) > 0 {
		t.Errorf("it wrote %v", entries)
	}

	if r := runCmd("scan-all", "--out="+out, "--sites-file="+list); r.code != 4 {
		t.Fatalf("code %d: %s", r.code, r.stderr)
	}
	if r := missing(list); r.code != 1 || !strings.Contains(r.stdout, "1 of 5 sites") || !strings.Contains(r.stdout, "\n  gone.example (gone.example.json): ") || strings.Contains(r.stdout, "short") {
		t.Errorf("code %d:\n%s", r.code, r.stdout)
	}
	// The label short is on both lists, and the second one gets a file of its own.
	if r := missing(list, hosting); r.code != 1 || !strings.Contains(r.stdout, "5 of 9 sites") || !strings.Contains(r.stdout, "(short-2.json)") ||
		!strings.Contains(r.stdout, "\n  www.example.com (") || !strings.Contains(r.stdout, "\n  florist.example (") || !strings.Contains(r.stdout, "\n  mix (mix.json)") {
		t.Errorf("both lists, code %d:\n%s", r.code, r.stdout)
	}
	all := tempFile(t, "all.txt", "short "+standard+"\n")
	if r := missing(all); r.code != 0 || r.stdout != "Every site on the list has a result in this folder: 1 site.\n" {
		t.Errorf("code %d:\n%s%s", r.code, r.stdout, r.stderr)
	}

	// A file that is no result, one of another site, and an older one.
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(out, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	other, _ := os.ReadFile(filepath.Join(out, "standard.json"))
	for text, want := range map[string]string{"{}": "cannot be read", string(other): "of another site"} {
		write("short.json", text)
		if r := missing(all); r.code != 1 || !strings.Contains(r.stdout, "1 of 1 site") || !strings.Contains(r.stdout, want) {
			t.Errorf("code %d, no %q:\n%s", r.code, want, r.stdout)
		}
	}
	if err := os.Rename(filepath.Join(out, "short.json"), filepath.Join(out, "short.json.old")); err != nil {
		t.Fatal(err)
	}
	if r := missing(all); r.code != 1 || !strings.Contains(r.stdout, "earlier") {
		t.Errorf("code %d:\n%s", r.code, r.stdout)
	}

	for want, args := range map[string][]string{
		"--missing scans nothing":   {"--missing", "--out=" + out, "--sites-file=" + all, "--dry-run"},
		"--missing scans nothing: ": {"--missing", "--out=" + out, "--sites-file=" + all, "--include-composer"},
		"needs --out":               {"--missing", "--sites-file=" + all},
		"number 2 not found":        {"--missing", "--out=" + out, "--sites-file=" + all, "--sites-file=/nonexistent/list"},
	} {
		if r := runCmd(append([]string{"scan-all"}, args...)...); r.code != 2 || r.stdout != "" || !strings.Contains(r.stderr, want) {
			t.Errorf("%q: code %d, %s", args, r.code, r.stderr)
		}
	}
	if r := runCmd("scan-all", "--missing", "--out="+filepath.Join(dir, "nothing"), "--sites-file="+all); r.code != 4 || r.stdout != "" {
		t.Errorf("a folder that is not there: code %d, %s", r.code, r.stdout)
	}
}

// TestSitesFileTwice: the same list given twice, under any name (a hard link too), is refused before
// anything is scanned, and one list is read as it always was.
func TestSitesFileTwice(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	standard, _ := filepath.Abs(sites + "/standard")
	list := tempFile(t, "sites.txt", standard+"\n")
	link := filepath.Join(dir, "link.txt")
	if err := os.Link(list, link); err != nil {
		t.Fatal(err)
	}
	same := filepath.Join(filepath.Dir(list), ".", filepath.Base(list))
	for _, other := range []string{list, same, link} {
		for _, more := range [][]string{nil, {"--missing"}, {"--dry-run"}} {
			args := append([]string{"scan-all", "--out=" + out, "--sites-file=" + list, "--sites-file=" + other}, more...)
			if r := runCmd(args...); r.code != exitUsage || r.stdout != "" || !strings.Contains(r.stderr, "--sites-file number 2 is the same file as number 1") {
				t.Errorf("%q: code %d, %s", args, r.code, r.stderr)
			}
		}
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("it wrote the folder")
	}
	for _, c := range []struct{ arg, want string }{
		{"--sites-file=", "--sites-file needs a value (--sites-file=VALUE)"},
		{"--sites-file= ", "--sites-file needs a value (--sites-file=VALUE)"},
		{"--sites-file=" + filepath.Join(dir, "none.txt"), "--sites-file not found"},
		{"--sites-file=" + tempFile(t, "bad.txt", "\n~/x\n"), "--sites-file line 2: the directory starts with ~"},
	} {
		if r := runCmd("scan-all", "--out="+out, c.arg); r.code != exitUsage || !strings.Contains(r.stderr, "fleetrune: error: "+c.want) {
			t.Errorf("%q: code %d, %s", c.arg, r.code, r.stderr)
		}
	}
}
