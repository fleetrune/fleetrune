package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAcceptCommand(t *testing.T) {
	scanSupported(t)
	path := filepath.Join(t.TempDir(), "accepted.json")
	run := func(args ...string) result {
		return runCmd(append([]string{"accept", "--file=" + path}, args...)...)
	}
	from := []string{"--from-report=" + fleetDir + "/gallery-after.json", "--advisory=wf-redir-0001"}
	add := append(from, "--expires=2026-12-15", "--reason=Form disabled.", "--by=Web team")
	if r := run(add...); r.code != 0 {
		t.Fatal(r)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal(st, err)
	}
	data, err := os.ReadFile(path)
	if err != nil || !strings.HasSuffix(string(data), "}\n") || !strings.Contains(string(data), `    "slug": "redirection"`) || strings.Contains(string(data), `"by"`) {
		t.Fatalf("%s: %v", data, err)
	}
	if r := runCmd("validate", path); r.code != 0 || !strings.Contains(r.stdout, "1 current") {
		t.Fatal(r)
	}
	if r := run(add...); r.code != 2 || !strings.Contains(r.stderr, "same advisory") {
		t.Fatal(r)
	}
	r := run("--list")
	for _, want := range []string{"gallery", "plugin", "redirection", "wf-redir-0001", "Form disabled.", "Web team", "2026-12-15"} {
		if r.code != 0 || !strings.Contains(r.stdout, want) {
			t.Errorf("missing %q: %+v", want, r)
		}
	}
	if r := run(append(from, "--remove")...); r.code != 0 {
		t.Fatal(r)
	}
	end, err := os.Stat(path)
	if err != nil || os.SameFile(st, end) {
		t.Fatal("file was not replaced")
	}
	if r := runCmd("validate", path); r.code != 0 || !strings.Contains(r.stdout, "no entries") {
		t.Fatal(r)
	}
	if r := run("--advisory=A", "--type=core", "--slug=wordpress", "--all-sites", "--expires=2027-12-15", "--reason=Reviewed."); r.code != 0 {
		t.Fatal(r)
	}
	if r := run("--list"); r.code != 0 || !strings.Contains(r.stdout, "all sites") {
		t.Fatal(r)
	}
}

func TestAcceptRefusals(t *testing.T) {
	scanSupported(t)
	path := acceptedFile(t, entry("A", "plugin", "forms", "2026-10-10", `,"labels":["one","two"],"accept_exploited":true`))
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) result {
		return runCmd(append([]string{"accept", "--file=" + path, "--advisory=A", "--slug=forms", "--type=plugin"}, args...)...)
	}
	for _, bad := range [][]string{
		{"--site=three", "--reason=x", "--expires=2026-12-14"},
		{"--site=three", "--reason=x", "--expires=2027-12-16"},
		{"--site=three", "--reason=x", "--expires=2027-02-29"},
		{"--site=three", "--expires=2026-12-16", "--by=team"},
		{"--site=three", "--reason= ", "--by=team", "--expires=2026-12-16"},
		{"--site=three", "--reason=x"},
		{"--site=three", "--reason=x\ny", "--expires=2026-12-16"},
		{"--site=three", "--reason=" + strings.Repeat("x", 500), "--by=team", "--expires=2026-12-16"},
		{"--site=one", "--reason=x", "--expires=2026-12-16"},
		{"--all-sites", "--reason=x", "--expires=2026-12-16"},
		{"--remove", "--all-sites"}, {"--remove", "--site=three"}, {"--remove", "--list"},
		{"--remove", "--site=one", "--all-sites"}, {"--remove", "--site=one", "--reason=x"},
		{"--from-report=" + fleetDir + "/gallery-before.json", "--reason=x", "--expires=2026-12-16"},
	} {
		if r := run(bad...); r.code != 2 || r.stdout != "" {
			t.Errorf("%v: %+v", bad, r)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != string(data) {
			t.Fatalf("%v changed the file", bad)
		}
	}
	if r := run("--remove", "--site=one"); r.code != 0 {
		t.Fatal(r)
	}
	got, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(got), `"two"`) || strings.Contains(string(got), `"one"`) || !strings.Contains(string(got), `"accept_exploited": true`) {
		t.Fatalf("%s: %v", got, err)
	}
}

func TestAcceptUnsafeFile(t *testing.T) {
	scanSupported(t)
	dir := t.TempDir()
	target := acceptedFile(t)
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{link, writeFile(t, "bad.json", "{"), filepath.Join(dir, "missing", "accepted.json")} {
		r := runCmd("accept", "--file="+path, "--advisory=A", "--slug=p", "--type=plugin", "--all-sites", "--reason=x", "--expires=2026-12-16")
		if r.code == 0 || strings.Contains(r.stderr, filepath.Dir(path)) {
			t.Fatal(r)
		}
	}
	if st, err := os.Lstat(link); err != nil || st.Mode()&os.ModeSymlink == 0 {
		t.Fatal("link replaced")
	}
	if r := runCmd("validate", target); r.code != 0 || !strings.Contains(r.stdout, "no entries") {
		t.Fatal(r)
	}
}

func TestAcceptCVE(t *testing.T) {
	path := filepath.Join(t.TempDir(), "accepted.json")
	r := runCmd("accept", "--file="+path, "--from-report="+fleetDir+"/gallery-before.json", "--advisory=CVE-2020-35489", "--expires=2026-12-31", "--reason=Reviewed.")
	if _, err := os.Stat(path); !os.IsNotExist(err) || r.code != exitUsage || !strings.Contains(r.stderr, "--advisory=wf-cf7-0001") {
		t.Fatal(r)
	}
}

func TestAcceptedMainFiles(t *testing.T) {
	scanSupported(t)
	file := acceptedFile(t, entry("00000000-0000-4000-8000-000000000010", "plugin", "agency-tools", "2027-01-01", ""))
	r := runCmd("scan", sites+"/standard", "--advisories="+sample, "--accepted="+file)
	if r.code != exitPartial || strings.Contains(r.stderr, "covers 2 installed components") {
		t.Fatal(r.stderr)
	}
}

func TestAcceptExploited(t *testing.T) {
	scanSupported(t)
	scan := runCmd(append(exploitedScan, "--label=shop", "--exploited="+exploitedData, "--format=json")...)
	if scan.code != exitPartial {
		t.Fatal(scan)
	}
	path := filepath.Join(t.TempDir(), "accepted.json")
	from := []string{"accept", "--file=" + path, "--from-report=" + writeFile(t, "shop.json", scan.stdout), "--advisory=GHSA-0000-0000-0001"}
	add := append(from, "--expires=2026-12-31", "--reason=Offline copy.")
	if r := runCmd(add...); r.code != exitUsage || !strings.Contains(r.stderr, "--accept-exploited") {
		t.Error(r)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("saved a refused decision")
	}
	if r := runCmd(append(add, "--accept-exploited")...); r.code != 0 {
		t.Fatal(r)
	}
	if data, err := os.ReadFile(path); err != nil || !strings.Contains(string(data), `"accept_exploited": true`) {
		t.Fatal(string(data), err)
	}
	if r := runCmd(append(from, "--remove", "--accept-exploited")...); r.code != exitUsage {
		t.Error(r)
	}
	if r := runCmd(append(from, "--remove")...); r.code != 0 {
		t.Fatal(r)
	}
	if r := runCmd("accept", "--file="+path, "--type=plugin", "--slug=forms", "--advisory=X", "--all-sites", "--expires=2026-12-31", "--reason=Offline copy.", "--accept-exploited"); r.code != 0 {
		t.Fatal(r)
	}
	if r := runCmd("accept", "--file="+path, "--list"); !strings.Contains(r.stdout, "also if known to be exploited") {
		t.Fatal(r)
	}
}
