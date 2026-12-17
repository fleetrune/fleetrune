package integration

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// exampleScript returns a function that runs a script of examples/ with the
// built program first on PATH.
func exampleScript(t *testing.T, name string) func(env []string, args ...string) (string, int) {
	t.Helper()
	needScan(t)
	for _, tool := range []string{"bash", "rsync"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not installed")
		}
	}
	bin := t.TempDir()
	for name, program := range map[string]string{"fleetrune": scanBin, "fleetrune-upload": uploadBin} {
		if err := os.Symlink(program, filepath.Join(bin, name)); err != nil {
			t.Fatal(err)
		}
	}
	return func(env []string, args ...string) (string, int) {
		t.Helper()
		cmd := exec.Command("bash", append([]string{filepath.Join(repoRoot, "examples", name)}, args...)...)
		cmd.Env = append(append(cleanEnv(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH")), env...)
		out, err := cmd.CombinedOutput()
		if err != nil && cmd.ProcessState == nil {
			t.Fatal(err)
		}
		return string(out), cmd.ProcessState.ExitCode()
	}
}

// examples/check-sites.sh with the folder the guides describe: data/ as `fetch
// --source=all` writes it, and sites on this machine next to copied ones.
func TestCheckSitesExampleFolder(t *testing.T) {
	run := exampleScript(t, "check-sites.sh")
	base := filepath.Join(t.TempDir(), "fleetrune")
	writeFile(t, filepath.Join(base, "sites.txt"), "# mine\nlocal.example "+site("standard")) // no line end
	writeFile(t, filepath.Join(base, "hosting.txt"), "copied.example rsync "+site("bedrock")+"\n")
	if out, code := run(nil, base); code != 2 || !strings.Contains(out, "data/wordfence.json is missing") {
		t.Fatalf("without data: exit %d\n%s", code, out)
	}
	sampleData(t, filepath.Join(base, "data"), time.Hour)
	out, code := run(nil, base)
	if code != 1 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	day := time.Now().Format("2006-01-02")
	inventory := func(label string) map[string]any {
		raw, err := os.ReadFile(filepath.Join(base, "inventories", day, label+".json"))
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return decodeOne(t, string(raw))
	}
	inv := inventory("copied.example")
	if inv["composer_advisories"] == nil || inv["known_exploited"] == nil {
		t.Errorf("the copy was not checked with all the data:\n%s", mustJSON(inv))
	}
	if !strings.Contains(mustJSON(inv["findings"]), "vlucas/phpdotenv") {
		t.Error("the Composer packages of the copy were not checked")
	}
	if inventory("local.example")["label"] != "local.example" {
		t.Error("the site on this machine has another label")
	}

	// A second run on the same day leaves nothing of a site taken off the list.
	if err := os.Remove(filepath.Join(base, "hosting.txt")); err != nil {
		t.Fatal(err)
	}
	if out, code := run(nil, base); code != 1 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if _, err := os.Stat(filepath.Join(base, "inventories", day, "copied.example.json")); err == nil {
		t.Error("the result of a site that is no longer listed is still there")
	}
}

var dataDates = regexp.MustCompile(`"(fetched_at|feed_updated_at|released_at)": *"[^"]*"`)

// sampleData writes the three sample data files as `fetch --source=all
// --out-dir=DIR` would have done the given time ago.
func sampleData(t *testing.T, dir string, ago time.Duration) {
	t.Helper()
	at := time.Now().UTC().Add(-ago).Format(time.RFC3339)
	for from, to := range map[string]string{"sample-advisories": "wordfence", "sample-composer-advisories": "osv-packagist", "sample-exploited": "cisa-kev"} {
		raw, err := os.ReadFile(filepath.Join(repoRoot, "testdata", "advisories", from+".json"))
		if err != nil {
			t.Fatal(err)
		}
		if len(dataDates.FindAll(raw, -1)) < 2 {
			t.Fatalf("%s: dates not found", from)
		}
		writeFile(t, filepath.Join(dir, to+".json"), dataDates.ReplaceAllString(string(raw), `"$1":"`+at+`"`))
	}
}

// scan-all --missing reads hosting.txt as check-sites.sh does: the label is the first
// word, whatever spaces and tabs follow it. After a run, nothing is missing.
func TestCheckSitesMissingReadsTheSameLabels(t *testing.T) {
	run := exampleScript(t, "check-sites.sh")
	base := filepath.Join(t.TempDir(), "fleetrune")
	sampleData(t, filepath.Join(base, "data"), time.Hour)
	writeFile(t, filepath.Join(base, "sites.txt"), "local.example\t"+site("standard")+"\n")
	writeFile(t, filepath.Join(base, "hosting.txt"), "# LABEL HOW FROM\n  # indented\nmix rsync\t"+site("bedrock")+"\n"+
		"tabbed\t\trsync\t"+site("standard")+"\n  spaced.example   rsync   "+site("bedrock")+"/\n")
	if out, code := run(nil, base); code != 1 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	day := filepath.Join(base, "inventories", time.Now().Format("2006-01-02"))
	for _, label := range []string{"local.example", "mix", "tabbed", "spaced.example"} {
		if _, err := os.Stat(filepath.Join(day, label+".json")); err != nil {
			t.Errorf("check-sites.sh wrote no %s.json", label)
		}
	}
	missing := exec.Command(scanBin, "scan-all", "--missing", "--out="+day, "--sites-file="+filepath.Join(base, "sites.txt"), "--sites-file="+filepath.Join(base, "hosting.txt"))
	missing.Env = cleanEnv()
	out, err := missing.CombinedOutput()
	if err != nil || string(out) != "Every site on the list has a result in this folder: 4 sites.\n" {
		t.Errorf("%v\n%s", err, out)
	}
}
