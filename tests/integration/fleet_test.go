package integration

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestFleetWorkflow scans three fixtures with labels into files, then runs
// every fleet view in every format over them.
func TestFleetWorkflow(t *testing.T) {
	needScan(t)
	inv := t.TempDir()
	save := func(name string, args ...string) string {
		t.Helper()
		r := scan(t, append(args, "--format=json")...)
		if r.code > 1 {
			t.Fatalf("scan %s: exit %d %s", name, r.code, r.stderr)
		}
		p := filepath.Join(inv, name+".json")
		writeFile(t, p, r.stdout)
		return p
	}
	before := save("standard", site("standard"), "--label=Standard Site", "--advisories="+sampleDS)
	save("bedrock", site("bedrock"), "--label=Bedrock Site", "--advisories="+sampleDS, "--include-composer")
	save("subdir", site("subdir"), "--label=Subdir Site", "--core-dir=wp", "--content-dir=content")

	// A later scan of the standard site after an akismet update.
	updated := copySite(t, "standard")
	ak := filepath.Join(updated, "wp-content", "plugins", "akismet", "akismet.php")
	b, err := os.ReadFile(ak)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, ak, strings.Replace(string(b), "5.3.5", "5.3.6", 1))
	r := scan(t, updated, "--label=Standard Site", "--advisories="+sampleDS, "--format=json")
	after := filepath.Join(t.TempDir(), "standard-after.json")
	writeFile(t, after, r.stdout)

	cases := []struct {
		args []string
		code int
		want []string
	}{
		{[]string{"fleet", "summary", inv}, 0, []string{"Standard Site", "Bedrock Site", "Subdir Site"}},
		{[]string{"fleet", "find", "akismet", inv}, 0, []string{"Standard Site", "Bedrock Site", "Subdir Site", "5.3.5", "5.3.3"}},
		{[]string{"fleet", "find", "agency-*", inv, "--type=theme"}, 0, []string{"agency-base", "agency-theme"}},
		{[]string{"fleet", "find", "wordpress", inv, "--type=core", "--version=<6.7"}, 0, []string{"Bedrock Site", "Subdir Site"}},
		{[]string{"fleet", "components", inv}, 0, []string{"akismet", "agency-theme"}},
		{[]string{"fleet", "components", inv, "--drift"}, 0, []string{"akismet"}},
		{[]string{"fleet", "findings", inv}, 0, []string{"CVE-2026-90010", "Standard Site"}},
		{[]string{"fleet", "findings", inv, "--min-severity=critical"}, 0, []string{"acme-premium"}},
		{[]string{"fleet", "diff", before, after}, 0, []string{"akismet", "5.3.5", "5.3.6"}},
	}
	for _, c := range cases {
		for _, f := range []string{"text", "markdown", "csv", "json"} {
			args := append(append([]string{}, c.args...), "--format="+f)
			r := fleetrune(t, args...)
			if r.code != c.code || unexpected(r.stderr, f) != "" {
				t.Errorf("%q: exit %d stderr %q", args[:3], r.code, r.stderr)
				continue
			}
			for _, w := range c.want {
				if !strings.Contains(r.stdout, w) {
					t.Errorf("%q %s: output lacks %q", c.args[:2], f, w)
				}
			}
			if f == "json" && !json.Valid([]byte(r.stdout)) {
				t.Errorf("%q: invalid JSON", args)
			}
			// CSV ends records with CRLF (RFC 4180).
			if c, ok := noControl(strings.ReplaceAll(r.stdout, "\r\n", "\n")); !ok {
				t.Errorf("%q: control character %U", args, c)
			}
		}
	}
	if r := fleetrune(t, "fleet", "findings", inv, "--fail-on=critical"); r.code != 5 {
		t.Errorf("fleet findings --fail-on=critical: exit %d", r.code)
	}
	if r := fleetrune(t, "fleet", "findings", filepath.Join(inv, "subdir.json"), "--fail-on=low"); r.code != 1 || !strings.Contains(r.stderr, "not checked for vulnerabilities: Subdir Site.") {
		t.Errorf("site without a dataset and --fail-on: exit %d, stderr %q", r.code, r.stderr)
	}
	if r := fleetrune(t, "fleet", "findings", filepath.Join(inv, "subdir.json")); r.code != 0 || r.stderr != "" {
		t.Errorf("site without a dataset, no --fail-on: exit %d, stderr %q", r.code, r.stderr)
	}

	// Directory expansion: direct *.json children only; others ignored;
	// a corrupt file is reported and skipped.
	writeFile(t, filepath.Join(inv, "notes.txt"), "not an inventory")
	writeFile(t, filepath.Join(inv, "nested", "deep.json"), "{}")
	writeFile(t, filepath.Join(inv, ".hidden.json"), "{}")
	writeFile(t, filepath.Join(inv, "corrupt.json"), `{"schema_version": "1.0", `+canary)
	r = fleetrune(t, "fleet", "summary", inv)
	if r.code != 1 || !strings.Contains(r.stderr, "skipped corrupt.json") || strings.Contains(r.stderr, "deep.json") ||
		strings.Contains(r.stderr, "notes.txt") || strings.Contains(r.stderr, ".hidden") || strings.Contains(r.out(), canary) {
		t.Errorf("corrupt file: exit %d stderr %q", r.code, r.stderr)
	}
	if !strings.Contains(r.stdout, "3 sites") {
		t.Errorf("summary of the loadable files: %s", r.stdout)
	}
	if err := os.Symlink(before, filepath.Join(inv, "link.json")); err == nil {
		if r := fleetrune(t, "fleet", "summary", inv, "--format=json"); !strings.Contains(r.stderr, "not read: link.json (a symbolic link)") || r.code != 1 {
			t.Errorf("symlinked inventory: exit %d stderr %q", r.code, r.stderr)
		}
	}
	empty := t.TempDir()
	if r := fleetrune(t, "fleet", "summary", empty, "--format=json"); r.code != 4 || r.stdout != "" {
		t.Errorf("no inventories: exit %d", r.code)
	}
}

// unexpected returns what is on stderr besides what belongs there: with CSV and
// JSON, which have no sentences, the attribution, the filter and the sites that
// were not, or only partly, checked.
func unexpected(stderr, format string) string {
	if format != "csv" && format != "json" {
		return stderr
	}
	return regexp.MustCompile(`(?m)^fleetrune: (note: (attribution required|[0-9]+ other open|At least one scan)|warning: (Not checked|Composer packages listed|Only partly|The plugin list|1 site could not)).*\n`).ReplaceAllString(stderr, "")
}

// The shipped example inventories load, and every view renders.
func TestFleetExampleInventories(t *testing.T) {
	dir := filepath.Join(repoRoot, "testdata", "inventories")
	for _, sub := range [][]string{{"summary"}, {"find", "woocommerce"}, {"components"}, {"findings"}} {
		for _, f := range []string{"text", "markdown", "csv", "json"} {
			args := append(append([]string{"fleet"}, sub...), dir, "--format="+f)
			r := fleetrune(t, args...)
			if r.code != 0 || r.stdout == "" || unexpected(r.stderr, f) != "" {
				t.Errorf("%q: exit %d stderr %q", args, r.code, r.stderr)
			}
		}
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if r := fleetrune(t, "validate", filepath.Join(dir, e.Name())); r.code != 0 {
			t.Errorf("validate %s: %s", e.Name(), r.stderr)
		}
	}
}
