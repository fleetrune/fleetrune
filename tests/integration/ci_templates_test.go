package integration

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The steps of the CI templates, run in a shell the way GitHub and GitLab run
// them, with a stand-in for the download. What this cannot show is what the
// two services do themselves: caches, artifacts, secrets and rules.
func TestCITemplates(t *testing.T) {
	needScan(t)
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	tools := t.TempDir()
	fetcher := filepath.Join(tools, "fleetrune-advisories")
	for from, to := range map[string]string{fetchBin: "real-advisories", scanBin: "fleetrune"} {
		if err := os.Symlink(from, filepath.Join(tools, to)); err != nil {
			t.Fatal(err)
		}
	}
	// FAKE_FETCH=ok writes every source, =nokey all but Wordfence.
	writeFile(t, fetcher, `#!/bin/sh
here=$(dirname "$0")
if [ "$1" = inspect ]; then
  case " $* " in *" --fail-if-stale "*) ;; *) exit 2 ;; esac
fi
[ "$1" = fetch ] || exec "$here/real-advisories" "$@"
out=
for a in "$@"; do case "$a" in --out-dir=*) out=${a#--out-dir=} ;; esac; done
[ -d "$out" ] || { echo "no such directory: $out" >&2; exit 2; }
cp "$here/fresh/osv-packagist.json" "$here/fresh/cisa-kev.json" "$out/"
if [ "$FAKE_FETCH" = nokey ]; then echo "fake: WORDFENCE_API_KEY is not set" >&2; exit 3; fi
cp "$here/fresh/wordfence.json" "$out/"
`)
	if err := os.Chmod(fetcher, 0o755); err != nil {
		t.Fatal(err)
	}
	sampleData(t, filepath.Join(tools, "fresh"), time.Hour)

	clean := func(t *testing.T, dir string) {
		writeFile(t, filepath.Join(dir, "wp-includes", "version.php"), "<?php\n$wp_version = '6.9';\n")
		writeFile(t, filepath.Join(dir, "wp-content", "plugins", "fine", "fine.php"), "<?php\n/*\nPlugin Name: Fine\nVersion: 1.0\n*/\n")
		writeFile(t, filepath.Join(dir, "wp-content", "themes", "plain", "style.css"), "/*\nTheme Name: Plain\nVersion: 1.0\n*/\n")
	}
	type templateCase struct {
		name     string
		site     func(t *testing.T, dir string)
		fetch    string        // FAKE_FETCH
		cached   time.Duration // age of the data of an earlier run; 0: none
		accepted string
		settings map[string]string
		passes   bool
		partial  bool
		want     []string // in the summary (GitHub) or the log (GitLab)
		wantNot  []string
	}
	const entry = `{"format":"fleetrune-accepted","version":"1.0","accepted":[{"advisory_id":"00000000-0000-4000-8000-000000000011","component_type":"plugin","slug":"acme-premium","reason":"Patched by the vendor.","expires":"%s"}]}`
	accepted := fmt.Sprintf(entry, testNow.AddDate(0, 1, 0).Format("2006-01-02"))
	premium := func(t *testing.T, dir string) {
		clean(t, dir)
		writeFile(t, filepath.Join(dir, "wp-content", "plugins", "acme-premium", "acme-premium.php"), "<?php\n/*\nPlugin Name: Acme\nVersion: 3.1.0\n*/\n")
	}
	sums := filepath.Join(tools, "checksums-6.9.json")
	writeFile(t, sums, `{"checksums":{"wp-login.php":"d41d8cd98f00b204e9800998ecf8427e"}}`)
	cases := []templateCase{
		{name: "strict without lock", site: clean, fetch: "ok", settings: map[string]string{
			"FAIL_ON": "critical,incomplete",
		}, passes: true, want: []string{"no open finding counts"}, wantNot: []string{"Composer skipped"}},
		{name: "strict with required lock", site: clean, fetch: "ok", settings: map[string]string{
			"FAIL_ON": "critical,incomplete", "SCAN_OPTIONS": "--include-composer",
		}, want: []string{"incomplete coverage", "Composer skipped"}, wantNot: []string{"not scanned"}},
		{name: "checksum gate", site: clean, fetch: "ok", settings: map[string]string{
			"FAIL_ON": "critical,checksums", "SCAN_OPTIONS": "--core-checksums=" + sums,
		}, want: []string{"FAIL_ON (critical,checksums)", "wp-login.php"}, wantNot: []string{"open findings count"}},
		{name: "clean site without composer.lock", site: clean, fetch: "ok", passes: true, want: []string{"no open finding counts for FAIL_ON (high,exploited)"}},
		{name: "finding", site: premium, fetch: "ok", want: []string{"open findings count for FAIL_ON", "acme-premium", "Unauthenticated Remote Code Execution"}},
		{name: "finding accepted", site: premium, fetch: "ok", accepted: accepted, passes: true, want: []string{"no open finding counts", "Patched by the vendor."}},
		{name: "broken accepted file", site: clean, fetch: "ok", accepted: "{", want: []string{"not scanned (exit code 2)"}},
		{name: "finding below the limit", site: premium, fetch: "ok", settings: map[string]string{"FAIL_ON": "exploited"}, passes: true, want: []string{"no open finding counts for FAIL_ON (exploited)", "acme-premium"}},
		{name: "vulnerable package", site: func(t *testing.T, dir string) {
			clean(t, dir)
			lock, err := os.ReadFile(filepath.Join(site("bedrock"), "composer.lock"))
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(dir, "composer.lock"), string(lock))
		}, fetch: "ok", want: []string{"open findings count for FAIL_ON", "vlucas/phpdotenv"}},
		{name: "partial scan", site: func(t *testing.T, dir string) {
			clean(t, dir)
			writeFile(t, filepath.Join(dir, "wp-content", "mu-plugins", "cache-control.php"), "<?php // no version\n")
		}, fetch: "ok", passes: true, partial: true, want: []string{"the scan is partial", "cache-control"}},
		{name: "no WordPress", site: func(t *testing.T, dir string) { writeFile(t, filepath.Join(dir, "index.php"), "<?php\n") }, fetch: "ok", want: []string{"not scanned (exit code 3)"}},
		{name: "site in a folder with options", site: func(t *testing.T, dir string) { copyTree(t, site("subdir"), filepath.Join(dir, "public")) }, fetch: "ok",
			settings: map[string]string{"SITE_DIR": "public", "SCAN_OPTIONS": "--core-dir=wp --content-dir=content", "FAIL_ON": "critical"}, passes: true, want: []string{"no open finding counts for FAIL_ON (critical)", "6.5.5"}},
		{name: "failed fetch, nothing cached", site: clean, fetch: "nokey", want: []string{"not checked", "from wordfence."}, wantNot: []string{"osv-packagist", "passed"}},
		{name: "failed fetch, data of yesterday", site: clean, fetch: "nokey", cached: 24 * time.Hour, passes: true, want: []string{"no open finding counts"}},
		{name: "failed fetch, data of yesterday, finding", site: premium, fetch: "nokey", cached: 24 * time.Hour, want: []string{"open findings count for FAIL_ON"}},
		{name: "failed fetch, old data", site: clean, fetch: "nokey", cached: 9 * 24 * time.Hour, want: []string{"the vulnerability data is older than 7d: wordfence."}, wantNot: []string{"passed"}},
		{name: "fresh data with a newer build", site: clean, fetch: "ok", settings: map[string]string{"FLEETRUNE_REF": "newer"}, passes: true, want: []string{"no open finding counts"}},
		{name: "old data with a newer build", site: clean, fetch: "nokey", cached: 9 * 24 * time.Hour, settings: map[string]string{"FLEETRUNE_REF": "newer"}, want: []string{"older than 7d: wordfence."}},
		{name: "failed fetch, old data allowed", site: clean, fetch: "nokey", cached: 9 * 24 * time.Hour, settings: map[string]string{"MAX_DATA_AGE": "30d"}, passes: true, want: []string{"no open finding counts"}},
		{name: "old data, new fetch", site: premium, fetch: "ok", cached: 9 * 24 * time.Hour, want: []string{"open findings count for FAIL_ON"}, wantNot: []string{"older than"}},
	}

	run := func(t *testing.T, c templateCase, script, dir string, env []string, flags ...string) (string, int) {
		cmd := exec.Command("bash", append(flags, "-c", script)...)
		cmd.Dir = dir
		cmd.Env = append([]string{"PATH=" + tools + string(os.PathListSeparator) + os.Getenv("PATH"), "HOME=" + dir + "-home", "FAKE_FETCH=" + c.fetch, "FLEETRUNE_TEST_NOW=" + testNow.Format(time.RFC3339)}, env...)
		for k, v := range c.settings {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
		out, err := cmd.CombinedOutput()
		if err != nil && cmd.ProcessState == nil {
			t.Fatal(err)
		}
		return string(out), cmd.ProcessState.ExitCode()
	}
	judge := func(t *testing.T, c templateCase, text string) {
		t.Helper()
		lower := strings.ToLower(text)
		for _, w := range c.want {
			if !strings.Contains(lower, strings.ToLower(w)) {
				t.Errorf("no %q in:\n%s", w, text)
			}
		}
		for _, w := range c.wantNot {
			if strings.Contains(lower, strings.ToLower(w)) {
				t.Errorf("%q in:\n%s", w, text)
			}
		}
	}

	runGitHub := func(t *testing.T, github string, c templateCase) {
		base := t.TempDir()
		work := filepath.Join(base, "work")
		c.site(t, work)
		cache := filepath.Join(base, "fleetrune-data")
		if c.cached > 0 {
			sampleData(t, cache, c.cached)
		}
		summary, output := filepath.Join(base, "summary"), filepath.Join(base, "output")
		env := append(settings(t, github), "RUNNER_TEMP="+base, "GITHUB_STEP_SUMMARY="+summary, "GITHUB_OUTPUT="+output, "GITHUB_REPOSITORY=acme/bakery-site", "ACCEPTED="+c.accepted)
		log, code := run(t, c, block(t, github, "- name: Fetch the vulnerability data", "run: |"), work, env, "-e")
		complete, _ := os.ReadFile(output)
		if got := strings.Contains(string(complete), "complete=true"); got != (c.fetch == "ok") {
			t.Errorf("the data is kept for today: %v", got)
		}
		if c.fetch != "ok" && code == 0 && !strings.Contains(log, "::warning::Some vulnerability data could not be renewed") {
			t.Errorf("no warning about the failed fetch:\n%s", log)
		}
		scanned := code == 0
		if scanned {
			log, code = run(t, c, block(t, github, "- name: Scan", "run: |"), work, env, "-e")
		}
		if (code == 0) != c.passes {
			t.Errorf("exit code %d\n%s", code, log)
		}
		text, err := os.ReadFile(summary)
		if err != nil {
			t.Fatalf("no summary: %v\n%s", err, log)
		}
		judge(t, c, string(text))
		if scanned && !strings.Contains(string(text), "not scanned (exit code") {
			if data, err := os.ReadFile(filepath.Join(base, "inventory.json")); err != nil || len(data) == 0 {
				t.Error("missing inventory", err)
			}
		}
		if strings.Count(string(text), "Vulnerability data: Wordfence") > 1 {
			t.Errorf("the attribution is there twice:\n%s", text)
		}
		if got := strings.Contains(log, "::warning::Passed, but"); got != c.partial {
			t.Errorf("warning about a partial scan: %v\n%s", got, log)
		}
		if got := strings.Contains(log, "::error::"); got == c.passes {
			t.Errorf("error message: %v\n%s", got, log)
		}
	}
	component := readTemplate(t, "github-actions-component.yml")
	for _, want := range []string{"runs-on: ubuntu-latest", "actions/cache/restore@", "actions/cache/save@", "actions/upload-artifact@", "go install -trimpath", "COMPONENT_SLUG:"} {
		if !strings.Contains(component, want) {
			t.Errorf("component template lacks %q", want)
		}
	}
	github := readTemplate(t, "github-actions.yml")
	gitlab := readTemplate(t, "gitlab-ci.yml")
	pinLine := regexp.MustCompile(`(?m)^  FLEETRUNE_REF: (v[0-9]+[.][0-9]+[.][0-9]+)$`)
	release := pinLine.FindStringSubmatch(github)
	if release == nil {
		t.Fatal("site template needs a release tag")
	}
	for name, template := range map[string]string{"component": component, "github": github, "gitlab": gitlab} {
		if pinLine.FindString(template) != release[0] || !strings.Contains(template, "${FLEETRUNE_REF}") {
			t.Errorf("%s build needs the same pinned release", name)
		}
	}
	build := block(t, component, "- name: Build FleetRune", "run: |")
	// Run only the local build checks. Earlier builds either silently
	// used the checkout name or warned but still reported a complete scan.
	build = "go() { return 0; }\n" + build
	sha := strings.Repeat("a", 40)
	for _, pin := range []struct {
		ref, oldField string
		valid         bool
	}{
		{"", "", false},
		{"next", "", false},
		{"v0.6", "", false},
		{release[1], "", true},
		{release[1], "wordpress.slug_source", false},
		{sha, "wordpress.component", false},
		{sha, "wordpress.slug_source", false},
		{sha, "", true},
	} {
		base := t.TempDir()
		if err := os.Mkdir(filepath.Join(base, "bin"), 0700); err != nil {
			t.Fatal(err)
		}
		bin := scanBin
		if pin.oldField != "" {
			bin = filepath.Join(base, "old")
			writeFile(t, bin, "#!/bin/sh\necho '"+pin.oldField+"  (field)'\n")
			if err := os.Chmod(bin, 0700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(bin, filepath.Join(base, "bin", "fleetrune")); err != nil {
			t.Fatal(err)
		}
		env := []string{"RUNNER_TEMP=" + base, "GITHUB_PATH=" + filepath.Join(base, "path"), "FLEETRUNE_REF=" + pin.ref}
		if log, code := run(t, templateCase{}, build, base, env, "-e"); (code == 0) != pin.valid {
			t.Errorf("pin %+v: exit %d: %s", pin, code, log)
		}
	}
	theme := func(domain string) func(*testing.T, string) {
		return func(t *testing.T, dir string) {
			writeFile(t, filepath.Join(dir, "style.css"), "Theme Name: Base\nVersion: 4.2.0\nText Domain: "+domain+"\n")
		}
	}
	for _, c := range []templateCase{
		{name: "clean", site: theme("plain"), fetch: "ok", passes: true, want: []string{"no open finding counts", "plain"}},
		{name: "finding", site: theme("agency-base"), fetch: "ok", settings: map[string]string{"FAIL_ON": "low,incomplete"}, want: []string{"open findings count", "agency-base"}},
		{name: "override", site: theme("plain"), fetch: "ok", settings: map[string]string{"COMPONENT_SLUG": "agency-base", "FAIL_ON": "low"}, want: []string{"open findings count", "agency-base"}},
		{name: "guess without incomplete", site: theme(""), fetch: "ok", settings: map[string]string{"FAIL_ON": "high,exploited"}, passes: true, partial: true, want: []string{"scan is partial", "guess", "COMPONENT_SLUG"}, wantNot: []string{"no open finding counts"}},
		{name: "guess", site: theme(""), fetch: "ok", want: []string{"incomplete coverage", "guess"}},
		{name: "missing key", site: theme("plain"), fetch: "nokey", want: []string{"not checked", "from wordfence."}, wantNot: []string{"passed"}},
		{name: "old data", site: theme("plain"), fetch: "nokey", cached: 9 * 24 * time.Hour, want: []string{"older than 7d: wordfence"}, wantNot: []string{"passed"}},
	} {
		t.Run("component/"+c.name, func(t *testing.T) { runGitHub(t, component, c) })
	}
	for _, c := range cases {
		t.Run("github/"+c.name, func(t *testing.T) {
			runGitHub(t, github, c)
		})
		t.Run("gitlab/"+c.name, func(t *testing.T) {
			base := t.TempDir()
			work := filepath.Join(base, "work")
			c.site(t, work)
			if c.cached > 0 {
				sampleData(t, filepath.Join(work, ".fleetrune-data"), c.cached)
			}
			if err := os.Symlink(tools, filepath.Join(work, ".fleetrune-bin")); err != nil {
				t.Skip("symlinks not supported")
			}
			env := append(settings(t, gitlab), "CI_PROJECT_NAME=bakery-site", "CI_PROJECT_DIR="+work)
			if c.accepted != "" {
				file := filepath.Join(base, "accepted.json")
				writeFile(t, file, c.accepted)
				env = append(env, "FLEETRUNE_ACCEPTED="+file)
			}
			log, code := run(t, c, block(t, gitlab, "fleetrune-advisories:", "- |"), work, env, "-eo", "pipefail")
			if c.fetch == "ok" {
				// A second pipeline of the day does not fetch again.
				again, _ := run(t, templateCase{fetch: "nokey"}, block(t, gitlab, "fleetrune-advisories:", "- |"), work, env, "-eo", "pipefail")
				if !strings.Contains(again, "already fetched today") {
					t.Errorf("fetched twice:\n%s", again)
				}
			} else if code == 0 && !strings.Contains(log, "WARNING: some vulnerability data could not be renewed") {
				t.Errorf("no warning about the failed fetch:\n%s", log)
			}
			if code == 0 {
				scan := strings.ReplaceAll("mv .fleetrune-data /tmp/fleetrune-data && mv .fleetrune-bin /tmp/fleetrune-bin\n"+block(t, gitlab, "fleetrune-scan:", "- |"), "/tmp/", base+"/")
				log, code = run(t, c, scan, work, env, "-eo", "pipefail")
			}
			want := 0
			if c.partial {
				want = 77
			}
			if (code == want) != c.passes {
				t.Errorf("exit code %d\n%s", code, log)
			}
			judge(t, c, log)
		})
	}
	if !strings.Contains(gitlab, "    - mv .fleetrune-data /tmp/fleetrune-data && mv .fleetrune-bin /tmp/fleetrune-bin\n") || !strings.Contains(gitlab, "    exit_codes: 77\n") {
		t.Error("the GitLab template no longer has the lines this test assumes")
	}
}

func readTemplate(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, "examples", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// settings returns the variables between the two ruled lines of a template.
func settings(t *testing.T, template string) []string {
	t.Helper()
	_, rest, ok := strings.Cut(template, "# --- Settings ---")
	if !ok {
		t.Fatal("no settings in the template")
	}
	rest, _, _ = strings.Cut(rest, "# ------------")
	var env []string
	for _, m := range regexp.MustCompile(`(?m)^  ([A-Z_]+): (.*)$`).FindAllStringSubmatch(rest, -1) {
		env = append(env, m[1]+"="+strings.Trim(m[2], `"`))
	}
	if len(env) != 6 {
		t.Fatalf("settings: %q", env)
	}
	return env
}

// block returns the script after the first line that is START and, below it, the
// first one that ends with KEY: every deeper line, without the indentation.
func block(t *testing.T, template, start, key string) string {
	t.Helper()
	lines := strings.Split(template, "\n")
	i := 0
	for _, want := range []string{start, key} {
		for i < len(lines) && strings.TrimSpace(lines[i]) != want {
			i++
		}
		if i == len(lines) {
			t.Fatalf("no line %q after %q", want, start)
		}
	}
	depth := len(lines[i]) - len(strings.TrimLeft(lines[i], " "))
	var out []string
	for _, l := range lines[i+1:] {
		if strings.TrimSpace(l) != "" && len(l)-len(strings.TrimLeft(l, " ")) <= depth {
			break
		}
		out = append(out, strings.TrimPrefix(l, strings.Repeat(" ", depth+2)))
	}
	return strings.Join(out, "\n")
}
