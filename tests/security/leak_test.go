//go:build unix

package security_test

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestNoLocalIdentityInOutput runs every command in every format, successful
// and failing, with absolute path arguments under a temporary HOME, and
// checks that nothing about this machine reaches stdout, stderr or a written
// file: no absolute path, home directory name, user name or host name.
// Arguments are named by role or base name only (S-11).
func TestNoLocalIdentityInOutput(t *testing.T) {
	const person = "zzperson-4711" // the home directory and account name
	home := filepath.Join(t.TempDir(), "zzhomes-4711", person)
	sites := filepath.Join(home, "zzclients-4711")
	copyTree(t, filepath.Join(sitesDir, "standard"), filepath.Join(sites, "alpha"))
	copyTree(t, filepath.Join(sitesDir, "bedrock"), filepath.Join(sites, "beta"))
	copyTree(t, filepath.Join(sitesDir, "hostile"), filepath.Join(sites, "gamma"))
	copyTree(t, filepath.Join(sitesDir, "ambiguous"), filepath.Join(sites, "delta"))
	copyTree(t, filepath.Join(sitesDir, "not-wordpress"), filepath.Join(sites, "epsilon"))
	copyTree(t, filepath.Join(repoRoot, "testdata", "inventories"), filepath.Join(home, "inventories"))
	ds := filepath.Join(home, "advisories.json")
	b, err := os.ReadFile(sampleDS)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, ds, string(b))
	feed := filepath.Join(home, "feed.json")
	if b, err = os.ReadFile(filepath.Join(repoRoot, "testdata", "advisories", "wordfence-sample-feed.json")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, feed, string(b))
	writeFile(t, filepath.Join(home, "broken.json"), "{")
	acc := filepath.Join(home, "accepted.json")
	accDoc := accHeader + accEntry(t, "00000000-0000-4000-8000-000000000010", "plugin", "agency-tools", "reviewed", accExpires()) + "," +
		accEntry(t, "00000000-0000-4000-8000-000000000009", "core", "wordpress", "reviewed", "2026-01-01") + "," +
		accEntry(t, "unused", "plugin", "gone", "reviewed", accExpires()) + "]}"
	writeFile(t, acc, accDoc)
	writeFile(t, filepath.Join(sites, "alpha", "accepted.json"), accDoc)
	dsLink := filepath.Join(home, "ds-link.json")
	dangling := filepath.Join(home, "dangling.json")
	if err := os.Symlink(ds, dsLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, "gone.json"), dangling); err != nil {
		t.Fatal(err)
	}
	inSite := filepath.Join(sites, "alpha", "advisories.json")
	writeFile(t, inSite, string(b))
	openDir := filepath.Join(home, "open")
	if err := os.Mkdir(openDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(openDir, 0o777); err != nil {
		t.Fatal(err)
	}

	// Whole-word matches for the real account and host, which could be
	// ordinary words; plain matches for the invented names.
	plain := []string{"zzhomes-4711", "zzclients-4711", person, t.TempDir(), repoRoot}
	// A per-user temporary directory (macOS) identifies the machine. Plain
	// /tmp (Linux) does not, and the help pages mention it; paths below it are
	// still caught by the names above.
	if tmp := filepath.Clean(os.TempDir()); tmp != "/tmp" {
		plain = append(plain, tmp)
	}
	if real, err := filepath.EvalSymlinks(home); err == nil {
		plain = append(plain, real)
	}
	// Error messages cut long arguments, so the start of the path alone is a
	// leak too.
	plain = append(plain, home[:20])
	var words []*regexp.Regexp
	addWord := func(s string) {
		// Service accounts whose names are also words in the reports.
		if len(s) < 4 || s == "root" || s == "runner" || s == "user" {
			return
		}
		words = append(words, regexp.MustCompile(`(?i)\b`+regexp.QuoteMeta(s)+`\b`))
	}
	if u, err := user.Current(); err == nil {
		addWord(u.Username)
		addWord(filepath.Base(u.HomeDir))
		if u.HomeDir != "/" {
			plain = append(plain, u.HomeDir+"/")
		}
	}
	if h, err := os.Hostname(); err == nil {
		addWord(h)
		addWord(strings.SplitN(h, ".", 2)[0])
	}
	env := []string{"HOME=" + home, "USER=" + person, "LOGNAME=" + person, "HOSTNAME=zzhost-4711"}
	plain = append(plain, "zzhost-4711")

	clean := func(what string, out []byte) {
		t.Helper()
		for _, p := range plain {
			if strings.Contains(string(out), p) {
				t.Errorf("%s: output contains %q:\n%s", what, p, trim(out, 1500))
				return
			}
		}
		for _, w := range words {
			if m := w.Find(out); m != nil {
				t.Errorf("%s: output contains the account or host name %q:\n%s", what, m, trim(out, 1500))
				return
			}
		}
	}
	runs := 0
	cmd := func(bin string, codes []int, args ...string) {
		t.Helper()
		r := run(t, runOpts{env: env, dir: home}, bin, args...)
		what := strings.ReplaceAll(filepath.Base(bin)+" "+strings.Join(args, " "), home, "~")
		ok := false
		for _, c := range codes {
			ok = ok || r.code == c
		}
		if r.timedOut || !ok {
			t.Errorf("%s: want exit %v: %s", what, codes, r)
		}
		if len(r.stdout)+len(r.stderr) == 0 {
			t.Errorf("%s: no output to check", what)
		}
		clean(what+" (stdout)", r.stdout)
		clean(what+" (stderr)", r.stderr)
		runs++
	}
	site := func(n string) string { return filepath.Join(sites, n) }
	done, usage := []int{0, 1}, []int{2}

	// scan: every format, with and without a dataset, and its failures.
	for _, f := range []string{"text", "json", "markdown"} {
		for _, n := range []string{"alpha", "beta", "gamma"} {
			cmd(scanBin, done, "scan", site(n), "--format="+f)
			cmd(scanBin, done, "scan", site(n), "--format="+f, "--include-composer", "--advisories="+dsLink, "--max-advisory-age=3650d")
			cmd(scanBin, done, "scan", site(n), "--format="+f, "--advisories="+ds, "--max-advisory-age=1h")
			cmd(scanBin, done, "scan", site(n), "--format="+f, "--advisories="+ds, "--max-advisory-age=3650d", "--accepted="+acc)
		}
	}
	cmd(scanBin, []int{5}, "scan", site("alpha"), "--advisories="+ds, "--max-advisory-age=3650d", "--fail-on=low")
	cmd(scanBin, []int{0}, "scan", site("alpha"), "--dry-run")
	cmd(scanBin, []int{0}, "scan", site("beta"), "--dry-run", "--advisories="+ds)
	cmd(scanBin, []int{0}, "scan", site("beta"), "--dry-run", "--advisories="+ds, "--accepted="+acc)
	cmd(scanBin, []int{3}, "scan", site("delta"))
	cmd(scanBin, []int{3}, "scan", site("epsilon"))
	for _, args := range [][]string{
		{site("missing")}, {ds}, {home}, {sites}, {site("alpha"), site("beta")}, {"--no-such=" + home},
		{site("alpha"), "--format=" + home}, {site("alpha"), "--label=" + strings.Repeat("x", 500)},
		{site("alpha"), "--advisories=" + dangling}, {site("alpha"), "--advisories=" + home},
		{site("alpha"), "--advisories=" + inSite}, {site("alpha"), "--advisories=" + filepath.Join(home, "broken.json")},
		{site("alpha"), "--advisories=" + filepath.Join(home, "absent.json")}, {site("alpha"), "--core-dir=" + home},
		{site("alpha"), "--content-dir=" + home}, {site("alpha"), "--max-advisory-age=" + home}, {site("alpha"), "--fail-on=" + home},
		{site("alpha"), "--accepted=" + acc}, {site("alpha"), "--advisories=" + ds, "--accepted=" + home},
		{site("alpha"), "--advisories=" + ds, "--accepted=" + dangling}, {site("alpha"), "--advisories=" + ds, "--accepted=" + filepath.Join(home, "broken.json")},
		{site("alpha"), "--advisories=" + ds, "--accepted=" + filepath.Join(home, "absent.json")},
		{site("alpha"), "--advisories=" + ds, "--accepted=" + filepath.Join(site("alpha"), "accepted.json")},
	} {
		cmd(scanBin, []int{2, 3, 4}, append([]string{"scan"}, args...)...)
	}

	// scan-all: status lines and every file it writes.
	out := filepath.Join(home, "out")
	all := []string{site("alpha"), site("beta"), site("gamma"), site("epsilon"), site("missing")}
	cmd(scanBin, []int{0, 1, 2, 3, 4}, append([]string{"scan-all", "--dry-run", "--out=" + out, "--advisories=" + ds}, all...)...)
	cmd(scanBin, []int{1, 2, 3, 4}, append([]string{"scan-all", "--out=" + out, "--advisories=" + ds, "--max-advisory-age=3650d"}, all...)...)
	cmd(scanBin, []int{0, 1, 2, 3, 4}, append([]string{"scan-all", "--out=" + out}, all...)...)
	cmd(scanBin, usage, append([]string{"scan-all", "--out=" + out, "--advisories=" + ds, "--accepted=" + filepath.Join(site("alpha"), "accepted.json")}, all...)...)
	cmd(scanBin, []int{1, 4}, append([]string{"scan-all", "--out=" + out, "--advisories=" + ds, "--max-advisory-age=3650d", "--accepted=" + acc}, all...)...)
	written, err := filepath.Glob(filepath.Join(out, "*"))
	if err != nil || len(written) < 3 {
		t.Fatalf("scan-all wrote %d files, want at least 3 (%v)", len(written), err)
	}
	for _, p := range written {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		clean("file "+filepath.Base(p), b)
		clean("name of "+filepath.Base(p), []byte(filepath.Base(p)))
	}
	for _, o := range []string{filepath.Join(home, "no", "such"), ds, openDir, filepath.Join(site("alpha"), "o")} {
		cmd(scanBin, usage, "scan-all", "--out="+o, site("alpha"))
	}

	// fleet: every view and format, on saved files and on what scan-all wrote.
	inv := filepath.Join(home, "inventories")
	for _, dir := range []string{inv, out} {
		for _, f := range []string{"text", "json", "markdown", "csv"} {
			codes := []int{0, 1}
			if f == "csv" {
				codes = []int{0, 1, 2} // not every view has a CSV form
			}
			cmd(scanBin, codes, "fleet", "summary", dir, "--format="+f)
			cmd(scanBin, codes, "fleet", "findings", dir, "--format="+f)
			cmd(scanBin, codes, "fleet", "components", dir, "--format="+f)
			cmd(scanBin, codes, "fleet", "find", "akismet", dir, "--format="+f)
			cmd(scanBin, codes, "fleet", "diff", filepath.Join(inv, "gallery-before.json"), filepath.Join(inv, "gallery-after.json"), "--format="+f)
		}
	}
	for _, v := range []string{"summary", "findings", "components", home} {
		cmd(scanBin, []int{1, 2, 4}, "fleet", v, filepath.Join(home, "absent"))
		cmd(scanBin, []int{1, 2, 4}, "fleet", v, filepath.Join(home, "broken.json"))
	}
	cmd(scanBin, []int{1, 2, 4}, "fleet", "diff", filepath.Join(home, "absent.json"), filepath.Join(home, "broken.json"))

	// The brief, its names and the check of an answer.
	brief, answer := filepath.Join(home, "brief.json"), filepath.Join(home, "answer.json")
	made := run(t, runOpts{env: env, dir: home}, scanBin, "fleet", "brief", inv)
	writeFile(t, brief, string(made.stdout))
	writeFile(t, answer, `{"format":"fleetrune-answer","version":"1.0","brief_id":"b-000000000000","totals":{"sites":1,"findings":0,"open":0,"accepted":0,"known_exploited":0},"summary":"x","batches":[],"coverage":[]}`)
	for _, f := range []string{"json", "markdown"} {
		cmd(scanBin, done, "fleet", "brief", inv, "--format="+f)
		cmd(scanBin, done, "fleet", "brief", out, "--format="+f)
	}
	cmd(scanBin, usage, "fleet", "brief", inv, "--names-for="+brief) // no terminal here
	cmd(scanBin, []int{1}, "fleet", "brief", inv, filepath.Join(home, "broken.json"), filepath.Join(home, "absent"))
	cmd(scanBin, []int{4}, "fleet", "brief", home+"/broken.json")
	cmd(scanBin, usage, "fleet", "check-answer", brief, answer, "--names-from="+inv)
	for _, b := range []string{brief, answer, home, filepath.Join(home, "broken.json"), filepath.Join(home, "absent.json"), dangling} {
		cmd(scanBin, []int{4}, "fleet", "check-answer", b, answer)
		cmd(scanBin, []int{4}, "fleet", "check-answer", brief, b)
	}

	// validate, help and unknown commands.
	cmd(scanBin, []int{0}, "validate", inv)
	cmd(scanBin, []int{4}, "validate", inv, filepath.Join(home, "broken.json"), filepath.Join(home, "absent.json"), ds, home)
	cmd(scanBin, usage, home)
	cmd(scanBin, usage, "help", home)
	for _, a := range [][]string{{"help"}, {"version"}, {"schema", "inventory"}, {"schema", "advisories"}, {"schema", "accepted"}, {"schema", "brief"}, {"schema", "answer"}, {"help", "accepted"}, {"help", "brief"}, {"help", "scan"}, {"help", "scan-all"}, {"help", "fleet"}, {"help", "advisories"}, {"help", "ci"}, {"help", "snapshots"}} {
		cmd(scanBin, []int{0}, a...)
	}

	// The fetcher's offline commands.
	conv := filepath.Join(home, "converted.json")
	cmd(fetchBin, []int{0}, "convert", "--source=wordfence", "--in="+feed, "--out="+conv)
	if b, err = os.ReadFile(conv); err != nil {
		t.Fatal(err)
	}
	clean("converted dataset", b)
	cmd(fetchBin, []int{0}, "inspect", conv)
	cmd(fetchBin, []int{0}, "inspect", dsLink)
	for _, p := range []string{dangling, home, filepath.Join(home, "broken.json"), filepath.Join(home, "absent.json")} {
		cmd(fetchBin, []int{2, 5}, "inspect", p)
		cmd(fetchBin, []int{2, 5}, "convert", "--source=wordfence", "--in="+p, "--out="+filepath.Join(home, "x.json"))
	}
	cmd(fetchBin, []int{1, 2, 3, 4}, "convert", "--source=wordfence", "--in="+feed, "--out="+filepath.Join(home, "no", "such.json"))
	cmd(fetchBin, []int{1, 2, 3, 4}, "convert", "--source=wordfence", "--in="+feed, "--out="+dsLink)

	// The home directory itself as the argument: its base name is the
	// account name, so it is shown as "~".
	home = filepath.Join(filepath.Dir(home), "zzempty-4711")
	plain = append(plain, "zzempty-4711")
	if err := os.Mkdir(home, 0o755); err != nil {
		t.Fatal(err)
	}
	env = []string{"HOME=" + home, "USER=zzempty-4711", "LOGNAME=zzempty-4711"}
	cmd(scanBin, []int{4}, "validate", home)
	cmd(scanBin, []int{2, 4}, "fleet", "summary", home)
	cmd(scanBin, []int{2, 4}, "fleet", "diff", home, home)
	cmd(scanBin, []int{4}, "scan", home)
	cmd(scanBin, []int{0, 2}, "scan", home, "--dry-run", "--advisories="+home)
	cmd(scanBin, []int{0, 2}, "scan-all", "--dry-run", "--out="+home, home)
	cmd(scanBin, []int{1, 2, 3, 4}, "scan-all", "--out="+out, home)
	cmd(fetchBin, []int{2, 5}, "inspect", home)
	t.Log(fmt.Sprint(runs, " runs, ", len(written), " written files checked"))
}
