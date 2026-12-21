package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/clock/clocktest"
	"github.com/fleetrune/fleetrune/internal/report"
)

// failWriter fails every write, like a full disk or a closed pipe.
type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

// TestStdoutWriteFailureExits4 runs every command that prints to stdout
// against a writer that fails and expects exit code 4. The Linux
// /dev/full and real closed-pipe variants are in tests/security.
func TestStdoutWriteFailureExits4(t *testing.T) {
	cmds := [][]string{
		{}, {"version"}, {"help"}, {"help", "scan"}, {"help", "advisories"}, {"scan", "--help"}, {"scan-all", "--help"},
		{"scan", "--explain"}, {"scan", "--list-checks"}, {"scan", "--list-data-fields"}, {"scan", sites + "/standard", "--dry-run"},
		{"schema", "inventory"}, {"schema", "advisories"}, {"validate", fleetDir + "/acme-shop.json"},
		{"fleet", "--help"}, {"fleet", "summary", fleetDir}, {"fleet", "summary", fleetDir, "--format=json"},
	}
	if scanSupportedNoSkip() {
		cmds = append(cmds, []string{"scan", sites + "/standard"}, []string{"scan", sites + "/standard", "--format=json"},
			[]string{"scan-all", "--out=" + t.TempDir(), sites + "/standard"})
	}
	for _, args := range cmds {
		var errb bytes.Buffer
		e := env{stdout: failWriter{}, stderr: &errb, getenv: func(string) string { return "" }, now: clocktest.Now}
		if code := run(args, e); code != exitFatal {
			t.Errorf("%q: exit %d with a failing stdout, want 4", args, code)
		}
		if !strings.Contains(errb.String(), "fleetrune: error: could not write the output") {
			t.Errorf("%q: stderr %q", args, errb.String())
		}
	}
}

func scanSupportedNoSkip() bool { return osName() == "linux" || osName() == "darwin" }

func TestColumnsHonoured(t *testing.T) {
	vars := map[string]string{"COLUMNS": "60"}
	for _, args := range [][]string{{"help", "scan"}, {"help", "scan-all"}, {"help", "fleet"}, {"help", "advisories"}, {"help", "exit-codes"},
		{"help", "security"}, {"scan", "--explain"}, {"scan", "--list-checks"}, {"scan", "--list-data-fields"}, {"fleet", "summary", fleetDir}} {
		// The summary table cannot shrink below about 63 columns; it leaves
		// out optional columns first and is checked at 66.
		width := 60
		if args[0] == "fleet" {
			width = 66
			vars = map[string]string{"COLUMNS": "66"}
		} else {
			vars = map[string]string{"COLUMNS": "60"}
		}
		r := runWith(vars, false, args...)
		if r.code != 0 {
			t.Fatalf("%q: code %d", args, r.code)
		}
		prev := ""
		for i, l := range strings.Split(r.stdout, "\n") {
			// Literal lines (commands to copy, and the continuation of a
			// command ending in "\") are never broken; neither is a single
			// word.
			cont := strings.HasSuffix(prev, "\\")
			prev = l
			if w := len([]rune(l)); w > width && strings.Contains(strings.TrimSpace(l), " ") && !literalLine(strings.TrimSpace(l)) && !cont {
				t.Errorf("%q line %d is %d wide at COLUMNS=%d: %q", args, i+1, w, width, l)
			}
			if strings.ContainsRune(l, '\u00a0') {
				t.Errorf("%q line %d prints a no-break space", args, i+1)
			}
		}
		// No mid-value breaks: a size never ends one line and its unit
		// starts the next.
		if strings.Contains(r.stdout, "\n              KiB") || strings.Contains(r.stdout, "\n              MiB") {
			t.Errorf("%q: number and unit split across lines", args)
		}
	}
}

func TestScanWarningsNameTheSite(t *testing.T) {
	scanSupported(t)
	r := runCmd("scan", sites+"/standard", "--advisories="+sample, "--format=json", "--label=Acme Ltd")
	if !strings.Contains(r.stderr, "fleetrune: warning: Acme Ltd: advisories check is partial") {
		t.Errorf("warning does not name the label: %q", r.stderr)
	}
	// A failed check reads "plugins check failed", not "check is failed".
	r = runCmd("scan", sites+"/subdir", "--core-dir=wp", "--format=json")
	if !strings.Contains(r.stderr, "plugins check failed (not_found)") || strings.Contains(r.stderr, "is failed") {
		t.Errorf("failed-check warning: %q", r.stderr)
	}
}

func TestScanAll(t *testing.T) {
	scanSupported(t)
	base := t.TempDir()
	out := filepath.Join(base, "out")
	sitesFile := filepath.Join(base, "sites.txt")
	second := filepath.Join(base, "other", "standard")
	if err := os.CopyFS(second, os.DirFS(sites+"/standard")); err != nil {
		t.Fatal(err)
	}
	content := "# label<TAB>dir or dir\n" +
		"Acme Ltd\t" + sites + "/standard\n" +
		second + "\n" + // label "other-standard"
		"\n" +
		"bedrock " + sites + "/bedrock\n" +
		sites + "/does-not-exist\n"
	if err := os.WriteFile(sitesFile, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	r := runCmd("scan-all", "--out="+out, "--advisories="+sample, "--sites-file="+sitesFile, sites+"/standard")
	// Two directories named standard -> sites-standard.json (the argument) and
	// other-standard.json; Acme Ltd -> Acme-Ltd.json, bedrock, and a missing
	// site.
	if r.code != exitFatal {
		t.Errorf("exit %d, want 4 (one site missing); stderr %q", r.code, r.stderr)
	}
	for _, f := range []string{"sites-standard.json", "Acme-Ltd.json", "other-standard.json", "bedrock.json"} {
		b, err := os.ReadFile(filepath.Join(out, f))
		if err != nil {
			t.Errorf("%s not written: %v", f, err)
			continue
		}
		inv, err := report.Decode(bytes.NewReader(b))
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		want := strings.TrimSuffix(f, ".json")
		if f == "Acme-Ltd.json" {
			want = "Acme Ltd"
		}
		if inv.Label == nil || *inv.Label != want {
			t.Errorf("%s: label %v, want %q", f, inv.Label, want)
		}
		if fi, _ := os.Stat(filepath.Join(out, f)); fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v", f, fi.Mode().Perm())
		}
	}
	if fi, err := os.Stat(out); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("out dir mode: %v %v", fi, err)
	}
	entries, _ := os.ReadDir(out)
	if len(entries) != 4 {
		t.Errorf("out has %d entries, want 4 (no temporary files left)", len(entries))
	}
	if !strings.Contains(r.stderr, "fleetrune: error: does-not-exist: ") {
		t.Errorf("missing site error does not name it: %q", r.stderr)
	}
	for _, want := range []string{"Acme Ltd: partial, WordPress 6.7.1", "-> Acme-Ltd.json", "does-not-exist: not scanned", "Wrote 4 inventories", "FLEET SUMMARY"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, r.stdout)
		}
	}
	// --fail-on wins over everything.
	if r := runCmd("scan-all", "--out="+out, "--advisories="+sample, "--fail-on=high", sites+"/standard", sites+"/does-not-exist"); r.code != exitThreshold {
		t.Errorf("--fail-on: exit %d", r.code)
	}
	// Complete scans only: 0.
	if r := runCmd("scan-all", "--out="+out, sites+"/standard"); r.code != exitOK {
		t.Errorf("complete: exit %d stderr %q", r.code, r.stderr)
	}
}

func TestScanAllRefusals(t *testing.T) {
	scanSupported(t)
	base := t.TempDir()
	site := filepath.Join(base, "site")
	if err := os.CopyFS(site, os.DirFS(sites+"/standard")); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		args []string
		code int
		err  string
	}{
		{[]string{"scan-all", site}, exitUsage, "needs --out=DIR"},
		{[]string{"scan-all", "--out=" + base + "/o"}, exitUsage, "at least one site"},
		{[]string{"scan-all", "--out=" + site, site}, exitUsage, "--out is inside a site directory"},
		{[]string{"scan-all", "--out=" + site + "/wp-content/out", site}, exitUsage, "--out is inside a site directory"},
		{[]string{"scan-all", "--out=" + base + "/no/such", site}, exitUsage, "parent does not exist"},
		{[]string{"scan-all", "--out=" + base + "/o", "--fail-on=high", site}, exitUsage, "needs --advisories"},
		{[]string{"scan-all", "--out=" + base + "/o", "--sites-file=" + base + "/missing.txt"}, exitUsage, "--sites-file not found"},
		{[]string{"scan-all", "--out=" + base + "/o", "--advisories=" + site + "/wp-includes/version.php", site}, exitUsage, "dataset"},
	}
	for _, c := range cases {
		r := runCmd(c.args...)
		if r.code != c.code || !strings.Contains(r.stderr, c.err) {
			t.Errorf("%q: exit %d stderr %q; want %d and %q", c.args, r.code, r.stderr, c.code, c.err)
		}
	}
	if _, err := os.Stat(filepath.Join(site, "wp-content", "out")); err == nil {
		t.Error("an output directory was created inside the site")
	}
	if osName() != "windows" && os.Geteuid() != 0 {
		ro := filepath.Join(base, "ro")
		os.Mkdir(ro, 0o500)
		t.Cleanup(func() { os.Chmod(ro, 0o700) })
		if r := runCmd("scan-all", "--out="+ro, site); r.code != exitFatal || !strings.Contains(r.stderr, "not writable") {
			t.Errorf("unwritable out: exit %d stderr %q", r.code, r.stderr)
		}
	}
	bad := filepath.Join(base, "bad.txt")
	os.WriteFile(bad, []byte("ok "+site+"\nlabel\x1b[2J "+site+"\n"), 0o600)
	if r := runCmd("scan-all", "--out="+base+"/o", "--sites-file="+bad); r.code != exitUsage || !strings.Contains(r.stderr, "line 2: invalid characters") || strings.Contains(r.stderr, "\x1b") {
		t.Errorf("bad sites file: exit %d stderr %q", r.code, r.stderr)
	}
	big := filepath.Join(base, "big.txt")
	os.WriteFile(big, bytes.Repeat([]byte("# x\n"), 5001), 0o600)
	if r := runCmd("scan-all", "--out="+base+"/o", "--sites-file="+big); r.code != exitUsage || !strings.Contains(r.stderr, "more than 5,000 lines") {
		t.Errorf("long sites file: exit %d stderr %q", r.code, r.stderr)
	}
}

func TestFileStem(t *testing.T) {
	for in, want := range map[string]string{
		"acme": "acme", "Acme Ltd": "Acme-Ltd", "Bäckerei Müller": "B-ckerei-M-ller", "../etc/passwd": "etc-passwd",
		".hidden": "hidden", "---": "site", "": "site", "a/b\\c": "a-b-c", strings.Repeat("x", 150): strings.Repeat("x", 100),
	} {
		if got := fileStem(in); got != want {
			t.Errorf("fileStem(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestScanAllJSONIsTheScanJSON(t *testing.T) {
	scanSupported(t)
	out := t.TempDir()
	if r := runCmd("scan-all", "--out="+out, sites+"/standard"); r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	got, _ := os.ReadFile(filepath.Join(out, "standard.json"))
	want := runCmd("scan", sites+"/standard", "--format=json", "--label=standard").stdout
	if string(got) != want {
		t.Error("scan-all wrote a different inventory than scan --format=json")
	}
	if !json.Valid(got) {
		t.Error("invalid JSON")
	}
}

func osName() string { return runtime.GOOS }

// TestScanAllOutPermissions: an --out directory that other users could
// write into, or replace, is refused before any site is read (exit 2), and
// a missing one is not created below such a directory.
func TestScanAllOutPermissions(t *testing.T) {
	scanSupported(t)
	base := t.TempDir()
	shared := filepath.Join(base, "shared")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ out, want string }{
		{shared, "--out: the output directory can be written by group or others"},
		{filepath.Join(shared, "new"), "--out: a directory above the output directory"},
	} {
		r := runCmd("scan-all", "--out="+c.out, sites+"/standard")
		if r.code != exitUsage || r.stdout != "" || !strings.Contains(r.stderr, c.want) || !strings.Contains(r.stderr, "--out=\"$HOME/fleetrune/") {
			t.Errorf("--out=%s: %+v", filepath.Base(c.out), r)
		}
		if strings.Contains(r.stderr, base) {
			t.Errorf("stderr names an absolute path: %s", r.stderr)
		}
	}
	if _, err := os.Lstat(filepath.Join(shared, "new")); err == nil {
		t.Error("the output directory was created below a directory others can write")
	}
	entries, _ := os.ReadDir(shared)
	if len(entries) != 0 {
		t.Errorf("files were written: %v", entries)
	}
}

// TestScanAllDryRun: --dry-run prints, for every site, the output file it
// would get and the scan plan (layout candidates and exact paths), and
// neither opens a site nor creates or writes --out.
func TestScanAllDryRun(t *testing.T) {
	base := t.TempDir()
	out := filepath.Join(base, "out")
	r := runCmd("scan-all", "--dry-run", "--verbose", "--out="+out, "--include-composer", sites+"/standard", "no/such/site", "other/standard")
	if r.code != exitOK || r.stderr != "" {
		t.Fatalf("code %d, stderr %q", r.code, r.stderr)
	}
	for _, want := range []string{
		"Dry run for: fleetrune scan-all (3 sites)",
		"Nothing was opened, read or written",
		"Output directory: out (would be created with mode 0700)",
		"Site 1 of 3: sites-standard -> sites-standard.json",
		"Site 2 of 3: such-site -> such-site.json",
		"Site 3 of 3: other-standard -> other-standard.json",
		"Standard layout: core ., content wp-content",
		"Bedrock layout: core web/wp, content web/app",
		"wp-content/plugins/*/*.php",
		"web/app/mu-plugins/*/*.php",
		"composer.lock, whole file",
		"Never read",
		"Limits",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("missing %q in\n%s", want, r.stdout)
		}
	}
	if n := strings.Count(r.stdout, "Never read"); n != 1 {
		t.Errorf("the common part is printed %d times, want once", n)
	}
	if _, err := os.Lstat(out); err == nil {
		t.Error("--dry-run created the output directory")
	}

	// An existing directory is left as it is.
	if err := os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	if r := runCmd("scan-all", "--dry-run", "--out="+out, sites+"/standard"); r.code != exitOK || !strings.Contains(r.stdout, "Output directory: out (exists)") {
		t.Errorf("existing --out: %+v", r)
	}
	if entries, _ := os.ReadDir(out); len(entries) != 0 {
		t.Errorf("--dry-run wrote %v", entries)
	}
	// The --out rules apply: a run would refuse this directory.
	if r := runCmd("scan-all", "--dry-run", "--out="+sites+"/standard/wp-content", sites+"/standard"); r.code != exitUsage || !strings.Contains(r.stderr, "inside a site") {
		t.Errorf("--out inside a site: %+v", r)
	}
}

// TestScanAllSetsAsideOldInventories: in a reused --out, the inventory of a
// site that could not be scanned now does not pass as today's.
func TestScanAllSetsAsideOldInventories(t *testing.T) {
	scanSupported(t)
	wp, _ := gapData(t)
	const said = "fleetrune: warning: not scanned or not written now, so their earlier inventories were renamed to NAME.json.old, which the fleet views do not read: "
	setup := func(t *testing.T) (out string, args []string, a, b gapSite) {
		a, b = newGapSite(t), newGapSite(t)
		out = filepath.Join(t.TempDir(), "out")
		list := writeFile(t, "sites.txt", "acme\t"+a.dir+"\nbakery\t"+b.dir+"\n")
		args = []string{"scan-all", "--out=" + out, "--sites-file=" + list}
		if r := runCmd(append(args, wp)...); r.code != exitOK || r.stderr != "" {
			t.Fatalf("first run: %+v", r)
		}
		return out, args, a, b
	}
	files := func(t *testing.T, out string) string {
		t.Helper()
		entries, err := os.ReadDir(out)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, de := range entries {
			names = append(names, de.Name())
		}
		return strings.Join(names, " ")
	}
	lose := func(s gapSite) { s.must(os.RemoveAll(s.path("wp-includes"))) }

	t.Run("a site fails", func(t *testing.T) {
		out, args, a, _ := setup(t)
		lose(a)
		for range 2 { // the second time there is nothing to rename
			r := runCmd(append(args, wp)...)
			if r.code != exitFatal || files(t, out) != "acme.json.old bakery.json" {
				t.Errorf("exit %d, files %s", r.code, files(t, out))
			}
			if want := strings.Contains(files(t, out), "acme.json.old"); !want {
				t.Error("the earlier inventory is gone")
			}
		}
		// The views say nothing about the site any more, and the folder does not
		// pass as the whole fleet.
		if r := runCmd("fleet", "summary", out, "--format=csv"); strings.Contains(r.stdout, "acme") {
			t.Errorf("summary: %s", r.stdout)
		}
	})
	t.Run("message", func(t *testing.T) {
		_, args, a, _ := setup(t)
		lose(a)
		if r := runCmd(append(args, wp)...); strings.Count(r.stderr, said) != 1 || !strings.Contains(r.stderr, said+"acme.json\n") {
			t.Errorf("stderr %q", r.stderr)
		}
	})
	t.Run("every site fails", func(t *testing.T) {
		out, args, a, b := setup(t)
		lose(a)
		lose(b)
		r := runCmd(append(args, wp)...)
		if r.code != exitFatal || !strings.Contains(r.stderr, said+"acme.json, bakery.json\n") {
			t.Errorf("%+v", r)
		}
		if r := runCmd("fleet", "findings", out, "--fail-on=low"); r.code != exitFatal || !strings.Contains(r.stderr, "acme.json.old (from an earlier scan)") {
			t.Errorf("findings: %+v", r)
		}
	})
	t.Run("the dataset stops the run", func(t *testing.T) {
		out, args, _, _ := setup(t)
		bad := writeFile(t, "bad.json", "{")
		r := runCmd(append(args, "--advisories="+bad)...)
		if r.code != exitUsage || files(t, out) != "acme.json.old bakery.json.old" || !strings.Contains(r.stderr, said+"acme.json, bakery.json\n") {
			t.Errorf("exit %d, files %s, stderr %q", r.code, files(t, out), r.stderr)
		}
	})
	t.Run("stdout fails", func(t *testing.T) {
		out, args, _, _ := setup(t)
		var errb bytes.Buffer
		e := env{stdout: failWriter{}, stderr: &errb, getenv: func(string) string { return "" }, now: func() time.Time { return bedrockNow }}
		if code := run(append(args, wp), e); code != exitFatal || files(t, out) != "acme.json bakery.json.old" || !strings.Contains(errb.String(), said+"bakery.json\n") {
			t.Errorf("exit %d, files %s, stderr %q", code, files(t, out), errb.String())
		}
	})
	t.Run("nothing is renamed", func(t *testing.T) {
		out, args, a, _ := setup(t)
		lose(a)
		for _, more := range [][]string{{wp, "--dry-run"}, {"--no-such-flag"}, {wp, "--accepted=" + writeFile(t, "acc.json", "{")}} {
			if r := runCmd(append(args[:len(args):len(args)], more...)...); files(t, out) != "acme.json bakery.json" || strings.Contains(r.stderr, "earlier inventories") {
				t.Errorf("%v: exit %d, files %s", more[len(more)-1], r.code, files(t, out))
			}
		}
	})
	t.Run("links", func(t *testing.T) {
		out, args, a, b := setup(t)
		lose(a)
		lose(b)
		victim := writeFile(t, "victim", "keep")
		a.must(os.Symlink(victim, filepath.Join(out, "acme.json.old")))
		a.must(os.Remove(filepath.Join(out, "bakery.json")))
		a.must(os.Symlink(victim, filepath.Join(out, "bakery.json")))
		r := runCmd(append(args, wp)...)
		const want = "fleetrune: warning: not scanned or not written now, and what is there from an earlier run could not be renamed: acme.json, bakery.json. Delete it: the fleet views can take it for a new inventory\n"
		if r.code != exitFatal || files(t, out) != "acme.json acme.json.old bakery.json" || !strings.Contains(r.stderr, want) {
			t.Errorf("exit %d, files %s, stderr %q", r.code, files(t, out), r.stderr)
		}
		if got, err := os.ReadFile(victim); err != nil || string(got) != "keep" {
			t.Errorf("the target of the link changed: %q", got)
		}
	})
}

// TestScanAllNamesEveryMissingFolder: mkdir -m sets the mode only of the folders
// it is given, so the suggested command names each one that is missing.
func TestScanAllNamesEveryMissingFolder(t *testing.T) {
	scanSupported(t)
	shop, err := filepath.Abs(sites + "/standard")
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	if err := os.Mkdir("there", 0o700); err != nil {
		t.Fatal(err)
	}
	for out, want := range map[string]string{
		"there/a/b/day": "mkdir -p -m 700 there/a there/a/b\n",
		"a/day":         "mkdir -p -m 700 a\n",
		"a b/c/day":     "mkdir -p -m 700 FOLDER FOLDER/SUBFOLDER\n",
	} {
		if r := runCmd("scan-all", shop, "--out="+out); r.code != exitUsage || !strings.Contains(r.stderr, want) {
			t.Errorf("%s: %+v, want %q", out, r, want)
		}
	}
}

func TestScanAllDryRunTable(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	list := tempFile(t, "sites", "rose\tmissing\t--client=florist --copy-failed\nshop\t/private/hidden/custom\t--core-dir=wp --content-dir=content --wp-cli=state.json\n")
	r := runCmd("scan-all", "--dry-run", "--sites-file="+list, "--out="+out)
	if r.code != 0 || strings.Contains(r.stdout, "hidden") || strings.Count(r.stdout, "\n") > 8 {
		t.Fatal(r)
	}
	for _, want := range []string{"Label Client ID Directory Options", "rose florist missing --copy-failed", "shop - custom --core-dir=wp --content-dir=content --wp-cli=state.json", "not scanned", "shop.json"} {
		if !strings.Contains(strings.Join(strings.Fields(r.stdout), " "), want) {
			t.Errorf("no %s: %s", want, r.stdout)
		}
	}
	if r := runCmd("scan-all", "--verbose", "--sites-file="+list, "--out="+out); r.code != exitUsage {
		t.Error(r)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}
