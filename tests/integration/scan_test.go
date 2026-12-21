package integration

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

var formats = []string{"text", "json", "markdown"}

type expected struct {
	Options struct {
		CoreDir    string `json:"core_dir"`
		ContentDir string `json:"content_dir"`
	} `json:"options"`
	WordPress     any   `json:"wordpress"`
	Plugins       any   `json:"plugins"`
	Themes        any   `json:"themes"`
	Checks        []any `json:"checks"`
	Composer      any   `json:"composer"`
	ComposerCheck any   `json:"composer_check"`
}

func loadExpected(t *testing.T, name string) expected {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(sitesDir, "expected", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var e expected
	if err := json.Unmarshal(b, &e); err != nil {
		t.Fatal(err)
	}
	return e
}

// compareFixture scans a fixture with and without --include-composer and
// compares the result with testdata/sites/expected/NAME.json.
func compareFixture(t *testing.T, name string, wantCode int) {
	t.Helper()
	exp := loadExpected(t, name)
	args := []string{site(name), "--format=json"}
	if exp.Options.CoreDir != "" {
		args = append(args, "--core-dir="+exp.Options.CoreDir)
	}
	if exp.Options.ContentDir != "" {
		args = append(args, "--content-dir="+exp.Options.ContentDir)
	}
	for _, composer := range []bool{false, true} {
		a := args
		if composer {
			a = append(append([]string{}, args...), "--include-composer")
		}
		r := scan(t, a...)
		inv := decodeOne(t, r.stdout)
		code := wantCode
		if composer && exp.ComposerCheck != nil {
			if st := exp.ComposerCheck.(map[string]any)["status"]; st == "failed" || st == "partial" {
				code = 1
			}
		}
		if r.code != code {
			t.Errorf("%s composer=%v: exit %d, want %d; stderr %q", name, composer, r.code, code, r.stderr)
		}
		for _, f := range []struct {
			key  string
			want any
		}{{"wordpress", exp.WordPress}, {"plugins", exp.Plugins}, {"themes", exp.Themes}} {
			if got := inv[f.key]; !reflect.DeepEqual(jsonRoundTrip(got), jsonRoundTrip(f.want)) {
				t.Errorf("%s: %s differs from expected\n got: %s\nwant: %s", name, f.key, mustJSON(got), mustJSON(f.want))
			}
		}
		checks := inv["checks"].([]any)
		if len(checks) != 5 {
			t.Fatalf("%s: %d checks", name, len(checks))
		}
		if !reflect.DeepEqual(jsonRoundTrip(checks[:3]), jsonRoundTrip(exp.Checks)) {
			t.Errorf("%s: checks %s, want %s", name, mustJSON(checks[:3]), mustJSON(exp.Checks))
		}
		if composer {
			if !reflect.DeepEqual(jsonRoundTrip(inv["composer"]), jsonRoundTrip(exp.Composer)) {
				t.Errorf("%s: composer %s, want %s", name, mustJSON(inv["composer"]), mustJSON(exp.Composer))
			}
			if !reflect.DeepEqual(jsonRoundTrip(checks[3]), jsonRoundTrip(exp.ComposerCheck)) {
				t.Errorf("%s: composer check %s, want %s", name, mustJSON(checks[3]), mustJSON(exp.ComposerCheck))
			}
		} else {
			if inv["composer"] != nil {
				t.Errorf("%s: composer listed without --include-composer", name)
			}
			if st, rs := check(inv, "composer"); st != "skipped" || rs != "not_enabled" {
				t.Errorf("%s: composer check %s/%s", name, st, rs)
			}
		}
		if st, rs := check(inv, "advisories"); st != "skipped" || rs != "no_dataset" || inv["advisories"] != nil || inv["findings"] != nil {
			t.Errorf("%s: advisories %s/%s without a dataset", name, st, rs)
		}
	}
	// The text and markdown reports render the same scan without error.
	for _, f := range []string{"text", "markdown"} {
		r := scan(t, append(append([]string{}, args...), "--format="+f)...)
		if r.code != wantCode || r.stdout == "" {
			t.Errorf("%s %s: exit %d, %d bytes", name, f, r.code, len(r.stdout))
		}
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// A-01: standard layout.
func TestA01StandardFixture(t *testing.T) {
	needScan(t)
	compareFixture(t, "standard", 0)
	r := scan(t, site("standard"))
	for _, want := range []string{"WordPress 6.7.1 · standard layout", "PLUGINS (9)", "THEMES (3)", "akismet", "twentytwentyfive"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("text report lacks %q", want)
		}
	}
}

// A-02: Bedrock, WordPress in a subdirectory, ambiguous and non-WordPress
// directories.
func TestA02LayoutDetection(t *testing.T) {
	needScan(t)
	compareFixture(t, "bedrock", 0)
	compareFixture(t, "subdir", 0)

	r := scan(t, site("ambiguous"))
	if r.code != 3 || r.stdout != "" {
		t.Errorf("ambiguous: exit %d", r.code)
	}
	for _, want := range []string{"two WordPress installations", "web/wp", "--core-dir=.", "--core-dir=web/wp --content-dir=web/app"} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("ambiguous: stderr lacks %q:\n%s", want, r.stderr)
		}
	}
	for core, version := range map[string]string{".": "6.7.1", "web/wp": "6.4.3"} {
		r := scan(t, site("ambiguous"), "--core-dir="+core, "--format=json")
		inv := decodeOne(t, r.stdout)
		wp := inv["wordpress"].(map[string]any)
		if r.code != 0 || wp["version"] != version || wp["layout"] != "custom" {
			t.Errorf("ambiguous --core-dir=%s: exit %d, %v", core, r.code, wp)
		}
	}
	r = scan(t, site("not-wordpress"))
	if r.code != 3 || r.stdout != "" || !strings.Contains(r.stderr, "wp-includes/version.php") || !strings.Contains(r.stderr, "--core-dir") {
		t.Errorf("not-wordpress: exit %d stderr %q", r.code, r.stderr)
	}
}

// A-03: plugin variants: single file, several entry files in one
// directory, must-use plugins with and without a header, Update URI.
func TestA03PluginVariants(t *testing.T) {
	needScan(t)
	inv := decodeOne(t, scan(t, site("standard"), "--format=json").stdout)
	got := map[string]map[string]any{}
	for _, p := range inv["plugins"].([]any) {
		m := p.(map[string]any)
		got[m["entry_id"].(string)] = m
	}
	cases := []struct {
		entry, slug, kind, origin string
		version                   any
	}{
		{"hello.php", "hello", "standard", "unknown", "1.7.2"},
		{"agency-tools/agency-tools.php", "agency-tools", "standard", "unknown", "2.0.0"},
		{"agency-tools/agency-tools-cli.php", "agency-tools", "standard", "unknown", "2.0.0"},
		{"acme-premium/acme-premium.php", "acme-premium", "standard", "custom_update_source", "3.1.0"},
		{"contact-form-7/wp-contact-form-7.php", "contact-form-7", "standard", "unknown", "6.0.1"},
		{"agency-loader.php", "agency-loader", "must_use", "unknown", "1.0.0"},
		{"cache-control.php", "cache-control", "must_use", "unknown", nil},
	}
	for _, c := range cases {
		p := got[c.entry]
		if p == nil {
			t.Errorf("%s not reported", c.entry)
			continue
		}
		if p["slug"] != c.slug || p["kind"] != c.kind || p["origin_hint"] != c.origin || p["version"] != c.version || p["active"] != nil {
			t.Errorf("%s: %v", c.entry, p)
		}
	}
	for entry := range got {
		if strings.Contains(entry, "class-wc-deep") || strings.Contains(entry, "uninstall") || entry == "index.php" {
			t.Errorf("not a plugin, but reported: %s", entry)
		}
	}
	text := scan(t, site("standard")).stdout
	for _, want := range []string{"agency-tools/agency-tools-cli.php", "custom update source", "must-use"} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q", want)
		}
	}
	if strings.Contains(scan(t, site("standard"), "--format=json").stdout, "license=") {
		t.Error("Update URI value exported")
	}
}

// A-04: hostile metadata never breaks the scan or the terminal.
func TestA04HostileFixture(t *testing.T) {
	needScan(t)
	compareFixture(t, "hostile", 1)
	raw := []string{"$(id)", "../../../etc/passwd", "touch pwned", "EXECUTED", canary, "\x07", "\x1b", "\u202e", "javascript:"}
	for _, f := range formats {
		for _, extra := range [][]string{nil, {"--advisories=" + sampleDS}} {
			r := scan(t, append([]string{site("hostile"), "--format=" + f}, extra...)...)
			if r.code != 1 {
				t.Errorf("%s: exit %d", f, r.code)
			}
			for _, s := range raw {
				if strings.Contains(r.out(), s) {
					t.Errorf("%s: output contains %q", f, s)
				}
			}
			if c, ok := noControl(r.out()); !ok {
				t.Errorf("%s: output contains control character %U", f, c)
			}
			if f == "json" {
				decodeOne(t, r.stdout)
				p := filepath.Join(t.TempDir(), "hostile.json")
				os.WriteFile(p, []byte(r.stdout), 0o644)
				if v := fleetrune(t, "validate", p); v.code != 0 {
					t.Errorf("hostile JSON does not validate: %s", v.stderr)
				}
			}
		}
	}
}

// A-05: composer.lock is not read unless asked for.
func TestA05ComposerOptIn(t *testing.T) {
	needScan(t)
	dir := copySite(t, "bedrock")
	lock := filepath.Join(dir, "composer.lock")
	writeFile(t, lock, `{"packages": [ this is not JSON `+canary)
	r := scan(t, dir, "--format=json")
	if r.code != 0 || decodeOne(t, r.stdout)["composer"] != nil {
		t.Errorf("malformed lock without --include-composer: exit %d", r.code)
	}
	r = scan(t, dir, "--format=json", "--include-composer")
	inv := decodeOne(t, r.stdout)
	if st, rs := check(inv, "composer"); r.code != 1 || st != "failed" || rs != "malformed" || strings.Contains(r.out(), canary) {
		t.Errorf("malformed lock with --include-composer: exit %d, composer %s/%s", r.code, st, rs)
	}
	if os.Geteuid() != 0 {
		os.Chmod(lock, 0)
		t.Cleanup(func() { os.Chmod(lock, 0o644) })
		if r := scan(t, dir); r.code != 0 {
			t.Errorf("unreadable lock without --include-composer: exit %d", r.code)
		}
		r := scan(t, dir, "--format=json", "--include-composer")
		if st, rs := check(decodeOne(t, r.stdout), "composer"); r.code != 1 || st != "failed" || rs != "unreadable" {
			t.Errorf("unreadable lock with --include-composer: exit %d, %s/%s", r.code, st, rs)
		}
	}
}

// A-06: the scan writes nothing, changes no metadata, and works on a
// read-only tree.
func TestA06NoWrites(t *testing.T) {
	needScan(t)
	for _, name := range []string{"standard", "bedrock", "hostile"} {
		dir := copySite(t, name)
		// Age the tree so an access that updated mtime would show.
		old := time.Now().Add(-48 * time.Hour)
		filepath.Walk(dir, func(p string, _ os.FileInfo, _ error) error { return os.Chtimes(p, old, old) })
		before := snapshot(t, dir)
		for _, f := range formats {
			scan(t, dir, "--format="+f, "--include-composer", "--advisories="+sampleDS)
			scan(t, dir, "--format="+f)
		}
		scan(t, dir, "--dry-run")
		if d := diffSnapshots(before, snapshot(t, dir)); len(d) > 0 {
			t.Errorf("%s: scanning changed %v", name, d)
		}
	}
	if os.Geteuid() == 0 {
		t.Log("read-only tree check skipped as root")
		return
	}
	dir := copySite(t, "standard")
	filepath.Walk(dir, func(p string, info os.FileInfo, _ error) error {
		if info.IsDir() {
			return os.Chmod(p, 0o555)
		}
		return os.Chmod(p, 0o444)
	})
	t.Cleanup(func() {
		filepath.Walk(dir, func(p string, info os.FileInfo, _ error) error { return os.Chmod(p, 0o755) })
	})
	before := snapshot(t, dir)
	if r := scan(t, dir, "--format=json"); r.code != 0 {
		t.Errorf("read-only tree: exit %d %s", r.code, r.stderr)
	}
	if d := diffSnapshots(before, snapshot(t, dir)); len(d) > 0 {
		t.Errorf("read-only tree changed: %v", d)
	}
}

// symbols returns the symbol table of a binary (go tool nm).
func symbols(t *testing.T, bin string) string {
	t.Helper()
	out, err := exec.Command(goBin, "tool", "nm", bin).Output()
	if err != nil {
		t.Fatalf("go tool nm: %v", err)
	}
	return string(out)
}

func countSymbols(nm, prefix string) int {
	n := 0
	for _, l := range strings.Split(nm, "\n") {
		if f := strings.Fields(l); len(f) >= 3 && strings.HasPrefix(f[len(f)-1], prefix) {
			n++
		}
	}
	return n
}

// A-07: hostile PHP is never executed, and the scanner binary contains no
// network or subprocess code.
func TestA07NoExecution(t *testing.T) {
	needScan(t)
	marker := filepath.Join(os.TempDir(), "fleetrune-fixture-executed")
	fixed := "/tmp/fleetrune-fixture-executed"
	before := map[string]os.FileInfo{}
	for _, m := range []string{marker, fixed} {
		if fi, err := os.Stat(m); err == nil {
			before[m] = fi
		}
	}
	dir := copySite(t, "hostile")
	snap := snapshot(t, dir)
	for _, f := range formats {
		scan(t, dir, "--format="+f, "--include-composer")
	}
	for _, m := range []string{marker, fixed} {
		fi, err := os.Stat(m)
		if err == nil && (before[m] == nil || !fi.ModTime().Equal(before[m].ModTime())) {
			t.Errorf("marker %s was created or touched: hostile PHP ran", m)
		}
	}
	if d := diffSnapshots(snap, snapshot(t, dir)); len(d) > 0 {
		t.Errorf("hostile tree changed (EXECUTED marker?): %v", d)
	}

	nm := symbols(t, scanBin)
	for _, prefix := range []string{"net/http.", "net.", "os/exec.", "crypto/tls.", "github.com/fleetrune/fleetrune/internal/feed."} {
		if n := countSymbols(nm, prefix); n != 0 {
			t.Errorf("fleetrune contains %d %s symbols", n, prefix)
		}
	}
	for _, f := range []string{"cmd/fleetrune/imports_test.go", "internal/advisory/imports_test.go"} {
		if _, err := os.Stat(filepath.Join(repoRoot, f)); err != nil {
			t.Errorf("import guard test %s is missing", f)
		}
	}
}

// A-08: symlinks, FIFOs and path overrides cannot move reads outside the
// site, and unsafe roots are refused.
func TestA08Confinement(t *testing.T) {
	needScan(t)
	tmp := t.TempDir()
	outside := filepath.Join(tmp, "outside")
	writeFile(t, filepath.Join(outside, "canary-plugin", "canary.php"), "<?php\n/*\nPlugin Name: Canary\nVersion: 9.9.9\n*/\n// "+canary+"\n")
	writeFile(t, filepath.Join(outside, "version.php"), "<?php\n$wp_version = '9.9.9';\n// "+canary+"\n")

	t.Run("symlinked plugin directory", func(t *testing.T) {
		dir := copySite(t, "standard")
		if err := os.Symlink(filepath.Join(outside, "canary-plugin"), filepath.Join(dir, "wp-content", "plugins", "canary-link")); err != nil {
			t.Skip("symlinks unavailable")
		}
		r := scan(t, dir, "--format=json")
		inv := decodeOne(t, r.stdout)
		if st, rs := check(inv, "plugins"); r.code != 1 || st != "partial" || rs != "symlink_skipped" {
			t.Errorf("exit %d, plugins %s/%s", r.code, st, rs)
		}
		if strings.Contains(r.out(), "9.9.9") || strings.Contains(r.out(), "canary-link") || strings.Contains(r.out(), canary) {
			t.Error("symlinked plugin reported")
		}
	})
	t.Run("symlinked version.php", func(t *testing.T) {
		dir := copySite(t, "standard")
		vp := filepath.Join(dir, "wp-includes", "version.php")
		os.Remove(vp)
		if err := os.Symlink(filepath.Join(outside, "version.php"), vp); err != nil {
			t.Skip("symlinks unavailable")
		}
		r := scan(t, dir, "--format=json")
		if r.code == 0 || strings.Contains(r.out(), "9.9.9") || strings.Contains(r.out(), canary) {
			t.Errorf("exit %d; target of a symlinked version.php was used", r.code)
		}
	})
	t.Run("FIFOs", func(t *testing.T) {
		dir := copySite(t, "standard")
		mkfifo(t, filepath.Join(dir, "wp-content", "plugins", "fifo.php"))
		mkfifo(t, filepath.Join(dir, "wp-content", "plugins", "akismet", "fifo.php"))
		os.MkdirAll(filepath.Join(dir, "wp-content", "themes", "fifo-theme"), 0o755)
		mkfifo(t, filepath.Join(dir, "wp-content", "themes", "fifo-theme", "style.css"))
		r := runBin(t, scanBin, runOpts{timeout: 20 * time.Second}, "scan", dir, "--format=json")
		if r.code != 1 {
			t.Errorf("exit %d", r.code)
		}
		decodeOne(t, r.stdout)
	})
	t.Run("overrides", func(t *testing.T) {
		for _, a := range []string{"--core-dir=../x", "--core-dir=/etc", "--content-dir=" + outside, "--content-dir=wp-content/../../x", `--content-dir=a\b`} {
			r := scan(t, site("standard"), a)
			if r.code != 2 || r.stdout != "" || strings.Contains(r.stderr, outside) {
				t.Errorf("%s: exit %d stderr %q", a, r.code, r.stderr)
			}
		}
	})
	t.Run("root is a symlink", func(t *testing.T) {
		dir := copySite(t, "standard")
		link := filepath.Join(tmp, "site-link")
		if err := os.Symlink(dir, link); err != nil {
			t.Skip("symlinks unavailable")
		}
		if r := scan(t, link, "--format=json"); r.code != 0 {
			t.Errorf("exit %d %s", r.code, r.stderr)
		}
	})
	t.Run("unsafe roots", func(t *testing.T) {
		roots := []string{"/"}
		if h, err := os.UserHomeDir(); err == nil && h != "" && h != "/" {
			roots = append(roots, h)
		}
		for _, root := range roots {
			r := runBin(t, scanBin, runOpts{timeout: 10 * time.Second}, "scan", root, "--format=json")
			if r.code != 4 || r.stdout != "" || (root != "/" && strings.Contains(r.stderr, root)) {
				t.Errorf("%s: exit %d stderr %q", root, r.code, r.stderr)
			}
		}
	})
}

// A-09: secrets in files the scanner must not open never reach any output,
// and such files are not opened (a FIFO in their place would block).
func TestA09NoSecretLeak(t *testing.T) {
	needScan(t)
	cases := [][]string{
		{site("standard")}, {site("bedrock")}, {site("hostile")},
		{site("subdir"), "--core-dir=wp", "--content-dir=content"},
		{site("ambiguous"), "--core-dir=."}, {site("ambiguous")}, {site("not-wordpress")},
	}
	for _, c := range cases {
		for _, f := range formats {
			for _, extra := range [][]string{nil, {"--include-composer"}, {"--include-composer", "--advisories=" + sampleDS}} {
				args := append(append(append([]string{}, c...), "--format="+f), extra...)
				r := scan(t, args...)
				if strings.Contains(r.out(), "FLEETRUNE_CANARY") {
					t.Errorf("%q: canary in output", args)
				}
			}
		}
	}
	dir := copySite(t, "standard")
	for _, n := range []string{"wp-config.php", ".env", filepath.Join("wp-content", "debug.log")} {
		os.Remove(filepath.Join(dir, n))
		mkfifo(t, filepath.Join(dir, n))
	}
	for _, f := range formats {
		r := runBin(t, scanBin, runOpts{timeout: 20 * time.Second}, "scan", dir, "--format="+f)
		if r.code != 0 {
			t.Errorf("%s with FIFO wp-config.php: exit %d %s", f, r.code, r.stderr)
		}
	}
}

// A-10: resource limits.
func TestA10Limits(t *testing.T) {
	needScan(t)
	t.Run("12000 plugin directories", func(t *testing.T) {
		dir := copySite(t, "standard")
		plugins := filepath.Join(dir, "wp-content", "plugins")
		for i := 0; i < 12000; i++ {
			if err := os.Mkdir(filepath.Join(plugins, fmt.Sprintf("p%05d", i)), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		// The work is bounded by the program's own limits: it must stop at the
		// entry limit, and not because it ran into its 30 s deadline, which
		// gives another reason. hangGuard is above that deadline, so the
		// program gets to say which limit it was.
		r := runBin(t, scanBin, runOpts{timeout: hangGuard}, "scan", dir, "--format=json")
		inv := decodeOne(t, r.stdout)
		if st, rs := check(inv, "plugins"); r.code != 1 || st != "partial" || rs != "limit_reached" {
			t.Errorf("exit %d, plugins %s/%s", r.code, st, rs)
		}
		if strings.Contains(r.out(), "deadline") {
			t.Errorf("hit the scan deadline: %s", r.stderr)
		}
		t.Logf("12,000 plugin directories: %s", r.elapsed.Round(time.Millisecond))
	})
	// Only the header may be read. The file is sparse and takes no disk
	// space, but no machine reads 4 TiB within the 30 s scan deadline, so a
	// scanner that read it all would report deadline_exceeded.
	t.Run("4 TiB plugin file", func(t *testing.T) {
		dir := copySite(t, "standard")
		p := filepath.Join(dir, "wp-content", "plugins", "big", "big.php")
		writeFile(t, p, "<?php\n/*\nPlugin Name: Big\nVersion: 1.2.3\n*/\n")
		if err := os.Truncate(p, 4<<40); err != nil {
			t.Fatal(err)
		}
		r := runBin(t, scanBin, runOpts{timeout: hangGuard}, "scan", dir, "--format=json")
		if r.code != 0 || !strings.Contains(r.stdout, `"entry_id": "big/big.php"`) && !strings.Contains(r.stdout, `"entry_id":"big/big.php"`) {
			t.Errorf("exit %d; big plugin not listed", r.code)
		}
		if strings.Contains(r.out(), "deadline") {
			t.Errorf("hit the scan deadline: %s", r.stderr)
		}
		t.Logf("4 TiB plugin file: %s", r.elapsed.Round(time.Millisecond))
	})
	t.Run("oversized composer.lock", func(t *testing.T) {
		dir := copySite(t, "bedrock")
		if err := os.Truncate(filepath.Join(dir, "composer.lock"), 16<<20+1); err != nil {
			t.Fatal(err)
		}
		r := scan(t, dir, "--format=json", "--include-composer")
		if st, rs := check(decodeOne(t, r.stdout), "composer"); r.code != 1 || st != "failed" || rs != "limit_reached" {
			t.Errorf("exit %d, composer %s/%s", r.code, st, rs)
		}
	})
}

// A-11: the JSON contract.
func TestA11JSONOutput(t *testing.T) {
	needScan(t)
	plain := decodeOne(t, scan(t, site("standard"), "--format=json").stdout)
	if plain["schema_version"] != "1.0" {
		t.Errorf("plain scan: %v", plain["schema_version"])
	}
	r1 := scan(t, site("standard"), "--format=json", "--label=Acme Ltd", "--advisories="+sampleDS)
	later := testNow.Add(time.Second).Format(time.RFC3339)
	t.Setenv("FLEETRUNE_TEST_NOW", later)
	r2 := scan(t, site("standard"), "--format=json", "--label=Acme Ltd", "--advisories="+sampleDS)
	a, b := decodeOne(t, r1.stdout), decodeOne(t, r2.stdout)
	if a["collected_at"] != testNow.Format(time.RFC3339) || b["collected_at"] != later {
		t.Errorf("collected_at a second apart: %v, %v", a["collected_at"], b["collected_at"])
	}
	delete(a, "collected_at")
	delete(b, "collected_at")
	if !reflect.DeepEqual(a, b) {
		t.Error("two scans differ in more than collected_at")
	}
	strip := func(s string) string {
		var out []string
		for _, l := range strings.Split(s, "\n") {
			if !strings.Contains(l, `"collected_at"`) {
				out = append(out, l)
			}
		}
		return strings.Join(out, "\n")
	}
	if strip(r1.stdout) != strip(r2.stdout) {
		t.Error("JSON bytes differ beyond collected_at: ordering is not stable")
	}
	if a["label"] != "Acme Ltd" || a["scanner_version"] != "999.0.0-test" || a["schema_version"] != "1.2" || !strings.Contains(r1.stdout, `"details": [`) {
		t.Errorf("label/version: %v %v %v", a["label"], a["scanner_version"], a["schema_version"])
	}
	p := filepath.Join(t.TempDir(), "inv.json")
	os.WriteFile(p, []byte(r1.stdout), 0o644)
	if v := fleetrune(t, "validate", p); v.code != 0 || !strings.Contains(v.stdout, "valid FleetRune inventory") {
		t.Errorf("validate: %d %q %q", v.code, v.stdout, v.stderr)
	}
	// stderr carries only fixed warnings, no paths or control characters.
	if r1.code != 1 || !strings.Contains(r1.stderr, "warning: Acme Ltd: advisories check is partial (undetermined)") {
		t.Errorf("exit %d stderr %q", r1.code, r1.stderr)
	}
	r := scan(t, site("standard"), "--format=json")
	if r.code != 0 || r.stderr != "" {
		t.Errorf("complete scan: exit %d stderr %q", r.code, r.stderr)
	}
	r = scan(t, site("hostile"), "--format=json")
	if c, ok := noControl(r.stderr); !ok || strings.Contains(r.stderr, sitesDir) {
		t.Errorf("hostile stderr unsafe (%U): %q", c, r.stderr)
	}
}

// A-12: an empty environment (env -i: no HOME, PATH, TERM or locale).
func TestA12EmptyEnvironment(t *testing.T) {
	needScan(t)
	empty := []string{}
	for _, f := range formats {
		r := runBin(t, scanBin, runOpts{env: empty}, "scan", site("standard"), "--format="+f)
		if r.code != 0 || r.stdout == "" || r.stderr != "" {
			t.Errorf("%s: exit %d stderr %q", f, r.code, r.stderr)
		}
		if strings.ContainsRune(r.stdout, 0x1b) {
			t.Errorf("%s: colour without a terminal", f)
		}
	}
	r := runBin(t, scanBin, runOpts{env: empty}, "scan", site("standard"), "--advisories="+sampleDS, "--format=json")
	if r.code != 1 || decodeOne(t, r.stdout)["findings"] == nil {
		t.Errorf("with dataset: exit %d", r.code)
	}
	if r := runBin(t, scanBin, runOpts{env: empty}); r.code != 0 || !strings.Contains(r.stdout, "Quick start") {
		t.Errorf("overview: exit %d", r.code)
	}
	if r := runBin(t, scanBin, runOpts{env: empty}, "fleet", "summary", filepath.Join(repoRoot, "testdata", "inventories")); r.code != 0 {
		t.Errorf("fleet summary: exit %d %s", r.code, r.stderr)
	}
}

// A-15: unsupported layouts fail with exit code 3 and say what was looked for.
func TestA15UnsupportedLayouts(t *testing.T) {
	needScan(t)
	empty := t.TempDir()
	file := filepath.Join(t.TempDir(), "file")
	writeFile(t, file, "x")
	cases := []struct {
		args []string
		code int
		want string
	}{
		{[]string{site("not-wordpress")}, 3, "Looked for wp-includes/version.php in . (standard layout) and in web/wp (Bedrock)"},
		{[]string{site("not-wordpress"), "--core-dir=web/wp"}, 3, "--core-dir=web/wp has no wp-includes/version.php"},
		{[]string{site("subdir")}, 3, "--core-dir=wp --content-dir=content"},
		{[]string{empty}, 3, "no supported WordPress layout"},
		{[]string{file}, 2, "is not a directory"},
	}
	for _, c := range cases {
		for _, f := range formats {
			r := scan(t, append(append([]string{}, c.args...), "--format="+f)...)
			if r.code != c.code || r.stdout != "" || !strings.Contains(r.stderr, c.want) {
				t.Errorf("%q %s: exit %d stderr %q", c.args, f, r.code, r.stderr)
			}
		}
	}
}

func findings(t *testing.T, inv map[string]any) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	fs, _ := inv["findings"].([]any)
	for _, f := range fs {
		m := f.(map[string]any)
		key := m["component_type"].(string) + "/" + m["slug"].(string)
		if e, ok := m["entry_id"].(string); ok {
			key += "/" + e
		}
		if m["component_type"] == "core" {
			cve, _ := m["cve"].(string)
			key += "#" + cve // core can have several findings
		}
		out[key] = m
	}
	return out
}

// A-16: findings from the sample dataset against the standard fixture.
func TestA16DatasetFindings(t *testing.T) {
	needScan(t)
	r := scan(t, site("standard"), "--advisories="+sampleDS, "--format=json")
	inv := decodeOne(t, r.stdout)
	if r.code != 1 {
		t.Errorf("exit %d (partial: cache-control has no version)", r.code)
	}
	got := findings(t, inv)
	want := map[string][3]string{ // severity, CVE, confidence
		"core/wordpress#CVE-2026-90009": {"medium", "CVE-2026-90009", "slug_and_version"},
		// Patched on several branches (4.7.22, 5.8.3, 6.7.2): 6.7.1 is told 6.7.2.
		"core/wordpress#CVE-2026-90015":                         {"medium", "CVE-2026-90015", "slug_and_version"},
		"plugin/acme-premium/acme-premium/acme-premium.php":     {"critical", "", "low"},
		"plugin/agency-tools/agency-tools/agency-tools.php":     {"high", "CVE-2026-90010", "slug_and_version"},
		"plugin/agency-tools/agency-tools/agency-tools-cli.php": {"high", "CVE-2026-90010", "slug_and_version"},
		"theme/agency-base":                                     {"low", "CVE-2026-90012", "slug_and_version"},
	}
	if len(got) != len(want) {
		t.Errorf("%d findings, want %d: %v", len(got), len(want), keys(got))
	}
	for k, w := range want {
		f := got[k]
		if f == nil {
			t.Errorf("missing finding %s", k)
			continue
		}
		cve, _ := f["cve"].(string)
		if f["severity"] != w[0] || cve != w[1] || f["confidence"] != w[2] {
			t.Errorf("%s: %v", k, f)
		}
	}
	if f := got["core/wordpress#CVE-2026-90015"]; f != nil && f["fixed_version"] != "6.7.2" {
		t.Errorf("multi-branch fix: fixed_version %v, want 6.7.2 (the lowest patched version above 6.7.1)", f["fixed_version"])
	}
	if got["theme/agency-child"] != nil {
		t.Error("agency-child 1.3.0 matched an advisory that excludes 1.3.0")
	}
	adv := inv["advisories"].(map[string]any)
	und := mustJSON(adv["undetermined"])
	if !strings.Contains(und, "cache-control") || adv["records"].(float64) != 15 {
		t.Errorf("advisories: %v", adv)
	}
	if st, rs := check(inv, "advisories"); st != "partial" || rs != "undetermined" {
		t.Errorf("advisories check %s/%s", st, rs)
	}
	if r := scan(t, site("standard"), "--advisories="+sampleDS, "--fail-on=high"); r.code != 5 || !strings.Contains(r.stderr, "--fail-on=high: 2 possible known vulnerabilities") {
		t.Errorf("--fail-on=high: exit %d stderr %q", r.code, r.stderr)
	}
	// Bedrock's only finding is medium (core 6.6.2): below the threshold.
	if r := scan(t, site("bedrock"), "--advisories="+sampleDS, "--fail-on=high", "--format=json"); r.code != 0 {
		t.Errorf("bedrock (one medium finding) --fail-on=high: exit %d", r.code)
	}
	if r := scan(t, site("bedrock"), "--advisories="+sampleDS, "--fail-on=medium", "--format=json"); r.code != 5 {
		t.Errorf("bedrock --fail-on=medium: exit %d", r.code)
	}
}

func keys(m map[string]map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// rewriteDataset copies the sample dataset with its header times replaced.
func rewriteDataset(t *testing.T, dir, fetched string) string {
	t.Helper()
	b, err := os.ReadFile(sampleDS)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Replace(string(b), `"fetched_at":"2026-12-15T00:00:00Z"`, `"fetched_at":"`+fetched+`"`, 1)
	s = strings.Replace(s, `"feed_updated_at":"2026-12-14T06:00:00Z"`, `"feed_updated_at":"`+fetched+`"`, 1)
	if s == string(b) {
		t.Fatal("dataset header not found")
	}
	p := filepath.Join(dir, "advisories.json")
	writeFile(t, p, s)
	return p
}

// A-17: no dataset, stale, invalid, oversized and misplaced datasets.
func TestA17DatasetStates(t *testing.T) {
	needScan(t)
	r := scan(t, site("standard"))
	if !strings.Contains(r.stdout, "Vulnerability check not run (no advisory dataset)") {
		t.Error("text report does not say the vulnerability check did not run")
	}

	stale := rewriteDataset(t, t.TempDir(), "2020-01-01T00:00:00Z")
	r = scan(t, site("bedrock"), "--advisories="+stale, "--format=json")
	inv := decodeOne(t, r.stdout)
	if st, rs := check(inv, "advisories"); r.code != 0 || st != "stale" || rs != "stale_dataset" || inv["status"] != "complete" {
		t.Errorf("stale: exit %d, %s/%s %v", r.code, st, rs, inv["status"])
	}
	if !strings.Contains(r.stderr, "warning: the advisory dataset is older than the allowed age (fetched ") {
		t.Errorf("stale JSON scan: no stderr warning: %q", r.stderr)
	}
	r = scan(t, site("bedrock"), "--advisories="+stale)
	if !strings.Contains(r.stdout, "older than the allowed age") {
		t.Error("stale text scan: no warning in the report")
	}
	r = scan(t, site("bedrock"), "--advisories="+stale, "--max-advisory-age=3650d", "--format=json")
	if st, _ := check(decodeOne(t, r.stdout), "advisories"); st != "ok" {
		t.Errorf("--max-advisory-age=3650d: %s", st)
	}

	// A dataset dated more than 24 hours after the scan's time is stale
	// whatever --max-advisory-age says, and the warning says why.
	future := rewriteDataset(t, t.TempDir(), testNow.Add(72*time.Hour).Format(time.RFC3339))
	r = scan(t, site("bedrock"), "--advisories="+future, "--max-advisory-age=3650d", "--format=json")
	if st, rs := check(decodeOne(t, r.stdout), "advisories"); r.code != 0 || st != "stale" || rs != "stale_dataset" ||
		!strings.Contains(r.stderr, "dated more than 24 hours after this scan's time") || !strings.Contains(r.stderr, "check the clock") {
		t.Errorf("future dataset: exit %d, %s/%s, stderr %q", r.code, st, rs, r.stderr)
	}
	// Up to 24 hours ahead is clock skew: not stale, noted in the report.
	skew := rewriteDataset(t, t.TempDir(), testNow.Add(2*time.Hour).Format(time.RFC3339))
	r = scan(t, site("bedrock"), "--advisories="+skew)
	if flat := strings.Join(strings.Fields(r.stdout), " "); r.code != 0 || !strings.Contains(flat, "after this scan's time: check the clocks") || strings.Contains(r.stdout, "older than the allowed age") || strings.Contains(r.stdout, "more than 24 hours") {
		t.Errorf("2 h ahead: exit %d\n%s", r.code, r.stdout)
	}

	dir := t.TempDir()
	invalid := filepath.Join(dir, "invalid.json")
	writeFile(t, invalid, `{"format":"fleetrune-advisories","version":"1.0","source":"`+canary+"\x1b")
	big := filepath.Join(dir, "big.json")
	writeFile(t, big, "{}")
	os.Truncate(big, 256<<20+1)
	inside := filepath.Join(copySite(t, "standard"), "advisories.json")
	b, _ := os.ReadFile(sampleDS)
	writeFile(t, inside, string(b))
	for _, ds := range []string{invalid, big, filepath.Join(dir, "missing.json"), dir, inside} {
		root := site("standard")
		if ds == inside {
			root = filepath.Dir(inside)
		}
		for _, f := range formats {
			r := runBin(t, scanBin, runOpts{timeout: 30 * time.Second}, "scan", root, "--advisories="+ds, "--format="+f)
			if r.code != 2 || r.stdout != "" {
				t.Errorf("%s %s: exit %d, %d bytes on stdout", filepath.Base(ds), f, r.code, len(r.stdout))
			}
			if strings.Contains(r.stderr, canary) || strings.ContainsRune(r.stderr, 0x1b) || strings.Contains(r.stderr, dir) {
				t.Errorf("%s: stderr unsafe: %q", filepath.Base(ds), r.stderr)
			}
		}
	}
}

// A-19: finding output and attribution in every format.
func TestA19FindingOutput(t *testing.T) {
	needScan(t)
	text := scan(t, site("standard"), "--advisories="+sampleDS).stdout
	for _, want := range []string{
		"critical*     acme-premium (plugin) 3.1.0 · fixed in 3.2.0",
		"Missing Authorization to Unauthenticated Settings Update",
		"                CVE-2026-90010\n                https://www.wordfence.com/threat-intel/vulnerabilities/id/00000000-0000-4000-8000-000000000010?source=api-prod\n",
		"Low confidence",
		"Could not be checked: cache-control (must-use plugin)",
		"Advisory data: wordfence, 15 records",
		"Attribution required by the advisory data source: Vulnerability data: Wordfence Intelligence",
		"MITRE",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q", want)
		}
	}
	md := scan(t, site("standard"), "--advisories="+sampleDS, "--format=markdown").stdout
	for _, want := range []string{"### Possible known vulnerabilities", "[CVE-2026-90010](<https://www.wordfence.com/", "Attribution required by the advisory data source: Vulnerability data: Wordfence Intelligence"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q", want)
		}
	}
	inv := decodeOne(t, scan(t, site("standard"), "--advisories="+sampleDS, "--format=json").stdout)
	attr, _ := inv["advisories"].(map[string]any)["attribution"].(string)
	if !strings.HasPrefix(attr, "Vulnerability data: Wordfence Intelligence") || !strings.Contains(attr, "MITRE") {
		t.Errorf("JSON attribution %q", attr)
	}
}

// A-18: the scanner and the fetcher are separate programs.
func TestA18FetcherSeparation(t *testing.T) {
	nm := symbols(t, fetchBin)
	if countSymbols(nm, "net/http.") == 0 || countSymbols(nm, "github.com/fleetrune/fleetrune/internal/feed.") == 0 {
		t.Fatal("fetcher has no net/http or feed symbols; the symbol check would prove nothing")
	}
	scanNM := symbols(t, scanBin)
	if countSymbols(scanNM, "github.com/fleetrune/fleetrune/internal/feed.") != 0 || countSymbols(scanNM, "net/http.") != 0 {
		t.Error("scanner contains fetcher code")
	}
	if countSymbols(scanNM, "github.com/fleetrune/fleetrune/internal/scanner.") == 0 {
		t.Error("scanner symbols not found; the check would prove nothing")
	}
	env := append(cleanEnv(), "WORDFENCE_API_KEY=not-a-key")
	for _, args := range [][]string{
		{"fetch", "--source=wordfence", "--out=x.json", "extra"},
		{"convert", "--source=wordfence", "--in=a.json", "--out=b.json", "extra"},
	} {
		r := runBin(t, fetchBin, runOpts{env: env, dir: t.TempDir(), timeout: 10 * time.Second}, args...)
		if r.code != 2 || !strings.Contains(r.stderr, "takes no positional arguments") {
			t.Errorf("%q: exit %d stderr %q", args, r.code, r.stderr)
		}
	}
	// The scanner has no fetch command.
	if r := fleetrune(t, "fetch"); r.code != 2 {
		t.Errorf("fleetrune fetch: exit %d", r.code)
	}
}

// Performance: 100 plugins, 20 themes and the sample dataset.
func TestPerformance(t *testing.T) {
	needScan(t)
	dir := filepath.Join(t.TempDir(), "perf")
	writeFile(t, filepath.Join(dir, "wp-includes", "version.php"), "<?php\n$wp_version = '6.7.1';\n")
	for i := 0; i < 100; i++ {
		writeFile(t, filepath.Join(dir, "wp-content", "plugins", fmt.Sprintf("plugin-%03d", i), fmt.Sprintf("plugin-%03d.php", i)),
			fmt.Sprintf("<?php\n/*\nPlugin Name: Plugin %d\nVersion: 1.%d.0\nRequires PHP: 7.4\n*/\n", i, i))
	}
	for i := 0; i < 20; i++ {
		writeFile(t, filepath.Join(dir, "wp-content", "themes", fmt.Sprintf("theme-%02d", i), "style.css"),
			fmt.Sprintf("/*\nTheme Name: Theme %d\nVersion: 2.%d\n*/\n", i, i))
	}
	r := scan(t, dir, "--advisories="+sampleDS, "--format=json")
	inv := decodeOne(t, r.stdout)
	if r.code != 0 || len(inv["plugins"].([]any)) != 100 || len(inv["themes"].([]any)) != 20 {
		t.Fatalf("exit %d %s", r.code, r.stderr)
	}
	t.Logf("scan of 100 plugins + 20 themes with the sample dataset: %s from start to exit, %s of CPU time", r.elapsed.Round(time.Millisecond), r.cpu.Round(time.Millisecond))
	// This one needs a time limit: a scan that gets many times slower is still
	// correct and inside every limit the program reports. It is the CPU time
	// of the program, not the wall clock, so waiting for a busy machine or a
	// slow disk does not count. A scan uses about 0.01 s; 5 s leaves room for
	// a machine hundreds of times slower.
	if r.cpu > 5*time.Second {
		t.Errorf("scan used %s of CPU time, want well under 5s", r.cpu)
	}
}
