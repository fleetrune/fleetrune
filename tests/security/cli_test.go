//go:build unix

package security_test

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestGarbageArguments: malformed command lines give a usage error (exit 2)
// quickly, never echo control characters, and never echo huge arguments
// whole.
func TestGarbageArguments(t *testing.T) {
	site := copySite(t, "standard")
	huge := strings.Repeat("A", 100000)
	esc := "x\x1b]0;pwn\x07\x1b[31m\u202e\u009b"
	scanCases := [][]string{
		{}, {""}, {"nope"}, {"scan"}, {"scan", site, site}, {"scan", "--format=xml", site},
		{"scan", "--format", site}, {"scan", "--label=" + huge, site}, {"scan", huge},
		{"scan", "--" + huge, site}, {"scan", "--" + esc, site}, {"scan", esc},
		{"scan", "--label=" + esc, site}, {"scan", "--format=" + esc, site}, {"scan", "--advisories=" + esc + ".json", site},
		{"scan", "--fail-on=" + esc, site}, {"scan", "--max-advisory-age=" + esc, site}, {"scan", "--max-advisory-age=-1h", site},
		{"scan", "--max-advisory-age=999999999999h", site}, {"scan", "--core-dir=" + esc, site},
		{"fleet"}, {"fleet", esc}, {"fleet", "find", esc, site}, {"fleet", "find", "--type=" + esc, "x", site},
		{"fleet", "find", "x", "--version=" + esc, site}, {"fleet", "findings", "--min-severity=" + esc, site},
		{"validate"}, {"validate", "--" + esc, "a"}, {"schema", esc}, {"help", esc}, {esc},
		{"scan", "-format=json", "-format=text", "--", site, "extra"},
	}
	fetchCases := [][]string{
		{}, {"nope"}, {"fetch"}, {"fetch", "--source=" + esc, "--out=x"}, {"fetch", "--source=wordfence"},
		{"convert", "--in=" + esc, "--out=" + esc, "--source=wordfence"}, {"inspect"}, {"inspect", "a", "b"},
		{"fetch", "--timeout=" + esc, "--source=wordfence", "--out=x"}, {esc}, {huge},
		{"fetch", "--timeout=-1s", "--source=wordfence", "--out=x"}, {"fetch", "--timeout=99999h", "--source=wordfence", "--out=x"},
	}
	// Documented exceptions: no arguments print the overview with exit 0
	// (bare "fleet" is a usage error); a
	// well-formed but unusable path is a run-time error (3: no WordPress
	// there; 4: a path longer than the OS accepts, reported as such).
	want := func(args []string) int {
		switch {
		case len(args) == 0:
			return 0
		case len(args) == 2 && args[0] == "scan" && args[1] == huge:
			return 4
		case len(args) == 3 && strings.HasPrefix(args[1], "--core-dir="):
			return 3
		}
		return 2
	}
	check := func(bin string, args []string) {
		r := run(t, runOpts{dir: t.TempDir(), env: []string{"WORDFENCE_API_KEY="}}, bin, args...)
		name := filepath.Base(bin) + " " + strings.ToValidUTF8(strings.Map(func(r rune) rune {
			if r < 0x20 || r >= 0x7f {
				return '?'
			}
			return r
		}, trim([]byte(strings.Join(args, " ")), 60)), "?")
		w := 2
		if bin == scanBin {
			w = want(args)
		}
		if r.timedOut || r.code != w {
			t.Errorf("%s: %s, want exit %d", name, r, w)
		}
		if w == 0 {
			return
		}
		if len(r.stdout) != 0 {
			t.Errorf("%s: usage error wrote to stdout: %q", name, trim(r.stdout, 100))
		}
		if bytes.Contains(r.stderr, []byte(huge[:2000])) {
			t.Errorf("%s: stderr echoes a 100 kB argument (%d bytes)", name, len(r.stderr))
		}
		assertTerminalSafe(t, name+" stderr", r.stderr, false)
		if bin == scanBin && len(args) == 2 && args[1] == huge && !bytes.Contains(r.stderr, []byte("longer than the operating system accepts")) {
			t.Errorf("%s: over-long path not named as such: %q", name, trim(r.stderr, 200))
		}
	}
	for _, a := range scanCases {
		check(scanBin, a)
	}
	for _, a := range fetchCases {
		check(fetchBin, a)
	}
}

// TestDoubleDash: "--" ends flag parsing, so a site directory whose name
// starts with "-" can be scanned, and a flag-like name after "--" is a path.
func TestDoubleDash(t *testing.T) {
	dir := t.TempDir()
	site := filepath.Join(dir, "-format=csv")
	copyTree(t, filepath.Join(repoRoot, "testdata", "sites", "standard"), site)
	r := run(t, runOpts{dir: dir}, scanBin, "scan", "--format=json", "--", "-format=csv")
	if r.code > 1 {
		t.Fatalf("%s", r)
	}
	parseInv(t, r.stdout)
	// Without "--" the name is a flag value and must not be treated as a path.
	r = run(t, runOpts{dir: dir}, scanBin, "scan", "-format=csv")
	if r.code != 2 {
		t.Errorf("flag-like site name without --: %s", r)
	}
}

// TestHelpAndVersion: help and version go to stdout, exit 0, and contain no
// control characters.
func TestHelpAndVersion(t *testing.T) {
	for _, a := range [][]string{{"-h"}, {"--help"}, {"help"}, {"help", "scan"}, {"scan", "-h"}, {"fleet", "-h"}, {"validate", "-h"}, {"schema", "-h"}, {"version"}, {"--version"}} {
		r := run(t, runOpts{}, scanBin, a...)
		if r.code != 0 || len(r.stdout) == 0 {
			t.Errorf("%v: %s", a, r)
		}
		assertTerminalSafe(t, strings.Join(a, " "), r.stdout, false)
	}
	for _, a := range [][]string{{"-h"}, {"--help"}, {"version"}, {"fetch", "-h"}, {"convert", "-h"}, {"inspect", "-h"}} {
		r := run(t, runOpts{env: []string{"WORDFENCE_API_KEY=" + apiKey}}, fetchBin, a...)
		if r.code != 0 || len(r.stdout) == 0 {
			t.Errorf("fetcher %v: %s", a, r)
		}
		noKey(t, "help output", string(r.stdout)+string(r.stderr))
	}
}

// shell runs a command line through /bin/sh with the binary paths exported.
func shell(t *testing.T, script string) result {
	t.Helper()
	return run(t, runOpts{env: []string{"SCAN=" + scanBin, "FETCH=" + fetchBin}}, "/bin/sh", "-c", script)
}

// TestClosedStreams: with stdout or stderr closed (>&-) a run does not
// crash or hang. Note: the Go runtime (since Go 1.22) reopens a closed
// fd 0, 1 or 2 on /dev/null at start-up, so the scanner's first open can
// never land on fd 1 and output is silently discarded with exit 0. That is
// Go's hardening, not a FleetRune defect; write-error handling is tested
// with /dev/full in TestDevFull.
func TestClosedStreams(t *testing.T) {
	site := copySite(t, "standard")
	for _, c := range []struct{ name, cmd string }{
		{"scan json", `"$SCAN" scan --format=json ` + site},
		{"scan text", `"$SCAN" scan ` + site},
		{"schema", `"$SCAN" schema inventory`},
		{"help", `"$SCAN" help`},
		{"version", `"$SCAN" version`},
		{"explain", `"$SCAN" scan --explain`},
		{"dry-run", `"$SCAN" scan --dry-run ` + site},
		{"fetcher help", `"$FETCH" --help`},
	} {
		r := shell(t, c.cmd+" >&-; echo \"exit=$?\" >&2")
		t.Logf("%s >&-: exit %s", c.name, lastExit(r.stderr))
		if r.timedOut || strings.Contains(string(r.stderr), "goroutine ") || strings.Contains(string(r.stderr), "panic") {
			t.Errorf("%s: %s", c.name, r)
		}
		r = shell(t, c.cmd+" 2>&- >/dev/null; echo \"exit=$?\"")
		if r.timedOut || strings.Contains(string(r.stdout), "panic") {
			t.Errorf("%s with stderr closed: %s", c.name, r)
		}
	}
}

func lastExit(b []byte) string {
	s := string(b)
	i := strings.LastIndex(s, "exit=")
	if i < 0 {
		return "?"
	}
	return strings.TrimSpace(s[i+5:])
}

// stdoutCommands are the commands that write a document to stdout, for the
// write-failure tests. Each needs $SCAN/$FETCH from shell().
func stdoutCommands(t *testing.T) []struct{ name, cmd string } {
	site := copySite(t, "standard")
	inv := filepath.Join(t.TempDir(), "inv")
	os.Mkdir(inv, 0o700)
	r := scan(t, site, "--format=json")
	writeFile(t, filepath.Join(inv, "a.json"), string(r.stdout))
	sample := filepath.Join(repoRoot, "testdata", "advisories", "sample-advisories.json")
	return []struct{ name, cmd string }{
		{"scan json", `"$SCAN" scan --format=json ` + site},
		{"scan text", `"$SCAN" scan ` + site},
		{"scan markdown", `"$SCAN" scan --format=markdown ` + site},
		{"schema", `"$SCAN" schema inventory`},
		{"help", `"$SCAN" help`},
		{"version", `"$SCAN" version`},
		{"explain", `"$SCAN" scan --explain`},
		{"dry-run", `"$SCAN" scan --dry-run ` + site},
		{"validate", `"$SCAN" validate ` + filepath.Join(inv, "a.json")},
		{"fleet summary", `"$SCAN" fleet summary ` + inv},
		{"fleet findings csv", `"$SCAN" fleet findings --format=csv ` + inv},
		{"scan-all", `"$SCAN" scan-all --out=` + filepath.Join(t.TempDir(), "o") + " " + site},
		{"fetcher help", `"$FETCH" --help`},
		{"fetcher version", `"$FETCH" --version`},
		{"fetcher inspect", `"$FETCH" inspect ` + sample},
	}
}

// TestDevFull (Linux): every command that writes a document to stdout
// exits 4 when the write fails with ENOSPC.
func TestDevFull(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("/dev/full is Linux-only")
	}
	for _, c := range stdoutCommands(t) {
		r := shell(t, c.cmd+" >/dev/full; echo \"exit=$?\" >&2")
		got := lastExit(r.stderr)
		if got != "4" || !strings.Contains(string(r.stderr), "could not write the output") {
			t.Errorf("%s >/dev/full: exit %s, want 4 with a message; stderr %q", c.name, got, trim(r.stderr, 300))
		}
	}
}

// TestClosedPipe (every Unix): stdout is a pipe whose reader has gone
// (fleetrune ... | head). The write error is exit code 4 with a message,
// as for any other write failure; never exit 0, never a panic, and
// not a silent SIGPIPE death.
func TestClosedPipe(t *testing.T) {
	for _, c := range stdoutCommands(t) {
		// The reader exits at once; sleep makes sure it is gone before
		// the first write.
		r := shell(t, `{ sleep 0.2; `+c.cmd+`; echo "exit=$?" >&3; } 3>&2 | true`)
		got := lastExit(r.stderr)
		if r.timedOut || strings.Contains(string(r.stderr), "panic") || strings.Contains(string(r.stderr), "goroutine ") {
			t.Errorf("%s: %s", c.name, r)
		}
		if got != "4" || !strings.Contains(string(r.stderr), "could not write the output") {
			t.Errorf("%s into a closed pipe: exit %s, want 4 with a message; stderr %q", c.name, got, trim(r.stderr, 300))
		}
	}
}

// TestSIGPIPE: piping into "head -1" ends the scanner without a panic trace.
func TestSIGPIPE(t *testing.T) {
	site := copySite(t, "standard")
	for i := 0; i < 50; i++ {
		writeFile(t, filepath.Join(site, "wp-content", "plugins", "p"+strings.Repeat("x", i%40)+string(rune('a'+i%26)), "p.php"), pluginHeader("P", "1.0"))
	}
	r := shell(t, `"$SCAN" scan --format=json `+site+` | head -c 10 >/dev/null; echo "ps=${PIPESTATUS:-}"`)
	if strings.Contains(string(r.stderr), "panic") || strings.Contains(string(r.stderr), "goroutine") {
		t.Errorf("SIGPIPE: %s", r)
	}
	r = shell(t, `"$SCAN" schema inventory | head -1 >/dev/null`)
	if strings.Contains(string(r.stderr), "panic") {
		t.Errorf("schema SIGPIPE: %s", r)
	}
}

// TestEnvironmentIgnored: environment variables that commonly change
// program behaviour do not make the scanner open more files or change the
// inventory (other than the documented NO_COLOR/TERM/COLUMNS).
func TestEnvironmentIgnored(t *testing.T) {
	site := copySite(t, "standard")
	base := scan(t, site, "--format=json")
	for _, env := range [][]string{
		{"TZ=../../../../etc/passwd"}, {"LANG=xx_XX.UTF-8", "LC_ALL=C"}, {"GODEBUG=x509ignoreCN=0"},
		{"FLEETRUNE_ADVISORIES=/etc/passwd"}, {"WP_CONTENT_DIR=/etc"}, {"COLUMNS=-1"}, {"COLUMNS=999999999999"},
		{"TERM=" + strings.Repeat("x", 10000)}, {"HTTP_PROXY=http://127.0.0.1:1", "HTTPS_PROXY=http://127.0.0.1:1"},
	} {
		r := run(t, runOpts{env: env}, scanBin, "scan", site, "--format=json")
		if r.code != base.code {
			t.Errorf("%v: exit %d, want %d", env, r.code, base.code)
		}
		a, b := parseInv(t, base.stdout), parseInv(t, r.stdout)
		if len(a.Plugins) != len(b.Plugins) || len(a.Themes) != len(b.Themes) {
			t.Errorf("%v changed the inventory", env)
		}
	}
	// Text output with a hostile COLUMNS value still renders.
	for _, cols := range []string{"0", "-5", "1", "100000000000000000000", "abc"} {
		r := run(t, runOpts{env: []string{"COLUMNS=" + cols}}, scanBin, "scan", site)
		if r.code != base.code || len(r.stdout) == 0 || len(r.stdout) > 1<<20 {
			t.Errorf("COLUMNS=%s: %s, %d bytes", cols, r, len(r.stdout))
		}
	}
}
