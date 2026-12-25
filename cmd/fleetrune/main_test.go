package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/buildinfo"
	"github.com/fleetrune/fleetrune/internal/clock/clocktest"
)

const (
	sites    = "../../testdata/sites"
	sample   = "../../testdata/advisories/sample-advisories.json"
	fleetDir = "../../testdata/inventories"
	secret   = "FLEETRUNE_CANARY_SECRET_DO_NOT_LEAK"
)

type result struct {
	code           int
	stdout, stderr string
}

// runWith runs the command in-process with a fixed clock and environment.
func runWith(vars map[string]string, tty bool, args ...string) result {
	return runAt(clocktest.Now(), vars, tty, args...)
}

func runAt(now time.Time, vars map[string]string, tty bool, args ...string) result {
	return runStdin("", now, vars, tty, args...)
}

func runStdin(stdin string, now time.Time, vars map[string]string, tty bool, args ...string) result {
	var out, errb bytes.Buffer
	e := env{
		stdin:  strings.NewReader(stdin),
		stdout: &out, stderr: &errb,
		getenv:    func(k string) string { return vars[k] },
		stdoutTTY: tty, stderrTTY: tty, attended: tty,
		now: func() time.Time { return now },
	}
	code := run(args, e)
	return result{code, out.String(), errb.String()}
}

// runAttended runs the command as somebody at a terminal does whose output goes
// into a file.
func runAttended(now time.Time, args ...string) result {
	var out, errb bytes.Buffer
	code := run(args, env{stdin: strings.NewReader(""), stdout: &out, stderr: &errb, getenv: func(string) string { return "" }, attended: true, now: func() time.Time { return now }})
	return result{code, out.String(), errb.String()}
}

func runCmd(args ...string) result { return runWith(nil, false, args...) }

func scanSupported(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("this test needs the Unix scanner or scan-all")
	}
}

func TestNoArgsOverview(t *testing.T) {
	r := runCmd()
	if r.code != 0 || r.stderr != "" {
		t.Fatalf("code %d stderr %q", r.code, r.stderr)
	}
	for _, want := range []string{"Most used:", "Quick start:", "fleetrune scan DIR", "fleetrune fleet summary"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("overview lacks %q", want)
		}
	}
	if n := strings.Count(r.stdout, "\n"); n > 25 {
		t.Errorf("overview is %d lines; keep it short", n)
	}
}

func TestParseArgsInterspersed(t *testing.T) {
	cases := []struct {
		args []string
		pos  []string
		lbl  string
		json bool
	}{
		{[]string{"site", "--format=json"}, []string{"site"}, "", true},
		{[]string{"--format", "json", "site"}, []string{"site"}, "", true},
		{[]string{"--label=A", "site", "--format=json"}, []string{"site"}, "A", true},
		{[]string{"--label", "--", "site"}, []string{"site"}, "--", false},
		{[]string{"--", "--format=json"}, []string{"--format=json"}, "", false},
		{[]string{"a", "--", "-b"}, []string{"a", "-b"}, "", false},
		{[]string{"--offline", "site", "--no-color"}, []string{"site"}, "", false},
	}
	for _, c := range cases {
		var f scanFlags
		fs := scanFlagSet(&f)
		pos, err := parseArgs(fs, c.args)
		if err != nil {
			t.Errorf("%q: %v", c.args, err)
			continue
		}
		if !reflect.DeepEqual(pos, c.pos) || f.label != c.lbl || (f.format == "json") != c.json {
			t.Errorf("%q: pos %q label %q format %q", c.args, pos, f.label, f.format)
		}
	}
}

func TestUsageErrors(t *testing.T) {
	cases := []struct {
		args []string
		want string
		help string
	}{
		{[]string{"scan"}, "scan needs the WordPress directory", "help scan"},
		{[]string{"scan", "a", "b"}, "exactly one directory, got 2", "help scan"},
		{[]string{"scan", "a", "--bogus=" + secret}, "unknown flag --bogus", "help scan"},
		{[]string{"scan", "a", "--" + secret + "=x"}, "unknown flag", "help scan"},
		{[]string{"scan", "a", "--format=yaml"}, "--format must be text, json or markdown", "help scan"},
		{[]string{"scan", "a", "--format"}, "--format needs a value", "help scan"},
		{[]string{"scan", "a", "--include-composer=" + secret}, "--include-composer=if-present", "help scan"},
		{[]string{"scan", "a", "--no-color=" + secret}, "--no-color takes no value", "help scan"},
		{[]string{"scan", "a", "--fail-on=high"}, "--fail-on needs --advisories", "help scan"},
		{[]string{"scan", "a", "--accepted=x"}, "--accepted needs --advisories", "help scan"},
		{[]string{"scan", "a", "--accepted=x", "--dry-run"}, "--accepted needs --advisories", "help scan"},
		{[]string{"scan", "a", "--accepted="}, "--accepted needs a value", "help scan"},
		{[]string{"scan", "--explain", "--accepted=x"}, "cannot be combined", "help scan"},
		{[]string{"scan-all", "a", "--out=o", "--accepted=x"}, "--accepted needs --advisories", "help scan-all"},
		{[]string{"scan-all", "a", "--out=o", "--accepted="}, "--accepted needs a value", "help scan-all"},
		{[]string{"scan", "a", "--fail-on=" + secret, "--advisories=x"}, "--fail-on must be", "help scan"},
		{[]string{"scan", "a", "--max-advisory-age=" + secret}, "--max-advisory-age must be", "help scan"},
		{[]string{"scan", "a", "--max-advisory-age=-1h"}, "--max-advisory-age must be", "help scan"},
		{[]string{"scan", "a", "--label="}, "--label needs a value", "help scan"},
		{[]string{"scan", "--explain", "a"}, "--dry-run", "help scan"},
		{[]string{"scan", "--explain", "--list-checks"}, "one of --explain", "help scan"},
		{[]string{"scan", "--explain", "--format=json"}, "cannot be combined", "help scan"},
		{[]string{"scan", "a", "--core-dir=../x"}, "--core-dir must be a relative path", "help scan"},
		{[]string{"scan", "a", "--content-dir=/abs"}, "--content-dir must be a relative path", "help scan"},
		{[]string{"scan", "a", "--label=bad\x1b[31m" + secret}, "--label must be", "help scan"},
		{[]string{secret}, "unknown command", "fleetrune help'"},
		{[]string{"--" + secret}, "unknown flag", "fleetrune help'"},
		{[]string{"fleet", secret}, "unknown fleet subcommand", "help fleet"},
		{[]string{"fleet", "summary"}, "needs at least one inventory", "help fleet"},
		{[]string{"fleet", "find"}, "fleet find needs a slug", "help fleet"},
		{[]string{"fleet", "diff", "a.json"}, "exactly two inventory files or two directories", "help fleet"},
		{[]string{"fleet", "summary", fleetDir, "--format=xml"}, "--format must be text, markdown, csv or json", "help fleet"},
		{[]string{"fleet", "findings", fleetDir, "--min-severity=" + secret}, "--min-severity must be", "help fleet"},
		{[]string{"fleet", "find", "woo*", fleetDir, "--type=" + secret}, "fleet find:", "help fleet"},
		{[]string{"fleet", "find", "woo*", fleetDir, "--version=>=1.0", "--version=" + secret}, "join the comparisons with a comma", "help fleet"},
		{[]string{"fleet", "find", "woo*", "--version", "8.2", fleetDir, "--version=8.2"}, "join the comparisons with a comma", "help fleet"},
		{[]string{"validate"}, "at least one inventory file or directory", "help validate"},
		{[]string{"schema", secret}, "unknown schema", "help schema"},
		{[]string{"help", secret}, "no help for", "fleetrune help'"},
		{[]string{"version", "x"}, "takes no arguments", "fleetrune help'"},
	}
	for _, c := range cases {
		r := runCmd(c.args...)
		name := strings.Join(c.args, " ")
		if r.code != exitUsage {
			t.Errorf("%s: exit %d, want 2 (stderr %q)", name, r.code, r.stderr)
		}
		if r.stdout != "" {
			t.Errorf("%s: stdout not empty: %q", name, r.stdout)
		}
		if !strings.Contains(r.stderr, c.want) || !strings.Contains(r.stderr, c.help) {
			t.Errorf("%s: stderr %q lacks %q / %q", name, r.stderr, c.want, c.help)
		}
		// Flag values are never echoed (a pasted value can be a secret);
		// flag names and command words are, sanitized and shortened.
		if strings.Contains(name, "="+secret) || strings.Contains(name, "\x1b[31m"+secret) {
			if strings.Contains(r.stderr, secret) {
				t.Errorf("%s: stderr echoes a flag value: %q", name, r.stderr)
			}
		}
		if strings.ContainsRune(r.stderr, 0x1b) {
			t.Errorf("%s: stderr contains ESC", name)
		}
		if n := strings.Count(r.stderr, "\n"); n > 2 {
			t.Errorf("%s: usage error is %d lines; want one line plus the help pointer", name, n)
		}
	}
}

// Command names quoted back are sanitized and cut short.
func TestQuotedArgumentsAreSafe(t *testing.T) {
	r := runCmd("\x1b[2J\u202e" + strings.Repeat("x", 200))
	if r.code != exitUsage || strings.ContainsRune(r.stderr, 0x1b) || strings.ContainsRune(r.stderr, '‮') || len(r.stderr) > 200 {
		t.Fatalf("code %d stderr %q", r.code, r.stderr)
	}
	if got := flagName("--x=" + secret); got != "--x" {
		t.Errorf("flagName = %q", got)
	}
	if got := flagName("-\x1b"); got != "(unprintable flag)" {
		t.Errorf("flagName = %q", got)
	}
	if got := displayPath("/home/someone/sites/acme"); got != "acme" {
		t.Errorf("displayPath = %q", got)
	}
	if got := shellArg("/abs/path"); got != "DIR" {
		t.Errorf("shellArg = %q", got)
	}
	if got := shellArg("sites/acme.com"); got != "sites/acme.com" {
		t.Errorf("shellArg = %q", got)
	}
	if got := shellArg("a b;rm"); got != "DIR" {
		t.Errorf("shellArg = %q", got)
	}
}

func TestUseColor(t *testing.T) {
	cases := []struct {
		tty, flag bool
		vars      map[string]string
		want      bool
	}{
		{true, false, nil, true},
		{false, false, nil, false},
		{true, true, nil, false},
		{true, false, map[string]string{"NO_COLOR": "1"}, false},
		{true, false, map[string]string{"NO_COLOR": ""}, true},
		{true, false, map[string]string{"TERM": "dumb"}, false},
		{true, false, map[string]string{"TERM": "xterm-256color"}, true},
		{false, false, map[string]string{"CLICOLOR_FORCE": "1", "FORCE_COLOR": "1"}, false}, // environment only narrows
	}
	for i, c := range cases {
		if got := useColor(c.tty, c.flag, func(k string) string { return c.vars[k] }); got != c.want {
			t.Errorf("case %d: useColor = %v, want %v", i, got, c.want)
		}
	}
}

func TestTermWidth(t *testing.T) {
	for v, want := range map[string]int{"": 100, "80": 80, "40": 40, "300": 300, "39": 100, "301": 100, "abc": 100, "-5": 100, " 120 ": 120, "1e3": 100} {
		if got := termWidth(func(string) string { return v }); got != want {
			t.Errorf("COLUMNS=%q: width %d, want %d", v, got, want)
		}
	}
}

func TestParseAge(t *testing.T) {
	ok := map[string]time.Duration{"7d": 7 * 24 * time.Hour, "1d": 24 * time.Hour, "36h": 36 * time.Hour, "90m": 90 * time.Minute, "3650d": 3650 * 24 * time.Hour}
	for s, want := range ok {
		if got, err := parseAge(s); err != nil || got != want {
			t.Errorf("%q: %v %v", s, got, err)
		}
	}
	for _, s := range []string{"", "0", "0d", "0s", "d", "-1d", "1.5d", "3651d", "-1h", "1w", "88000h"} {
		if _, err := parseAge(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestExpandPaths(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"b.json", "a.json", ".hidden.json", "notes.txt", "c.JSON"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "sub.json"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub.json", "deep.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "a.json"), filepath.Join(dir, "link.json")); err != nil {
		t.Skip("symlinks unavailable")
	}
	var errb bytes.Buffer
	got, failed := expandPaths(env{stderr: &errb}, []string{dir, "explicit.json"})
	want := []string{filepath.Join(dir, "a.json"), filepath.Join(dir, "b.json"), "explicit.json"}
	if !reflect.DeepEqual(got, want) || failed != 0 {
		t.Fatalf("got %q failed %d, want %q", got, failed, want)
	}
}

// TestJSONNamesStopsAtLimit: a directory is listed in chunks and the
// listing stops once the file limit is exceeded, instead of reading every
// entry of a huge directory first.
func TestJSONNamesStopsAtLimit(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 1500; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("s%04d.json", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	names, ok := jsonNames(dir, 10)
	if !ok || len(names) <= 10 || len(names) >= 1500 {
		t.Fatalf("limit 10: got %d names (ok %v), want more than 10 and fewer than all 1500", len(names), ok)
	}
	if all, ok := jsonNames(dir, 5000); !ok || len(all) != 1500 || all[0] != "s0000.json" {
		t.Fatalf("limit 5000: got %d names, first %q", len(all), all[0])
	}
}

func TestHelpPages(t *testing.T) {
	for _, name := range []string{"scan", "scan-all", "fleet", "validate", "schema", "version", "help", "advisories", "accepted", "exit-codes", "security", "snapshots", "ci"} {
		r := runCmd("help", name)
		if r.code != 0 || len(r.stdout) < 40 || r.stderr != "" {
			t.Errorf("help %s: code %d, %d bytes, stderr %q", name, r.code, len(r.stdout), r.stderr)
		}
		for i, l := range strings.Split(r.stdout, "\n") {
			if n := len([]rune(l)); n > 100 {
				t.Errorf("help %s line %d is %d characters wide", name, i+1, n)
			}
		}
	}
	for _, args := range [][]string{{"scan", "--help"}, {"scan", "-h"}, {"scan-all", "--help"}, {"fleet", "--help"}, {"--help"}, {"validate", "--help"}, {"schema", "--help"}} {
		if r := runCmd(args...); r.code != 0 || r.stdout == "" {
			t.Errorf("%q: code %d", args, r.code)
		}
	}
	// A missing subcommand is a usage error: help on stderr, nothing on stdout.
	if r := runCmd("fleet"); r.code != exitUsage || r.stdout != "" || !strings.Contains(r.stderr, "Usage: fleetrune fleet") || !strings.Contains(r.stderr, "fleetrune: error: fleet needs a subcommand") {
		t.Errorf("fleet without subcommand: code %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
	page := runCmd("help", "exit-codes").stdout
	for _, want := range []string{"0 ", "1 ", "2 ", "3 ", "4 ", "5 ", "wins"} {
		if !strings.Contains(page, want) {
			t.Errorf("exit-codes page lacks %q", want)
		}
	}
	if !strings.Contains(runCmd("help", "snapshots").stdout, "--network=none") {
		t.Error("snapshots page lacks the Docker isolation command")
	}
	if !strings.Contains(runCmd("help", "ci").stdout, "--fail-on=high") {
		t.Error("ci page lacks --fail-on=high")
	}
}

func TestHelpOptions(t *testing.T) {
	for _, tc := range []struct{ topic, want string }{
		{"scan", "--format=md"},
		{"report", "--format=md"},
		{"rematch", "--format=md"},
		{"fleet", "--format=md"},
		{"brief", "--format=md"},
		{"brief", "--no-color"},
		{"scan", "--client=ID"},
		{"fleet", "client ID"},
		{"fleet", "display name"},
		{"report", "display name"},
		{"scan-all", "--client=ID"},
		{"fleet", "--by=client"},
		{"report", "--client=ID"},
		{"report", "--out-dir=DIR"},
		{"scan-all", "--offline"},
		{"scan-all", "--no-color"},
		{"scan-all", "1.2 needs FleetRune 0.4.0 or later"},
		{"validate", "1.3 needs FleetRune 0.5.0 or later"},
		{"validate", "1.4 needs FleetRune 0.6.0 or later"},
		{"fleet", "diff does not accept incomplete"},
		{"fleet", "--since=DIR"},
		{"brief", "below update_to"},
		{"rematch", "one status line per site"},
		{"rematch", "4 invalid inventory, a collection more than 24 hours ahead"},
		{"rematch", "rematch has no --fail-on. Use --fail-on with fleet findings"},
	} {
		if !strings.Contains(flatten(runCmd("help", tc.topic).stdout), tc.want) {
			t.Errorf("help %s lacks %q", tc.topic, tc.want)
		}
	}
}

func TestVersion(t *testing.T) {
	for _, a := range []string{"version", "--version"} {
		r := runCmd(a)
		if r.code != 0 || !strings.HasPrefix(r.stdout, "fleetrune "+buildinfo.Version+" (") || buildinfo.Version != "0.7.0-dev" {
			t.Errorf("%s: %d %q", a, r.code, r.stdout)
		}
	}
}

func TestSchemaCommand(t *testing.T) {
	for _, n := range []string{"inventory", "advisories", "accepted"} {
		r := runCmd("schema", n)
		var v map[string]any
		if r.code != 0 || json.Unmarshal([]byte(r.stdout), &v) != nil || v["$schema"] == nil {
			t.Errorf("schema %s: code %d, not a JSON schema", n, r.code)
		}
	}
}

func TestInfoPages(t *testing.T) {
	for _, flag := range []string{"--explain", "--list-checks", "--list-data-fields"} {
		r := runCmd("scan", flag)
		if r.code != 0 || len(r.stdout) < 500 {
			t.Errorf("%s: code %d, %d bytes", flag, r.code, len(r.stdout))
		}
	}
	explain := runCmd("scan", "--explain").stdout
	for _, want := range []string{"wp-config.php", "8 KiB", "active", "--network=none", "never"} {
		if !strings.Contains(explain, want) {
			t.Errorf("--explain lacks %q", want)
		}
	}
	fields := runCmd("scan", "--list-data-fields").stdout
	for _, want := range []string{"findings[].advisory_id", "plugins[].origin_hint", "checks[].reason"} {
		if !strings.Contains(fields, want) {
			t.Errorf("--list-data-fields lacks %q", want)
		}
	}
}

func TestListDataFieldsVersions(t *testing.T) {
	fields := runCmd("scan", "--list-data-fields").stdout
	_, fields, _ = strings.Cut(fields, "schema_version")
	version, _, _ := strings.Cut(fields, "scanner_version")
	for _, trigger := range []string{"--client", "--releases", "--core-checksums", "--no-composer-dev", "--include-composer=if-present", "update_advice", "rematch"} {
		if !strings.Contains(version, trigger) {
			t.Errorf("missing %s in %s", trigger, version)
		}
	}
}

func TestDryRunReadsNothing(t *testing.T) {
	r := runCmd("scan", "does-not-exist", "--dry-run", "--advisories=elsewhere.json", "--include-composer")
	if r.code != 0 {
		t.Fatalf("code %d stderr %q", r.code, r.stderr)
	}
	for _, want := range []string{"Nothing was opened or read", "not a guarantee", "wp-content/plugins/*/*.php", "web/app/themes/*/style.css", "composer.lock", "Never read"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("dry run lacks %q", want)
		}
	}
}

func TestScanExitCodes(t *testing.T) {
	scanSupported(t)
	cases := []struct {
		args []string
		code int
		err  string
	}{
		{[]string{"scan", sites + "/standard"}, exitOK, ""},
		{[]string{"scan", sites + "/bedrock", "--include-composer"}, exitOK, ""},
		{[]string{"scan", sites + "/subdir", "--core-dir=wp", "--content-dir=content"}, exitOK, ""},
		{[]string{"scan", sites + "/hostile"}, exitPartial, ""},
		{[]string{"scan", sites + "/standard", "--advisories=" + sample}, exitPartial, ""},
		{[]string{"scan", sites + "/standard", "--advisories=" + sample, "--fail-on=high"}, exitThreshold, "--fail-on=high"},
		{[]string{"scan", sites + "/standard", "--advisories=" + sample, "--fail-on=critical", "--format=json"}, exitThreshold, "1 possible known vulnerability"},
		{[]string{"scan", sites + "/ambiguous"}, exitLayout, "--core-dir=web/wp --content-dir=web/app"},
		{[]string{"scan", sites + "/not-wordpress"}, exitLayout, "Looked for wp-includes/version.php"},
		{[]string{"scan", sites + "/not-wordpress"}, exitLayout, "has no WordPress until composer install has run"},
		{[]string{"scan", sites + "/subdir"}, exitLayout, "--core-dir=wp"},
		{[]string{"scan", sites + "/standard", "--core-dir=nope"}, exitLayout, "--core-dir=nope has no wp-includes/version.php"},
		{[]string{"scan", sites + "/does-not-exist"}, exitUsage, "does not exist"},
		{[]string{"scan", sites + "/standard", "--advisories=missing.json"}, exitUsage, "does not fall back"},
		{[]string{"scan", sites + "/standard", "--advisories=missing.json"}, exitUsage, "fetch --source=wordfence --out-dir=DIR (it writes DIR/wordfence.json)"},
		{[]string{"scan", sites + "/standard", "--advisories=" + sites + "/standard/wp-includes/version.php"}, exitUsage, "outside the scan directory"},
		{[]string{"scan", "/"}, exitFatal, "fleetrune: error: refusing to scan the filesystem root"},
		{[]string{"scan", sites + "/standard", "--content-dir", "--format=json"}, exitUsage, "looks like a flag"},
	}
	for _, c := range cases {
		for _, format := range []string{"text", "json", "markdown"} {
			args := append(append([]string{}, c.args...), "--format="+format)
			r := runCmd(args...)
			name := strings.Join(args, " ")
			if r.code != c.code {
				t.Errorf("%s: exit %d, want %d; stderr %q", name, r.code, c.code, r.stderr)
			}
			if c.err != "" && !strings.Contains(r.stderr, c.err) {
				t.Errorf("%s: stderr %q lacks %q", name, r.stderr, c.err)
			}
			// Error style: messages never print the exit code.
			if strings.Contains(r.stderr, "exit code") {
				t.Errorf("%s: stderr names the exit code: %q", name, r.stderr)
			}
			if r.code >= exitUsage && r.code != exitThreshold && r.stdout != "" {
				t.Errorf("%s: fatal error but stdout not empty", name)
			}
			if format == "json" && r.code <= exitPartial || r.code == exitThreshold && format == "json" {
				var v map[string]any
				if err := json.Unmarshal([]byte(r.stdout), &v); err != nil {
					t.Errorf("%s: stdout is not one JSON document: %v", name, err)
				}
			}
			if strings.Contains(r.stderr, "/Users/") || strings.Contains(r.stderr, "/home/") || strings.Contains(r.stderr, "/tmp/") {
				t.Errorf("%s: stderr shows an absolute path: %q", name, r.stderr)
			}
		}
	}
}

func TestHomeIsRefused(t *testing.T) {
	scanSupported(t)
	home, err := os.UserHomeDir()
	if err != nil || home == "" || home == "/" {
		t.Skip("no home directory")
	}
	r := runCmd("scan", home)
	if r.code != exitFatal || r.stdout != "" || strings.Contains(r.stderr, home) {
		t.Fatalf("code %d stderr %q", r.code, r.stderr)
	}
}

// Progress and summary lines go to stderr only when it is a terminal.
func TestStderrQuietWhenNotTTY(t *testing.T) {
	scanSupported(t)
	r := runWith(nil, false, "scan", sites+"/standard", "--format=json")
	if r.code != 0 || r.stderr != "" {
		t.Errorf("non-TTY stderr: %q", r.stderr)
	}
	r = runWith(map[string]string{"NO_COLOR": "1"}, true, "scan", sites+"/standard", "--format=json")
	if r.code != 0 || !strings.Contains(r.stderr, "scanning ../../testdata/sites/standard (read-only, offline)") || !strings.Contains(r.stderr, "WordPress 6.7.1") {
		t.Errorf("TTY stderr: %q", r.stderr)
	}
	// Colour only on a terminal, and NO_COLOR turns it off.
	if r := runWith(nil, true, "scan", sites+"/standard"); !strings.ContainsRune(r.stdout, 0x1b) {
		t.Error("no colour on a terminal")
	}
	if r := runWith(map[string]string{"NO_COLOR": "1"}, true, "scan", sites+"/standard"); strings.ContainsRune(r.stdout, 0x1b) {
		t.Error("colour despite NO_COLOR")
	}
	if r := runWith(nil, true, "scan", sites+"/standard", "--no-color"); strings.ContainsRune(r.stdout, 0x1b) {
		t.Error("colour despite --no-color")
	}
	if r := runWith(nil, true, "scan", sites+"/standard", "--format=json"); strings.ContainsRune(r.stdout, 0x1b) {
		t.Error("colour in JSON")
	}
}

func TestFleetCommands(t *testing.T) {
	const gap = "fleetrune: warning: The plugin list of 1 site is incomplete (symlink_skipped), so something may be missing from this answer: clinic.\n"
	cases := []struct {
		args []string
		want string
		said string // on stderr for CSV and JSON, which have no sentences
	}{
		{[]string{"fleet", "summary", fleetDir}, "Bäckerei", ""},
		{[]string{"fleet", "find", "woocommerce", fleetDir, "--version=<8.2.1"}, "7.9.0", gap},
		{[]string{"fleet", "find", "woo*", fleetDir, "--type=plugin"}, "woocommerce", gap},
		{[]string{"fleet", "components", fleetDir, "--drift"}, "akismet", "fleetrune: warning: 1 site could not answer because its theme list is missing: clinic.\n" + gap},
		{[]string{"fleet", "findings", fleetDir, "--min-severity=high"}, "CVE-2020-35489",
			"fleetrune: note: 7 other open findings are not shown because of --min-severity=high. 1 informational notice is also left out.\n" +
				"fleetrune: warning: Not checked for vulnerabilities: dental.\n" +
				"fleetrune: warning: Composer packages listed but not checked for vulnerabilities: events.\n" +
				"fleetrune: warning: Only partly checked (plugins check: symlink_skipped; themes check: not_found): clinic.\n"},
		{[]string{"fleet", "diff", fleetDir + "/gallery-before.json", fleetDir + "/gallery-after.json"}, "redirection",
			"fleetrune: note: The two scans used different advisory data, so some changes in findings may come from the data rather than from the site.\n"},
	}
	for _, c := range cases {
		for _, format := range []string{"text", "markdown", "csv", "json"} {
			args := append(append([]string{}, c.args...), "--format="+format)
			r := runCmd(args...)
			wantStderr := ""
			if format == "csv" && c.args[1] != "components" {
				// The note says when the notice is in the CSV itself too.
				where := ""
				if c.args[1] == "findings" || c.args[1] == "diff" {
					where = ` (also in the CSV, column "attribution")`
				}
				wantStderr = "fleetrune: note: attribution required by the advisory data source" + where + ": Contains vulnerability data from Wordfence Intelligence (synthetic test attribution).\n"
			}
			if format == "csv" || format == "json" {
				wantStderr += c.said
			}
			if r.code != 0 || r.stderr != wantStderr || !strings.Contains(r.stdout, c.want) {
				t.Errorf("%q: code %d stderr %q, stdout lacks %q", args, r.code, r.stderr, c.want)
			}
			if format == "json" && !json.Valid([]byte(r.stdout)) {
				t.Errorf("%q: invalid JSON", args)
			}
		}
	}
	if r := runCmd("fleet", "findings", fleetDir, "--fail-on=critical"); r.code != exitThreshold {
		t.Errorf("fleet findings --fail-on: code %d", r.code)
	}
}

func TestFleetLoadFailures(t *testing.T) {
	dir := t.TempDir()
	good, err := os.ReadFile(filepath.Join(fleetDir, "acme-shop.json"))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "a.json"), good, 0o644)
	os.WriteFile(filepath.Join(dir, "b.json"), []byte(`{"secret":"`+secret+`"`), 0o644)
	r := runCmd("fleet", "summary", dir)
	if r.code != exitPartial || !strings.Contains(r.stderr, "skipped b.json: not a valid FleetRune inventory") || strings.Contains(r.stderr, secret) {
		t.Errorf("code %d stderr %q", r.code, r.stderr)
	}
	if !strings.Contains(r.stdout, "acme-shop") {
		t.Error("loaded site missing")
	}
	os.Remove(filepath.Join(dir, "a.json"))
	if r := runCmd("fleet", "summary", dir, "--format=json"); r.code != exitFatal || r.stdout != "" {
		t.Errorf("none loaded: code %d stdout %q", r.code, r.stdout)
	}
	empty := t.TempDir()
	if r := runCmd("fleet", "summary", empty); r.code != exitFatal || !strings.Contains(r.stderr, "no inventory files found") {
		t.Errorf("empty dir: code %d stderr %q", r.code, r.stderr)
	}
}

func TestValidate(t *testing.T) {
	if r := runCmd("validate", filepath.Join(fleetDir, "acme-shop.json")); r.code != 0 || !strings.Contains(r.stdout, "valid FleetRune inventory") {
		t.Errorf("valid: %d %q %q", r.code, r.stdout, r.stderr)
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(bad, []byte(`{"schema_version":"9"}`), 0o644)
	if r := runCmd("validate", bad); r.code != exitFatal || r.stdout != "" || !strings.Contains(r.stderr, "bad.json: invalid") {
		t.Errorf("invalid: %d %q %q", r.code, r.stdout, r.stderr)
	}
	if r := runCmd("validate", "missing.json"); r.code != exitFatal {
		t.Errorf("missing: %d", r.code)
	}
}

// TestValidateMany: files and directories (their *.json files, as for the
// fleet views) are checked in order, one line per file; the exit code is 0
// only when every file is valid, and one bad file does not stop the rest.
func TestValidateMany(t *testing.T) {
	entries, err := os.ReadDir(fleetDir)
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			want = append(want, e.Name())
		}
	}
	r := runCmd("validate", "--no-color", fleetDir)
	lines := strings.Split(strings.TrimSpace(r.stdout), "\n")
	if r.code != 0 || r.stderr != "" || len(lines) != len(want) {
		t.Fatalf("directory: code %d, %d lines for %d files\n%s%s", r.code, len(lines), len(want), r.stdout, r.stderr)
	}
	for i, l := range lines {
		if !strings.HasPrefix(l, filepath.Join(fleetDir, want[i])+": valid FleetRune inventory (schema ") {
			t.Errorf("line %d = %q, want %s valid", i+1, l, want[i])
		}
	}

	dir := t.TempDir()
	good, err := os.ReadFile(filepath.Join(fleetDir, "acme-shop.json"))
	if err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	a, bad, c := write("a.json", string(good)), write("bad.json", `{"schema_version":"9"}`), write("c.json", string(good))
	write("notes.txt", "not an inventory")
	for _, args := range [][]string{{a, bad, c}, {dir}} {
		r := runCmd(append([]string{"validate"}, args...)...)
		if r.code != exitFatal {
			t.Errorf("%d args with one bad file: code %d, want 4", len(args), r.code)
		}
		if out := strings.Split(strings.TrimSpace(r.stdout), "\n"); len(out) != 2 || !strings.HasPrefix(out[0], "a.json: valid") || !strings.HasPrefix(out[1], "c.json: valid") {
			t.Errorf("stdout = %q", r.stdout)
		}
		if e := strings.Split(strings.TrimSpace(r.stderr), "\n"); len(e) != 1 || !strings.HasPrefix(e[0], "fleetrune: error: bad.json: invalid: ") {
			t.Errorf("stderr = %q", r.stderr)
		}
	}
	empty := filepath.Join(dir, "empty")
	os.Mkdir(empty, 0o700)
	if r := runCmd("validate", a, empty); r.code != exitFatal || !strings.Contains(r.stderr, "empty: no inventory files") || !strings.Contains(r.stdout, "a.json: valid") {
		t.Errorf("empty directory: %+v", r)
	}
}

func TestCountAtOrAbove(t *testing.T) {
	scanSupported(t)
	// Unrated findings never trigger --fail-on (checked through the
	// severity ranking the command uses).
	r := runCmd("scan", sites+"/standard", "--advisories="+sample, "--fail-on=low", "--format=json")
	if r.code != exitThreshold || !strings.Contains(r.stderr, "5 possible known vulnerabilities at or above low") {
		t.Errorf("code %d stderr %q", r.code, r.stderr)
	}
}

// TestHelpPagesNarrow: at every supported width, no help page breaks a
// shell command (a line ending in "\" is always followed by its unchanged
// continuation) or merges two numbered exit-code lines.
func TestHelpPagesNarrow(t *testing.T) {
	wide := map[string]string{}
	for _, name := range []string{"scan", "scan-all", "fleet", "advisories", "exit-codes", "security", "snapshots", "ci"} {
		wide[name] = runWith(map[string]string{"COLUMNS": "300"}, false, "help", name).stdout
	}
	for _, cols := range []string{"40", "60", "80"} {
		for name, full := range wide {
			page := runWith(map[string]string{"COLUMNS": cols}, false, "help", name).stdout
			lines := strings.Split(full, "\n")
			for i, l := range lines {
				if !strings.HasSuffix(l, "\\") || i+1 >= len(lines) {
					continue
				}
				pair := l + "\n" + lines[i+1] + "\n"
				if !strings.Contains(page, pair) {
					t.Errorf("COLUMNS=%s help %s: command broken near %q", cols, name, strings.TrimSpace(lines[i+1]))
				}
			}
			if name == "exit-codes" && regexp.MustCompile(`[.)] +[0-9]  [A-Z]`).MatchString(page) {
				t.Errorf("COLUMNS=%s help exit-codes merges two exit codes on one line:\n%s", cols, page)
			}
		}
	}
}

// TestFleetFailOnCountsHiddenFindings: --min-severity chooses what is shown,
// never what --fail-on counts.
func TestFleetFailOnCountsHiddenFindings(t *testing.T) {
	scanSupported(t)
	dir := t.TempDir()
	r := runCmd("scan", sites+"/standard", "--advisories="+manyFindings(t, 2), "--format=json", "--accepted="+acceptedFile(t, entry("id-00", "core", "wordpress", "2027-01-01", "")))
	if err := os.WriteFile(filepath.Join(dir, "a.json"), []byte(r.stdout), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"text", "markdown", "csv", "json"} {
		r := runCmd("fleet", "findings", dir, "--min-severity=critical", "--fail-on=medium", "--format="+format)
		if r.code != exitThreshold || !strings.Contains(r.stderr, "--fail-on=medium: 1 finding at or above medium; 1 accepted and not counted") {
			t.Errorf("%s: %+v", format, r)
		}
		if strings.Contains(r.stdout, "finding-0") {
			t.Errorf("%s: --min-severity no longer filters the view", format)
		}
	}
	// On the fixtures, the filter changes neither the code nor the message.
	for _, on := range []string{"low", "medium", "high", "critical"} {
		all := runCmd("fleet", "findings", fleetDir, "--fail-on="+on)
		for _, min := range []string{"informational", "low", "medium", "high", "critical"} {
			if r := runCmd("fleet", "findings", fleetDir, "--fail-on="+on, "--min-severity="+min); r.code != all.code || r.stderr != all.stderr {
				t.Errorf("--fail-on=%s --min-severity=%s: exit %d, %q; want %d, %q", on, min, r.code, r.stderr, all.code, all.stderr)
			}
		}
	}
}

// TestFleetFailOnNeedsAnAnswer: with --fail-on, a site without an advisory
// result, or with a partial scan, is never a pass. Code 1, as for scan.
func TestFleetFailOnNeedsAnAnswer(t *testing.T) {
	scanSupported(t)
	dir := t.TempDir()
	save := func(name, site string, args ...string) string {
		r := runCmd(append([]string{"scan", sites + "/" + site, "--format=json", "--label=" + name}, args...)...)
		p := filepath.Join(dir, name+".json")
		if err := os.WriteFile(p, []byte(r.stdout), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	none, medium := "--advisories="+manyFindings(t, 0), "--advisories="+manyFindings(t, 1)
	checked := save("checked", "bedrock", none)
	stale := save("stale", "bedrock", none, "--max-advisory-age=1h")
	found := save("found", "bedrock", medium)
	unchecked := save("unchecked", "bedrock")
	partial := save("partial", "hostile", none)
	b, err := os.ReadFile(unchecked)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Replace(string(b), `"status": "complete"`, `"status": "partial"`, 1)
	i := strings.Index(s, `"id": "advisories"`)
	s = s[:i] + strings.NewReplacer(`"skipped",`, `"failed",`, "no_dataset", "limit_reached").Replace(s[i:])
	failedCheck := filepath.Join(dir, "failed.json")
	if err := os.WriteFile(failedCheck, []byte(strings.Replace(s, `"unchecked"`, `"failed"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}

	emptyList := copyInv(t, "florist.json", filepath.Join(dir, "empty.json"), `"label": "florist"`, `"label": "empty"`, `"status": "complete"`, `"status": "partial"`)
	b, err = os.ReadFile(emptyList)
	if err != nil {
		t.Fatal(err)
	}
	s = string(b)
	i = strings.Index(s, `"id": "advisories"`)
	s = s[:i] + strings.Replace(strings.Replace(s[i:], `"status": "stale"`, `"status": "failed"`, 1), "stale_dataset", "limit_reached", 1)
	if err := os.WriteFile(emptyList, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}

	const no = "fleetrune: warning: --fail-on=high: not checked for vulnerabilities: "
	const part = "fleetrune: warning: --fail-on=high: only partly checked (WordPress core has no usable version, " +
		"ansi-version (plugin) has no usable version, bad-utf8 (plugin) has no usable version, huge (plugin) has no usable version, " +
		"long-values (plugin) has no usable version; plugins check: multiple; themes check: malformed): "
	for _, tc := range []struct {
		name  string
		files []string
		code  int
		want  string // all of stderr
	}{
		{"all checked", []string{checked}, exitOK, ""},
		{"findings below the threshold", []string{checked, found}, exitOK, ""},
		{"stale data, as for scan", []string{stale}, exitOK, ""},
		{"no advisory data", []string{checked, unchecked}, exitPartial, no + "unchecked. Scan with --advisories=FILE\n"},
		{"failed check", []string{failedCheck, checked}, exitPartial, no + "failed. Scan with --advisories=FILE\n"},
		{"failed check with a list", []string{emptyList, checked}, exitPartial, no + "empty. Scan with --advisories=FILE\n"},
		{"partial scan", []string{partial, checked}, exitPartial, part + "partial\n"},
		{"all of them", []string{unchecked, partial, failedCheck}, exitPartial, no + "unchecked, failed. Scan with --advisories=FILE\n" + part + "partial\n"},
	} {
		for _, format := range []string{"text", "csv", "json"} {
			r := runCmd(append([]string{"fleet", "findings", "--fail-on=high", "--format=" + format}, tc.files...)...)
			stderr := r.stderr
			if i := strings.Index(stderr, "fleetrune: note: attribution"); i == 0 { // csv
				stderr = stderr[strings.Index(stderr, "\n")+1:]
			}
			if r.code != tc.code || stderr != tc.want {
				t.Errorf("%s, %s: exit %d, stderr %q; want %d, %q", tc.name, format, r.code, stderr, tc.code, tc.want)
			}
			// Without --fail-on it is no failure. Text names the sites in the view.
			r = runCmd(append([]string{"fleet", "findings", "--format=" + format}, tc.files...)...)
			said := r.stderr
			if format == "text" {
				said = flatten(r.stdout)
			}
			for what, name := range map[string]string{no: "Not checked for vulnerabilities: ", part: "Only partly checked (WordPress core has no usable version, "} {
				if got := strings.Contains(said, name); r.code != exitOK || got != strings.Contains(tc.want, what) {
					t.Errorf("%s, %s, no --fail-on: exit %d, %q named: %v\n%s", tc.name, format, r.code, name, got, said)
				}
			}
		}
	}
	// A finding at the threshold wins, and the sites are still named.
	if r := runCmd("fleet", "findings", "--fail-on=medium", unchecked, found); r.code != exitThreshold || !strings.Contains(r.stderr, "not checked for vulnerabilities: unchecked") {
		t.Errorf("5 over 1: %+v", r)
	}
	// scan gives the same code for the same partial site.
	if r := runCmd("scan", sites+"/hostile", none, "--fail-on=high"); r.code != exitPartial {
		t.Errorf("scan of the partial site: exit %d", r.code)
	}
	// A long list is cut.
	var many []string
	for i := range 13 {
		many = append(many, save(fmt.Sprintf("site%02d", i), "bedrock"))
	}
	if r := runCmd(append([]string{"fleet", "findings", "--fail-on=high"}, many...)...); r.code != exitPartial || !strings.Contains(r.stderr, "site09, 3 more. ") || strings.Contains(r.stderr, "site10") {
		t.Errorf("long list: %+v", r.stderr)
	}
}

// TestMovedContent: a standard site whose wp-content is elsewhere gets a
// warning that names --content-dir, also with JSON.
func TestMovedContent(t *testing.T) {
	scanSupported(t)
	dir := filepath.Join(t.TempDir(), "site")
	if err := os.CopyFS(dir, os.DirFS(sites+"/standard")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "wp-content"), filepath.Join(dir, "app")); err != nil {
		t.Fatal(err)
	}
	r := runCmd("scan", dir, "--format=json")
	if r.code != exitPartial || !strings.Contains(r.stderr, "If wp-config.php moves it (WP_CONTENT_DIR), scan again with --content-dir=PATH") {
		t.Errorf("exit %d\n%s", r.code, r.stderr)
	}
	if r := runCmd("scan", dir, "--content-dir=app"); r.code != exitOK || strings.Contains(r.stderr, "WP_CONTENT_DIR") {
		t.Errorf("with --content-dir: exit %d\n%s", r.code, r.stderr)
	}
}

func TestStaleStatus(t *testing.T) {
	scanSupported(t)
	now := at("2026-12-24", "00:00:00")
	dir := t.TempDir()
	for _, tc := range []struct {
		args           []string
		status, source string
		code           int
	}{
		{[]string{"scan", sites + "/bedrock", "--advisories=" + sample}, "Status: complete (advisory data stale: 9 days)", "wordfence", 0},
		{[]string{"scan", sites + "/standard", "--advisories=" + sample}, "PARTIAL SCAN (advisory data stale: 9 days)", "wordfence", 1},
		{[]string{"scan", sites + "/bedrock", "--include-composer", "--advisories=" + packageData}, "PARTIAL SCAN (Composer advisory data stale: 9 days)", "osv-packagist", 1},
		{[]string{"scan", sites + "/bedrock", "--releases=" + releaseSample}, "Status: complete (release data stale: 9 days)", "releases", 0},
		{[]string{"scan-all", sites + "/bedrock", "--out=" + dir, "--advisories=" + sample}, "bedrock: complete (advisory data stale: 9 days)", "wordfence", 0},
		{[]string{"rematch", storedScan(t, now, sites+"/bedrock"), "--advisories=" + sample}, "Status: complete (advisory data stale: 9 days)", "wordfence", 0},
		{[]string{"report", filepath.Join(dir, "bedrock.json")}, "Status: complete (advisory data stale: 9 days)", "wordfence", 0},
	} {
		r := runAt(now, nil, false, tc.args...)
		hint := "fetch --source=" + tc.source + " --out-dir="
		if r.code != tc.code || !strings.Contains(r.stdout, tc.status) || strings.Count(r.stderr, hint) != 1 {
			t.Errorf("%v: exit %d, want %q and %q, got %.250s and %q", tc.args, r.code, tc.status, hint, r.stdout, r.stderr)
		}
		command := hint + "../../testdata/advisories"
		if (tc.args[0] == "scan" || tc.args[0] == "rematch") && (!strings.Contains(r.stderr, command) || !strings.Contains(strings.Join(strings.Fields(r.stdout), " "), command)) {
			t.Errorf("missing refresh command for %v: %s", tc.args, r.stderr)
		}
	}
}

// Keep the quick start useful after the sample files pass the default age.
func TestSampleAges(t *testing.T) {
	scanSupported(t)
	now := at("2027-12-20", "00:00:00")
	args := []string{"scan", sites + "/bedrock", "--advisories=" + sample, "--exploited=" + exploitedData, "--releases=" + releaseSample}
	r := runAt(now, nil, false, append(args, "--max-advisory-age=3650d", "--max-release-age=3650d")...)
	if r.code != 0 || strings.Contains(r.stdout, "stale") || r.stderr != "" {
		t.Errorf("wide limits: exit %d, %.150s, %q", r.code, r.stdout, r.stderr)
	}
	r = runAt(now, nil, false, append(args, "--max-advisory-age=1h", "--max-release-age=1h")...)
	if r.code != 0 || strings.Count(r.stderr, "To refresh:") != 3 || !strings.Contains(r.stdout, "exploited list stale") || !strings.Contains(r.stderr, "fetch --source=cisa-kev --out-dir=../../testdata/advisories") {
		t.Errorf("short limits: exit %d, %.150s, %q", r.code, r.stdout, r.stderr)
	}
}

func TestScanPathErrors(t *testing.T) {
	scanSupported(t)
	for _, args := range [][]string{
		{"scan", "missing/site"}, {"scan", sample},
		{"scan", sites + "/standard", "--advisories=missing/data.json"},
		{"scan", sites + "/standard", "--releases=missing/data.json"},
		{"scan", sites + "/standard", "--core-checksums=missing/data.json"},
		{"scan", sites + "/standard", "--advisories=" + sample, "--accepted=missing/data.json"},
		{"scan", sites + "/standard", "--advisories=" + sample, "--exploited=missing/data.json"},
		{"scan-all", "--out=" + t.TempDir(), "--sites-file=missing/sites.txt"},
	} {
		_, path, ok := strings.Cut(args[len(args)-1], "=")
		if !ok {
			path = args[len(args)-1]
		}
		if r := runCmd(args...); r.code != exitUsage || !strings.Contains(r.stderr, path) {
			t.Errorf("%v: %d %q", args, r.code, r.stderr)
		}
	}
	dir := t.TempDir()
	r := runCmd("scan", filepath.Join(dir, "gone\x1b[31m\n"))
	if !strings.Contains(r.stderr, "gone") || strings.Contains(r.stderr, dir) || strings.Contains(r.stderr, "\x1b") {
		t.Errorf("unsafe path: %q", r.stderr)
	}
	long := "start/" + strings.Repeat("x", 100000) + "/end"
	r = runCmd("scan", sites+"/bedrock", "--releases="+long)
	if !strings.Contains(r.stderr, "start/") || !strings.Contains(r.stderr, "/end") || len(r.stderr) > 2000 {
		t.Errorf("long path: %d bytes, %.80s", len(r.stderr), r.stderr)
	}
}
