package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/report"
)

const (
	packageData = "../../testdata/advisories/sample-composer-advisories.json"
	wordpress   = "../../testdata/advisories/sample-advisories.json"
)

var bedrockNow = at("2026-12-15", "10:00:00")

// TestScanComposer: both datasets in one scan, or the Composer one alone.
func TestScanComposer(t *testing.T) {
	scanSupported(t)
	scan := func(more ...string) result {
		return runAt(bedrockNow, nil, false, append([]string{"scan", sites + "/bedrock", "--include-composer"}, more...)...)
	}
	both := scan("--advisories="+wordpress, "--advisories="+packageData)
	// dev-main cannot be compared with the advisory about its package.
	if both.code != exitPartial || both.stderr != "" {
		t.Fatalf("exit %d, stderr %q", both.code, both.stderr)
	}
	for _, want := range []string{
		"3 possible known vulnerabilities in 3 components", "vlucas/phpdotenv (composer)", "squizlabs/php_codesniffer (composer, development)",
		"Could not be checked: composer acme/private-toolkit", "acme/private-toolkit", "Update Composer packages with Composer",
		"Composer advisory data: osv-packagist, 8 records", "GitHub\n  Advisory Database",
	} {
		if !strings.Contains(both.stdout, want) {
			t.Errorf("the report lacks %q", want)
		}
	}
	swapped := scan("--advisories", packageData, "--advisories", wordpress)
	if swapped.stdout != both.stdout {
		t.Error("the order of the datasets changes the report")
	}
	// Alone, it says nothing about core, plugins and themes: partial.
	alone := scan("--advisories=" + packageData)
	if alone.code != exitPartial || !strings.Contains(alone.stdout, "so only Composer packages") {
		t.Errorf("exit %d\n%s", alone.code, alone.stdout)
	}
}

// TestScanComposerGate: --fail-on counts packages, development ones included,
// and the accepted file can take them.
func TestScanComposerGate(t *testing.T) {
	scanSupported(t)
	args := []string{"scan", sites + "/bedrock", "--include-composer", "--advisories=" + wordpress, "--advisories=" + packageData, "--format=json"}
	dotenv := entry("GHSA-0000-0000-0001", "composer", "Vlucas/PHPdotenv", "2027-01-31", "")
	sniffer := entry("GHSA-0000-0000-0002", "composer", "squizlabs/php_codesniffer", "2027-01-31", "")
	core := entry("00000000-0000-4000-8000-000000000009", "core", "wordpress", "2027-01-31", "")
	for _, tc := range []struct {
		level  string
		accept []string
		code   int
	}{
		{"high", nil, exitThreshold},
		{"high", []string{dotenv}, exitPartial}, // dev-main could not be checked
		{"medium", []string{dotenv, core}, exitThreshold},
		{"medium", []string{dotenv, core, sniffer}, exitPartial},
	} {
		a := append([]string{}, args...)
		a = append(a, "--fail-on="+tc.level)
		if tc.accept != nil {
			a = append(a, "--accepted="+acceptedFile(t, tc.accept...))
		}
		if r := runAt(bedrockNow, nil, false, a...); r.code != tc.code {
			t.Errorf("%s, %d accepted: exit %d, want %d: %s", tc.level, len(tc.accept), r.code, tc.code, r.stderr)
		}
	}
}

// TestScanComposerRefused: datasets that do not fit are a usage error that
// says what to do, and no report is written.
func TestScanComposerRefused(t *testing.T) {
	scanSupported(t)
	dir := t.TempDir()
	broken := filepath.Join(dir, "broken.json")
	if err := os.WriteFile(broken, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		text string
	}{
		{[]string{"--advisories=" + packageData}, "--include-composer"},
		{[]string{"--include-composer", "--advisories=" + packageData, "--advisories=" + packageData}, "Composer packages"},
		{[]string{"--advisories=" + wordpress, "--advisories=" + wordpress}, "core, plugins and themes"},
		{[]string{"--include-composer", "--advisories=" + wordpress, "--advisories="}, "--advisories"},
		{[]string{"--include-composer", "--advisories=" + wordpress, "--advisories=" + broken}, "--advisories=broken.json"},
	} {
		for _, cmd := range [][]string{{"scan", sites + "/bedrock"}, {"scan-all", sites + "/bedrock", sites + "/standard", "--out=" + filepath.Join(dir, "out")}} {
			r := runAt(bedrockNow, nil, false, append(append([]string{}, cmd...), tc.args...)...)
			if r.code != exitUsage || r.stdout != "" || !strings.Contains(r.stderr, tc.text) || strings.Contains(r.stderr, dir) {
				t.Errorf("%s %v: %+v", cmd[0], tc.args, r)
			}
			if n := strings.Count(r.stderr, "error:"); n != 1 {
				t.Errorf("%s %v: %d errors: %s", cmd[0], tc.args, n, r.stderr)
			}
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "out", "bedrock.json")); err == nil {
		t.Error("scan-all wrote an inventory")
	}
}

// TestScanAllComposer scans a fleet where only one site has Composer.
func TestScanAllComposer(t *testing.T) {
	scanSupported(t)
	out := filepath.Join(t.TempDir(), "out")
	args := []string{"scan-all", "--include-composer", "--out=" + out, sites + "/bedrock", sites + "/standard", "--advisories=" + wordpress, "--advisories=" + packageData}
	r := runAt(bedrockNow, nil, false, args...)
	if r.code != exitPartial {
		t.Fatalf("%+v", r)
	}
	for _, name := range []string{"bedrock", "standard"} {
		b, err := os.ReadFile(filepath.Join(out, name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		if inv, err := report.Decode(bytes.NewReader(b)); err != nil || report.Validate(inv) != nil || inv.ComposerAdvisories == nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Stale: each dataset is named.
	r = runAt(at("2027-02-15", "10:00:00"), nil, false, args...)
	if !strings.Contains(r.stderr, "the advisory dataset is older") || !strings.Contains(r.stderr, "the Composer advisory dataset is older") {
		t.Errorf("stale datasets: %s", r.stderr)
	}
	dry := runAt(bedrockNow, nil, false, "scan", sites+"/bedrock", "--include-composer", "--dry-run", "--advisories="+wordpress, "--advisories="+packageData)
	if dry.code != exitOK || !strings.Contains(dry.stdout, "sample-advisories.json") || !strings.Contains(dry.stdout, "sample-composer-advisories.json") {
		t.Errorf("dry run: %+v", dry)
	}
}
