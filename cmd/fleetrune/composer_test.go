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

// TestNoComposerDev: --no-composer-dev leaves the development packages out, so
// that their findings do not count for --fail-on on a site deployed with
// composer install --no-dev, and the inventory says so. It needs
// --include-composer, in scan and scan-all.
func TestNoComposerDev(t *testing.T) {
	scanSupported(t)
	args := []string{"scan", sites + "/bedrock", "--include-composer", "--advisories=" + wordpress, "--advisories=" + packageData}
	// squizlabs/php_codesniffer is a development package with a finding.
	with := runAt(bedrockNow, nil, false, append(args, "--no-composer-dev", "--format=json")...)
	if with.code != exitPartial || !strings.Contains(with.stdout, `"composer_development_left_out": true`) || strings.Contains(with.stdout, "php_codesniffer") {
		t.Errorf("exit %d\n%s", with.code, with.stdout)
	}
	text := runAt(bedrockNow, nil, false, append(args, "--no-composer-dev")...)
	if !strings.Contains(text.stdout, "development packages left out (--no-composer-dev)") {
		t.Errorf("text:\n%s", text.stdout)
	}
	without := runAt(bedrockNow, nil, false, append(args, "--format=json")...)
	if !strings.Contains(without.stdout, `"group": "development"`) || !strings.Contains(without.stdout, `"composer_development_left_out": false`) {
		t.Errorf("without the option:\n%s", without.stdout)
	}
	out := filepath.Join(t.TempDir(), "out")
	for _, a := range [][]string{
		{"scan", sites + "/bedrock", "--no-composer-dev"},
		{"scan-all", "--out=" + out, sites + "/bedrock", "--no-composer-dev"},
	} {
		if r := runCmd(a...); r.code != exitUsage || !strings.Contains(r.stderr, "--no-composer-dev needs --include-composer") {
			t.Errorf("%v: exit %d, %q", a, r.code, r.stderr)
		}
	}
	r := runCmd("scan-all", "--out="+out, "--include-composer", "--no-composer-dev", sites+"/bedrock")
	if r.code != exitOK {
		t.Fatalf("scan-all: exit %d, %q", r.code, r.stderr)
	}
	b, err := os.ReadFile(filepath.Join(out, "bedrock.json"))
	if err != nil || !bytes.Contains(b, []byte(`"composer_development_left_out": true`)) {
		t.Errorf("scan-all inventory: %v\n%s", err, b)
	}
}

func TestComposerCheckedByHand(t *testing.T) {
	scanSupported(t)
	const mark = "--composer-unversioned=acme/private-toolkit"
	r := runCmd(append(exploitedScan, mark, "--fail-on=incomplete", "--format=json")...)
	if r.code != 0 || !strings.Contains(r.stdout, `"checked_by_hand": true`) {
		t.Fatal(r)
	}
	inv, err := report.Decode(strings.NewReader(r.stdout))
	if err != nil || inv.SchemaVersion != "1.4" || len(inv.Findings) != 3 || len(inv.ComposerAdvisories.Undetermined) != 1 {
		t.Fatal(err, r.stdout)
	}
	path := writeFile(t, "reviewed.json", r.stdout)
	for _, args := range [][]string{append(exploitedScan, mark), {"report", path}, {"fleet", "findings", path, "--work-list"}} {
		view := runCmd(args...)
		if view.code != 0 || !strings.Contains(view.stdout, "Checked by hand composer acme/private-toolkit dev-main") || !strings.Contains(view.stdout, "GHSA-0000-0000-0003") {
			t.Error(view)
		}
	}
	if r := runCmd(append(exploitedScan, mark, "--fail-on=high")...); r.code != exitThreshold {
		t.Fatal(r)
	}
	if r := runCmd(append(exploitedScan, "--composer-unversioned=acme/other")...); r.code != exitPartial {
		t.Fatal(r)
	}
	if r := runCmd(append(exploitedScan, "--composer-unversioned=acme/*")...); r.code != exitUsage {
		t.Fatal(r)
	}
	if r := runCmd("rematch", path, "--advisories="+wordpress, "--composer-advisories="+packageData, "--format=json"); r.code != exitPartial || strings.Contains(r.stdout, "checked_by_hand") || !strings.Contains(r.stdout, `"schema_version": "1.2"`) {
		t.Fatal(r)
	}
}

func TestComposerCheckedPerSite(t *testing.T) {
	scanSupported(t)
	list := writeFile(t, "sites.txt", "one\t"+sites+"/bedrock\t--composer-unversioned=acme/private-toolkit\ntwo\t"+sites+"/bedrock\n")
	out := filepath.Join(t.TempDir(), "out")
	r := runCmd("scan-all", "--sites-file="+list, "--out="+out, "--include-composer", "--advisories="+wordpress, "--advisories="+packageData)
	if r.code != exitPartial {
		t.Fatal(r)
	}
	for site, want := range map[string]bool{"one": true, "two": false} {
		data, err := os.ReadFile(filepath.Join(out, site+".json"))
		if err != nil || strings.Contains(string(data), "checked_by_hand") != want {
			t.Fatal(site, err)
		}
	}
}

func TestBranchWithSavedCoverage(t *testing.T) {
	scanSupported(t)
	r := runAt(bedrockNow, nil, false, "scan", sites+"/bedrock", "--client=north", "--plugin-coverage", "--wp-cli=../../testdata/wp-cli.json",
		"--include-composer", "--composer-unversioned=acme/private-toolkit", "--advisories="+wordpress, "--advisories="+packageData, "--format=json")
	if r.code != exitOK {
		t.Fatal(r)
	}
	inv, err := report.Decode(strings.NewReader(r.stdout))
	if err != nil || inv.SchemaVersion != "1.4" || inv.Client != "north" || inv.PluginCoverage == nil || inv.WPCLI == nil || !inv.HasBranchReview() {
		t.Fatal(err, r.stdout)
	}
	path := writeFile(t, "reviewed.json", r.stdout)
	view := runCmd("report", path, "--format=markdown", "--audience=client")
	if view.code != 0 || !strings.Contains(view.stdout, "1 item checked by hand") || strings.Contains(view.stdout, "1 item to check by hand") {
		t.Error(view)
	}
	again := runAt(bedrockNow, nil, false, "rematch", path, "--advisories="+wordpress, "--composer-advisories="+packageData, "--format=json")
	if again.code != exitPartial || strings.Contains(again.stdout, "checked_by_hand") {
		t.Fatal(again)
	}
	for _, field := range []string{`"schema_version": "1.4"`, `"client": "north"`, `"wp_cli":`, `"plugin_coverage":`} {
		if !strings.Contains(again.stdout, field) {
			t.Errorf("rematch lost %s", field)
		}
	}
}

func TestBranchReviewViews(t *testing.T) {
	scanSupported(t)
	r := runCmd(append(exploitedScan, "--composer-unversioned=acme/private-toolkit", "--format=json")...)
	if r.code != 0 {
		t.Fatal(r)
	}
	path := writeFile(t, "reviewed.json", r.stdout)
	for _, format := range []string{"text", "markdown"} {
		view := runCmd("report", path, "--format="+format)
		if view.code != 0 || !strings.Contains(view.stdout, "checked by hand") || strings.Contains(view.stdout, "could not be checked") {
			t.Error(view)
		}
	}
	for format, want := range map[string]string{"text": "checked by hand", "markdown": "checked by hand", "csv": "checked_by_hand", "json": `"checked_by_hand": true`} {
		view := runCmd("fleet", "find", "acme/private-toolkit", path, "--format="+format)
		if view.code != 0 || !strings.Contains(view.stdout, want) || strings.Contains(view.stdout, "check by hand") || strings.Contains(view.stdout, "not checked") ||
			format == "csv" && !strings.HasSuffix(strings.TrimSpace(view.stdout), ",true") {
			t.Error(view)
		}
	}
}

func TestComposerReviewExpiry(t *testing.T) {
	scanSupported(t)
	const mark = "--composer-unversioned=acme/private-toolkit"
	scan := func(date, suffix string) result {
		return runAt(at(date, "23:59:59"), nil, false, append(exploitedScan, mark+suffix, "--format=json")...)
	}
	if r := scan("2026-12-15", ""); r.code != 0 || !strings.Contains(r.stderr, "review never expires") {
		t.Error(r.code, r.stderr)
	}
	for _, bad := range []string{"@", "@2026-02-29", "@2026-1-01", "@2026-12-15@2026-12-16", "@secret"} {
		if r := scan("2026-12-15", bad); r.code != exitUsage || strings.Contains(r.stderr, "secret") {
			t.Error(bad, r.code, r.stderr)
		}
	}
	const end = "@2026-12-15"
	expired := scan("2026-12-16", end)
	if expired.code != exitPartial || !strings.Contains(expired.stdout, `"schema_version": "1.2"`) || strings.Contains(expired.stdout, "checked_by_hand") || strings.Contains(expired.stdout, `"until"`) {
		t.Error(expired.code, expired.stderr)
	}
	for _, want := range []string{"warning:", "acme/private-toolkit", "expired", "2026-12-15"} {
		if !strings.Contains(expired.stderr, want) {
			t.Error(want, expired.stderr)
		}
	}
	r := scan("2026-12-15", end)
	if r.code != 0 || !strings.Contains(r.stdout, `"until": "2026-12-15"`) || !strings.Contains(r.stdout, `"checked_by_hand": true`) || strings.Contains(r.stderr, "expires") {
		t.Fatal(r.code, r.stderr)
	}
	for _, doc := range []string{
		strings.Replace(r.stdout, `"checked_by_hand": true,`, "", 1),
		strings.Replace(r.stdout, `"until": "2026-12-15"`, `"until": "2026-12-14"`, 1),
		strings.Replace(r.stdout, `"until": "2026-12-15"`, `"until": "2027-02-29"`, 1),
		strings.Replace(r.stdout, `"until": "2026-12-15"`, `"until": null`, 1),
	} {
		if _, err := report.Decode(strings.NewReader(doc)); err == nil {
			t.Error("accepted invalid review date")
		}
	}
	path := writeFile(t, "reviewed.json", r.stdout)
	for _, args := range [][]string{{"report", path}, {"report", path, "--format=markdown"}, {"report", path, "--audience=client"}, {"fleet", "find", "acme/private-toolkit", path}, {"fleet", "find", "acme/private-toolkit", path, "--format=markdown"}, {"fleet", "findings", path, "--work-list"}} {
		view := runCmd(args...)
		if view.code != 0 || !strings.Contains(strings.ToLower(strings.Join(strings.Fields(view.stdout), " ")), "checked by hand until 2026-12-15") {
			t.Error(args, view.code, view.stderr)
		}
	}
	again := runCmd("rematch", path, "--advisories="+wordpress, "--composer-advisories="+packageData, "--format=json")
	if again.code != exitPartial || strings.Contains(again.stdout, `"until"`) {
		t.Error(again.code, again.stderr)
	}
}

func TestComposerReviewScanAll(t *testing.T) {
	scanSupported(t)
	const mark = "--composer-unversioned=acme/private-toolkit@"
	list := writeFile(t, "sites.txt", "one\t"+sites+"/bedrock\ntwo\t"+sites+"/bedrock\t"+mark+"2026-12-14\n")
	out := filepath.Join(t.TempDir(), "out")
	r := runAt(bedrockNow, nil, false, "scan-all", "--out="+out, "--sites-file="+list, "--include-composer", "--advisories="+wordpress, "--advisories="+packageData, mark+"2026-12-15")
	if r.code != exitPartial || !strings.Contains(r.stderr, "two") || !strings.Contains(r.stderr, "expired") || !strings.Contains(r.stderr, "2026-12-14") {
		t.Fatal(r.code, r.stderr)
	}
	for name, want := range map[string]bool{"one": true, "two": false} {
		b, err := os.ReadFile(filepath.Join(out, name+".json"))
		if err != nil || bytes.Contains(b, []byte(`"until": "2026-12-15"`)) != want || bytes.Contains(b, []byte("checked_by_hand")) != want {
			t.Error(name, err)
		}
	}
}

func TestComposerReviewLimit(t *testing.T) {
	scanSupported(t)
	const mark = "--composer-unversioned=acme/private-toolkit@"
	const reason = "is more than 12 months ahead; today the latest date is 2027-12-15"
	good := runCmd(append(exploitedScan, mark+"2027-12-15", "--format=json")...)
	if good.code != exitOK || !strings.Contains(good.stdout, `"until": "2027-12-15"`) {
		t.Fatal(good.code, good.stderr)
	}
	if _, err := report.Decode(strings.NewReader(strings.Replace(good.stdout, `"until": "2027-12-15"`, `"until": "2027-12-16"`, 1))); err == nil {
		t.Error("accepted a saved review beyond the limit")
	}
	bad := mark + "2027-12-16"
	list := writeFile(t, "sites.txt", "one\t"+sites+"/bedrock\ntwo\t"+sites+"/bedrock\t"+bad+"\n")
	all := []string{"scan-all", "--out=" + filepath.Join(t.TempDir(), "out"), "--include-composer", "--advisories=" + packageData}
	for _, args := range [][]string{append(exploitedScan, bad), append(all, sites+"/bedrock", bad), append(all, "--sites-file="+list), append(all, "--sites-file="+list, "--dry-run")} {
		r := runCmd(args...)
		if r.code != exitUsage || r.stdout != "" || !strings.Contains(r.stderr, reason) {
			t.Errorf("%s: %d %s", args[0], r.code, r.stderr)
		}
	}
}
