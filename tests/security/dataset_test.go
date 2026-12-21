//go:build unix

package security_test

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/clock/clocktest"
	"github.com/fleetrune/fleetrune/internal/policy"
)

const dsHeader = `{"format":"fleetrune-advisories","version":"1.0","source":"wordfence","feed_updated_at":null,"fetched_at":"2026-12-15T00:00:00Z","attribution":"x","records":[`

func dsRecord(id, slug, ranges string) string {
	return `{"id":"` + id + `","type":"plugin","slug":"` + slug + `","title":"t","cve":null,"cvss":null,"severity":"high","affected":[` +
		ranges + `],"fixed_versions":[],"reference":""}`
}

func dsRange(from, to string) string {
	return `{"from":"` + from + `","from_inclusive":true,"to":"` + to + `","to_inclusive":true}`
}

// TestHostileDatasets: every malformed or hostile dataset gives exit 2,
// nothing on stdout, no crash, bounded time and memory (S-12, A-17).
func TestHostileDatasets(t *testing.T) {
	site := copySite(t, "standard")
	deep := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	rec := dsRecord("A", "akismet", dsRange("", "9"))
	cases := map[string]string{
		"empty":               "",
		"whitespace":          "   \n\t  ",
		"truncated header":    `{"format":`,
		"truncated records":   dsHeader + rec + ",",
		"truncated string":    dsHeader + `{"id":"A`,
		"garbage":             "\x00\x01\x02\xff\xfe binary",
		"utf16 bom":           "\xff\xfe{\x00\"\x00",
		"utf8 bom":            "\xef\xbb\xbf" + dsHeader + rec + "]}",
		"nested 100k in root": `{"x":` + deep(100000) + `}`,
		"nested 100k in recs": dsHeader + deep(100000) + "]}",
		"nested in range":     dsHeader + dsRecord("A", "akismet", deep(50000)) + "]}",
		"dup header key":      `{"format":"fleetrune-advisories","format":"fleetrune-advisories","version":"1.0"}`,
		"dup record key":      dsHeader + strings.Replace(rec, `"slug":"akismet"`, `"slug":"akismet","slug":"other"`, 1) + "]}",
		"dup range key":       dsHeader + dsRecord("A", "akismet", `{"from":"","from":"1","from_inclusive":true,"to":"9","to_inclusive":true}`) + "]}",
		"header after recs":   dsHeader + rec + `],"format":"x"}`,
		"trailing data":       dsHeader + rec + `]}{"x":1}`,
		"two documents":       dsHeader + rec + "]}\n" + dsHeader + rec + "]}",
		"huge number":         dsHeader + strings.Replace(rec, `"cvss":null`, `"cvss":1e400`, 1) + "]}",
		"huge digits":         dsHeader + strings.Replace(rec, `"cvss":null`, `"cvss":`+strings.Repeat("9", 100000), 1) + "]}",
		"negative cvss":       dsHeader + strings.Replace(rec, `"cvss":null`, `"cvss":-0.1`, 1) + "]}",
		"NaN":                 dsHeader + strings.Replace(rec, `"cvss":null`, `"cvss":NaN`, 1) + "]}",
		"Infinity":            dsHeader + strings.Replace(rec, `"cvss":null`, `"cvss":Infinity`, 1) + "]}",
		"count claim 2^31":    strings.Replace(dsHeader, `"records":[`, `"record_count":2147483648,"records":[`, 1) + "]}",
		"records not array":   strings.Replace(dsHeader, `"records":[`, `"records":{`, 1) + "}}",
		"huge string":         dsHeader + strings.Replace(rec, `"title":"t"`, `"title":"`+strings.Repeat("A", 10<<20)+`"`, 1) + "]}",
		"huge key":            `{"` + strings.Repeat("k", 10<<20) + `":1}`,
		"1M ranges":           dsHeader + dsRecord("A", "akismet", strings.TrimSuffix(strings.Repeat(dsRange("1", "2")+",", 1000000), ",")) + "]}",
		"1025 ranges":         dsHeader + dsRecord("A", "akismet", strings.TrimSuffix(strings.Repeat(dsRange("1", "2")+",", 1025), ",")) + "]}",
		"bad slug":            dsHeader + dsRecord("A", "../etc", dsRange("", "9")) + "]}",
		"control in id":       dsHeader + dsRecord("A\\u001b[31m", "akismet", dsRange("", "9")) + "]}",
		"bad version bound":   dsHeader + dsRecord("A", "akismet", dsRange("", "1 OR 1=1")) + "]}",
		"long version bound":  dsHeader + dsRecord("A", "akismet", dsRange("", strings.Repeat("1", 65))) + "]}",
		"wrong format":        strings.Replace(dsHeader, "fleetrune-advisories", "other", 1) + "]}",
		"version 2.0":         strings.Replace(dsHeader, `"version":"1.0"`, `"version":"2.0"`, 1) + "]}",
		"missing attribution": strings.Replace(dsHeader, `"attribution":"x",`, "", 1) + "]}",
		"control-only attr":   strings.Replace(dsHeader, `"attribution":"x"`, "\"attribution\":\"\\u001b\\u009b\u202e\"", 1) + "]}",
		"bad timestamp":       strings.Replace(dsHeader, "2026-12-15T00:00:00Z", "2026-13-45T99:00:00Z", 1) + "]}",
		"unknown field":       dsHeader + strings.Replace(rec, `"title":"t"`, `"title":"t","x":1`, 1) + "]}",
	}
	dir := t.TempDir()
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".json")
			if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			r := run(t, runOpts{}, scanBin, "scan", site, "--advisories="+p, "--format=json")
			if r.timedOut || r.code != 2 {
				t.Fatalf("%s", r)
			}
			if len(r.stdout) != 0 {
				t.Errorf("stdout not empty: %q", trim(r.stdout, 100))
			}
			if r.maxRSS > 128<<20 {
				t.Errorf("peak RSS %d MiB > 128 MiB", r.maxRSS>>20)
			}
			if bytes.Contains(r.stderr, []byte("AAAA")) || bytes.Contains(r.stderr, []byte("kkkk")) || bytes.Contains(r.stderr, []byte("OR 1=1")) {
				t.Errorf("stderr echoes dataset content: %s", trim(r.stderr, 200))
			}
			assertTerminalSafe(t, "stderr", r.stderr, false)
			// The fetcher's inspect command reads the same format.
			ri := run(t, runOpts{}, fetchBin, "inspect", p)
			if ri.timedOut || ri.code == 0 || ri.code > 5 || len(ri.stdout) != 0 {
				t.Errorf("inspect: %s stdout=%q", ri, trim(ri.stdout, 100))
			}
			assertTerminalSafe(t, "inspect stderr", ri.stderr, false)
		})
	}
}

// TestDatasetSuppressionIsResidualRisk documents that a dataset is trusted
// for what it says: one that leaves out what is known gives "no known
// vulnerabilities" (exit 0). Only a dataset with nothing at all is refused.
// Integrity is the user's responsibility;
// docs/security/threat-model.md lists it as a residual risk.
func TestDatasetSuppressionIsResidualRisk(t *testing.T) {
	site := copySite(t, "standard")
	p := filepath.Join(t.TempDir(), "cut.json")
	header := strings.Replace(dsHeader, "2026-12-15T00:00:00Z", clocktest.Now().Format(time.RFC3339), 1)
	writeFile(t, p, header+`{"id":"other","type":"plugin","slug":"not-installed-anywhere","title":"x","cve":null,"cvss":null,"severity":"high","affected":[{"from":"","from_inclusive":false,"to":"9","to_inclusive":true}],"fixed_versions":[],"reference":""}]}`)
	if r := scan(t, site, "--advisories="+p, "--format=json"); r.code != 0 {
		t.Fatalf("%s", r)
	}
	writeFile(t, p, header+"]}")
	if r := scan(t, site, "--advisories="+p, "--format=json"); r.code != 2 || len(r.stdout) != 0 {
		t.Errorf("nothing at all: %s", r)
	}
	doc, err := os.ReadFile(filepath.Join(repoRoot, "docs", "security", "threat-model.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(doc, []byte("it can suppress or invent findings")) {
		t.Error("docs/security/threat-model.md no longer states that a tampered dataset can suppress findings")
	}
}

// TestVersionCompareStress feeds CompareVersions its worst inputs through
// the binary: 64-digit runs and alternating digit/letter versions in 1024
// ranges per record, against one installed component. The check must finish:
// neither the comparison budget nor the scan deadline may stop it.
func TestVersionCompareStress(t *testing.T) {
	site := copySite(t, "standard")
	long := strings.Repeat("9", 63) + "8"
	alt := strings.Repeat("1a", 32)
	var ranges []string
	for i := 0; i < 1024; i++ {
		if i%2 == 0 {
			ranges = append(ranges, dsRange(long, strings.Repeat("9", 64)))
		} else {
			ranges = append(ranges, dsRange("0."+alt[:60], alt))
		}
	}
	var b strings.Builder
	b.WriteString(dsHeader)
	for i := 0; i < 200; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(dsRecord(fmt.Sprintf("R%d", i), "akismet", strings.Join(ranges, ",")))
	}
	b.WriteString("]}")
	p := filepath.Join(t.TempDir(), "stress.json")
	writeFile(t, p, b.String())
	// akismet gets a pathological installed version too.
	writeFile(t, filepath.Join(site, "wp-content", "plugins", "akismet", "akismet.php"), pluginHeader("Akismet", strings.Repeat("1a", 32)))
	r := run(t, runOpts{}, scanBin, "scan", site, "--advisories="+p, "--format=json")
	if r.timedOut || (r.code != 0 && r.code != 1) {
		t.Fatalf("%s", r)
	}
	t.Logf("204,800 ranges x 1 component: %s, %d MiB, dataset %d MiB", r.elapsed.Round(time.Millisecond), r.maxRSS>>20, b.Len()>>20)
	if st, reason := parseInv(t, r.stdout).check("advisories"); st == "failed" {
		t.Errorf("advisories check failed (%s): the comparisons hit a limit", reason)
	}
}

// TestMatchingIsBounded: a hostile site with many plugin files that share
// one slug, combined with a hostile dataset with many ranges for that slug,
// makes the matching work multiplicative (files x records x ranges).
//
// The bound is a budget of version comparisons, not a speed, so the test
// checks the budget: one dataset, whose work for a single version is small
// and for 500 distinct versions is over policy.MaxMatchComparisons. Files
// that share a version are compared once and the check completes; files with
// distinct versions use up the budget and the check fails closed, with no
// findings. The scan deadline is the second bound and may come first on a
// very slow machine; either way the check must not report a clean result.
func TestMatchingIsBounded(t *testing.T) {
	const entries, records, ranges = 500, 50, 1024
	one := 2 * records * ranges
	if one*10 > policy.MaxMatchComparisons || one*entries <= policy.MaxMatchComparisons {
		t.Fatalf("test sizes no longer straddle the budget: %d and %d comparisons, budget %d", one, one*entries, policy.MaxMatchComparisons)
	}
	// The ranges never match, so the findings limit plays no part.
	rs := strings.TrimSuffix(strings.Repeat(dsRange("0.1", "0.2")+",", ranges), ",")
	var b strings.Builder
	b.WriteString(dsHeader)
	for i := 0; i < records; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(dsRecord(fmt.Sprintf("R%d", i), "multi", rs))
	}
	b.WriteString("]}")
	p := filepath.Join(t.TempDir(), "mult.json")
	writeFile(t, p, b.String())

	scanWith := func(version func(i int) string) (result, inventory) {
		site := copySite(t, "standard")
		for i := 0; i < entries; i++ {
			writeFile(t, filepath.Join(site, "wp-content", "plugins", "multi", fmt.Sprintf("e%04d.php", i)), pluginHeader("M", version(i)))
		}
		r := run(t, runOpts{}, scanBin, "scan", site, "--advisories="+p, "--max-advisory-age=3650d", "--format=json")
		if r.timedOut {
			t.Fatalf("%s", r)
		}
		return r, parseInv(t, r.stdout)
	}
	r, inv := scanWith(func(int) string { return "1.5" })
	if st, reason := inv.check("advisories"); r.code != 0 || st != "ok" {
		t.Errorf("shared version: advisories %s/%s, want ok: %s", st, reason, r)
	}
	r, inv = scanWith(func(i int) string { return fmt.Sprintf("1.%d", i) })
	st, reason := inv.check("advisories")
	if r.code != 1 || st != "failed" || (reason != "limit_reached" && reason != "deadline_exceeded") {
		t.Errorf("distinct versions: advisories %s/%s, want failed with limit_reached or deadline_exceeded: %s", st, reason, r)
	}
	if !bytes.Contains(r.stdout, []byte(`"findings": null`)) {
		t.Error("distinct versions: findings must be null when the check did not finish")
	}
	t.Logf("distinct versions: %s/%s in %s", st, reason, r.elapsed.Round(time.Millisecond))
}
