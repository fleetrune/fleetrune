package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/brief"
	"github.com/fleetrune/fleetrune/internal/fleet"
)

// Each copy has five vulnerabilities, two exploited. More main files
// give more inventory records but must never increase either count.
func TestCountsAcrossViews(t *testing.T) {
	if !scanSupportedNoSkip() {
		t.Skip("needs scan-all")
	}
	for _, size := range []int{1, 4} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			dir := t.TempDir()
			out := filepath.Join(dir, "out")
			args := []string{"scan-all", "--out=" + out, "--advisories=" + sample, "--exploited=" + exploitedData, "--fail-on=low"}
			for i := range size {
				root := filepath.Join(dir, fmt.Sprintf("shop%d", i))
				if err := os.CopyFS(root, os.DirFS(sites+"/standard")); err != nil {
					t.Fatal(err)
				}
				for j := range i {
					file := filepath.Join(root, "wp-content/plugins/agency-tools", fmt.Sprintf("extra%d.php", j))
					if err := os.WriteFile(file, []byte("<?php\nPlugin Name: Tools\nVersion: 2.0.0\n"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				args = append(args, root)
			}
			batch := runCmd(args...)
			if batch.code != exitThreshold {
				t.Fatal(batch.stderr)
			}
			if n := strings.Count(batch.stdout, "5 possible known vulnerabilities, 2 known to be exploited"); n != size {
				t.Errorf("%d sites with the right status line, want %d", n, size)
			}
			for i := range size {
				label := fmt.Sprintf("shop%d", i)
				scan := runCmd("scan", filepath.Join(dir, label), "--advisories="+sample, "--exploited="+exploitedData, "--fail-on=low")
				has(t, "threshold", scan.stderr, "5 possible known vulnerabilities at or above low")
				saved := filepath.Join(out, label+".json")
				for _, r := range []string{scan.stdout, runCmd("report", saved).stdout} {
					has(t, label, r, "5 possible known vulnerabilities in 4 components", "2 findings are known to be exploited")
				}
				data, err := os.ReadFile(saved)
				if err != nil || strings.Count(string(data), `"advisory_id": "00000000-0000-4000-8000-000000000010"`) != 2+i {
					t.Fatalf("lost entry files for %s: %v", label, err)
				}
			}
			list := runCmd("fleet", "findings", out, "--fail-on=low")
			has(t, "threshold", list.stderr, fmt.Sprintf("%d findings at or above low", 5*size))
			for name, s := range map[string]string{"scan-all": batch.stdout, "summary": runCmd("fleet", "summary", out).stdout, "findings": list.stdout, "by site": runCmd("fleet", "findings", out, "--by=site").stdout} {
				has(t, name, s, fmt.Sprintf("%d possible known vulnerabilities", 5*size), fmt.Sprintf("%d findings are known to be exploited", 2*size))
			}
			var summary fleet.FleetSummary
			if err := json.Unmarshal([]byte(runCmd("fleet", "summary", out, "--format=json").stdout), &summary); err != nil {
				t.Fatal(err)
			}
			counts := summary.Totals
			if counts.Findings.Total() != 5*size || counts.Findings.High != size || counts.KnownExploited != 2*size {
				t.Errorf("summary: %+v", counts)
			}
			for _, c := range summary.TopComponents {
				if c.Slug == "agency-tools" && (c.Findings != size || c.KnownExploited != size) {
					t.Errorf("component: %+v", c)
				}
			}
			rows, err := csv.NewReader(strings.NewReader(runCmd("fleet", "summary", out, "--format=csv").stdout)).ReadAll()
			if err != nil || len(rows) != size+1 {
				t.Fatal(rows, err)
			}
			for _, r := range rows[1:] {
				if strings.Join(r[5:10], ",") != "1,1,2,1,0" {
					t.Error(r)
				}
			}
			b, err := brief.Decode([]byte(runCmd("fleet", "brief", out).stdout))
			if err != nil {
				t.Fatal(err)
			}
			if b.Totals.Open != 5*size || b.Totals.OpenBySeverity.High != size || b.Totals.KnownExploited != 2*size {
				t.Errorf("brief: %+v", b.Totals)
			}
		})
	}
}
