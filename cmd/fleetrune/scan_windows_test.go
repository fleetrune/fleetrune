//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindowsScan(t *testing.T) {
	dir, err := filepath.Abs(sites + "/standard")
	if err != nil {
		t.Fatal(err)
	}
	r := runCmd("scan", dir, "--format=json")
	if r.code != 0 || !strings.Contains(r.stdout, "6.7.1") || strings.Contains(r.stdout, secret) {
		t.Fatalf("scan: %d %s", r.code, r.stderr)
	}
	ds, err := filepath.Abs(sample)
	if err != nil {
		t.Fatal(err)
	}
	r = runCmd("scan", dir, "--advisories="+filepath.Join(t.TempDir(), "missing.json"))
	if r.code != 2 || r.stdout != "" {
		t.Fatalf("missing dataset: %d %s", r.code, r.stderr)
	}
	r = runCmd("scan", dir, "--advisories="+ds, "--format=json")
	if r.code != 1 || !strings.Contains(r.stdout, "CVE-") {
		t.Fatalf("with advisories: %d %s", r.code, r.stderr)
	}
	r = runCmd("scan", strings.ToUpper(dir), "--advisories="+filepath.Join(dir, "wp-includes", "version.php"))
	if r.code != 2 || !strings.Contains(r.stderr, "outside") {
		t.Fatalf("inside: %d %s", r.code, r.stderr)
	}
	r = runCmd("scan", t.TempDir())
	if r.code != exitLayout || strings.Contains(r.stderr, "scan-all") {
		t.Fatalf("empty site: %d %s", r.code, r.stderr)
	}
	for _, p := range []string{"a:b", "NUL", "..", "a/COM1.php"} {
		if r := runCmd("scan", dir, "--core-dir="+p); r.code != 2 {
			t.Errorf("override %q: %d", p, r.code)
		}
	}
}

func TestWindowsScanAllRefused(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	for _, opt := range []string{"--offline", "--dry-run", "--missing"} {
		r := runCmd("scan-all", "--out="+out, sites+"/standard", opt)
		if r.code != 4 || r.stdout != "" || !strings.Contains(r.stderr, "Windows") {
			t.Errorf("%s: %d %s", opt, r.code, r.stderr)
		}
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Error("output directory created")
	}
}
