package integration

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// scan-all: the one command that writes, and only into --out.
func TestScanAllBinary(t *testing.T) {
	needScan(t)
	base := t.TempDir()
	a := copySite(t, "standard")
	b := copySite(t, "bedrock")
	before := snapshot(t, a)
	out := filepath.Join(base, "out")

	// A missing site does not stop the rest; two directories
	// with one name get the name above as well.
	dup := filepath.Join(base, "x", filepath.Base(a))
	copyTree(t, a, dup)
	r := fleetrune(t, "scan-all", "--out="+out, "--advisories="+sampleDS, a, filepath.Join(base, "missing"), dup, b)
	if r.code != 4 {
		t.Errorf("exit %d, want 4 (one site missing); stderr %q", r.code, r.stderr)
	}
	names := []string{}
	ents, _ := os.ReadDir(out)
	for _, e := range ents {
		names = append(names, e.Name())
		if fi, _ := e.Info(); fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v", e.Name(), fi.Mode().Perm())
		}
	}
	nameA, nameDup := filepath.Base(filepath.Dir(a))+"-"+filepath.Base(a), "x-"+filepath.Base(a)
	want := []string{filepath.Base(b) + ".json", nameA + ".json", nameDup + ".json"}
	if strings.Join(names, ",") != strings.Join(sortStrings(want), ",") {
		t.Errorf("out = %v, want %v", names, sortStrings(want))
	}
	if !strings.Contains(r.stderr, "fleetrune: error: missing: ") || !strings.Contains(r.stdout, "missing: not scanned") {
		t.Errorf("missing site not reported by name: stdout %q stderr %q", r.stdout, r.stderr)
	}
	if c, ok := noControl(r.stdout + r.stderr); !ok || strings.Contains(r.stdout+r.stderr, base) {
		t.Errorf("output has control character %U or an absolute path", c)
	}
	// The written inventories are what fleet reads.
	if f := fleetrune(t, "fleet", "summary", out); f.code != 0 || !strings.Contains(f.stdout, nameDup) {
		t.Errorf("fleet summary of scan-all output: exit %d\n%s", f.code, f.stdout)
	}
	// The sites were not touched.
	if d := diffSnapshots(before, snapshot(t, a)); len(d) > 0 {
		t.Errorf("scan-all changed a site: %v", d)
	}

	// --out inside a site (also through another spelling) is a usage error
	// and creates nothing.
	for _, o := range []string{filepath.Join(a, "inventories"), filepath.Join(a, "wp-content")} {
		if r := fleetrune(t, "scan-all", "--out="+o, a); r.code != 2 || !strings.Contains(r.stderr, "--out is inside a site directory") {
			t.Errorf("--out=%s: exit %d stderr %q", o, r.code, r.stderr)
		}
	}
	if _, err := os.Stat(filepath.Join(a, "inventories")); err == nil {
		t.Error("an output directory was created inside the site")
	}
	if runtime.GOOS == "darwin" {
		// Case-insensitive APFS: another spelling of the same directory.
		upper := filepath.Join(filepath.Dir(a), strings.ToUpper(filepath.Base(a)), "out")
		if r := fleetrune(t, "scan-all", "--out="+upper, a); r.code != 2 {
			t.Errorf("case-folded --out: exit %d stderr %q", r.code, r.stderr)
		}
	}

	// An unwritable --out stops before any scan.
	if os.Geteuid() != 0 {
		ro := filepath.Join(base, "ro")
		os.Mkdir(ro, 0o500)
		t.Cleanup(func() { os.Chmod(ro, 0o700) })
		if r := fleetrune(t, "scan-all", "--out="+ro, a); r.code != 4 || !strings.Contains(r.stderr, "not writable") || r.stdout != "" {
			t.Errorf("unwritable out: exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
		}
	}
}

func sortStrings(s []string) []string {
	out := append([]string{}, s...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}
