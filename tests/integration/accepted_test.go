package integration

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A-20: a finding nobody can fix can be accepted until a date. It never
// leaves a report, and once the date has passed it counts again. The binary
// uses the real clock, so the dates are relative to today and far from the
// boundary; the boundary itself is tested with a fixed clock in cmd/fleetrune.
func TestA20AcceptedFindings(t *testing.T) {
	needScan(t)
	dir := t.TempDir()
	ds := filepath.Join(dir, "advisories.json")
	// One medium advisory without a fix for every WordPress version, as
	// every real site has.
	writeFile(t, ds, `{"format":"fleetrune-advisories","version":"1.0","source":"test","feed_updated_at":null,"fetched_at":"2026-12-15T00:00:00Z","attribution":"x","records":[
{"id":"00000000-0000-4000-8000-0000000000aa","type":"core","slug":"wordpress","title":"Finding without a fix","cve":"CVE-2026-90099","cvss":5.4,"severity":"medium",`+
		`"affected":[{"from":"","from_inclusive":false,"to":"","to_inclusive":false}],"fixed_versions":[],"reference":""}]}`)
	file := func(name, expires string) string {
		p := filepath.Join(dir, name)
		writeFile(t, p, fmt.Sprintf(`{"format":"fleetrune-accepted","version":"1.0","accepted":[
{"advisory_id":"00000000-0000-4000-8000-0000000000aa","component_type":"core","slug":"wordpress","reason":"No fix exists. Reviewed by the web team.","expires":%q}]}`, expires))
		return p
	}
	now := time.Now().UTC()
	current, expired := file("current.json", now.AddDate(0, 1, 0).Format(time.DateOnly)), file("expired.json", now.AddDate(0, -1, 0).Format(time.DateOnly))
	src := copySite(t, "standard")
	before := snapshot(t, src)

	inv := filepath.Join(dir, "inv")
	for _, c := range []struct {
		name, accepted string
		code           int
		marks          []string
	}{
		{"none", "", 5, nil},
		{"current", current, 0, []string{"No fix exists. Reviewed by the web team.", now.AddDate(0, 1, 0).Format(time.DateOnly)}},
		{"expired", expired, 5, []string{now.AddDate(0, -1, 0).Format(time.DateOnly)}},
	} {
		for _, f := range []string{"text", "markdown", "json"} {
			args := []string{src, "--label=acme", "--advisories=" + ds, "--max-advisory-age=3650d", "--fail-on=medium", "--format=" + f}
			if c.accepted != "" {
				args = append(args, "--accepted="+c.accepted)
			}
			r := scan(t, args...)
			if r.code != c.code {
				t.Errorf("%s %s: exit %d, want %d: %s", c.name, f, r.code, c.code, r.stderr)
			}
			for _, want := range append([]string{"CVE-2026-90099"}, c.marks...) {
				if !strings.Contains(r.stdout, want) {
					t.Errorf("%s %s: output lacks %q", c.name, f, want)
				}
			}
			if f == "json" {
				writeFile(t, filepath.Join(inv, c.name+".json"), r.stdout)
			}
		}
	}
	if d := diffSnapshots(before, snapshot(t, src)); len(d) > 0 {
		t.Errorf("the site changed: %v", d)
	}

	p := func(n string) string { return filepath.Join(inv, n+".json") }
	if r := fleetrune(t, "validate", inv); r.code != 0 {
		t.Errorf("validate: exit %d %s", r.code, r.stderr)
	}
	for _, f := range []string{"text", "markdown", "json", "csv"} {
		if r := fleetrune(t, "fleet", "findings", p("current"), "--fail-on=medium", "--format="+f); r.code != 0 || !strings.Contains(r.stdout, "CVE-2026-90099") {
			t.Errorf("fleet findings %s: exit %d %s", f, r.code, r.out())
		}
	}
	if r := fleetrune(t, "fleet", "findings", inv, "--fail-on=medium"); r.code != 5 {
		t.Errorf("fleet findings of all three: exit %d", r.code)
	}
	for _, c := range []struct{ a, b, want string }{
		{"none", "current", "finding_accepted"}, {"current", "expired", "acceptance_expired"}, {"current", "none", "acceptance_withdrawn"},
	} {
		if r := fleetrune(t, "fleet", "diff", p(c.a), p(c.b), "--format=csv"); r.code != 0 || !strings.Contains(r.stdout, c.want) {
			t.Errorf("diff %s -> %s: exit %d, want %s: %s", c.a, c.b, r.code, c.want, r.out())
		}
	}

	// scan-all gives the same inventory, and the same gate.
	out := filepath.Join(dir, "out")
	r := fleetrune(t, "scan-all", "--out="+out, "--advisories="+ds, "--max-advisory-age=3650d", "--fail-on=medium", "--accepted="+current, src)
	if r.code != 0 || !strings.Contains(r.stdout, "1 accepted") {
		t.Errorf("scan-all: exit %d %s", r.code, r.out())
	}
	b, err := os.ReadFile(filepath.Join(out, "standard.json"))
	if err != nil {
		t.Fatal(err)
	}
	if v := decodeOne(t, string(b)); v["schema_version"] != "1.1" {
		t.Errorf("scan-all wrote schema_version %v", v["schema_version"])
	}
}
