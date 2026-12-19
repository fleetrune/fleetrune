package integration

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var scanTime = regexp.MustCompile(`"collected_at": "[^"]*"`)

// The views over saved scans keep the two plugins of one name apart too. What
// changed on one of them is never hidden behind the other.
func TestTwoPluginsOfOneNameInFleetViews(t *testing.T) {
	needScan(t)
	dir := t.TempDir()
	ds := filepath.Join(dir, "advisories.json")
	writeFile(t, ds, `{"format":"fleetrune-advisories","version":"1.0","source":"test","feed_updated_at":null,"fetched_at":"2026-12-15T00:00:00Z","attribution":"x","records":[
{"id":"old-one","type":"plugin","slug":"foo","title":"Only the old version","cve":null,"cvss":null,"severity":"high","affected":[{"from":"","from_inclusive":false,"to":"2.0","to_inclusive":false}],"fixed_versions":["2.0"],"reference":""},
{"id":"all","type":"plugin","slug":"foo","title":"Every version","cve":null,"cvss":null,"severity":"high","affected":[{"from":"","from_inclusive":false,"to":"","to_inclusive":false}],"fixed_versions":[],"reference":""}]}`)
	// A state is "NORMAL/MUST-USE": a version, "?" without one, "-" not there.
	scanned := map[string]string{}
	folder := func(state string) string {
		if d, ok := scanned[state]; ok {
			return d
		}
		d := filepath.Join(dir, fmt.Sprint("state", len(scanned)))
		scanned[state] = filepath.Join(d, "inv")
		src := filepath.Join(d, "site")
		emptySite(t, src)
		normal, must, _ := strings.Cut(state, "/")
		for where, v := range map[string]string{"plugins": normal, "mu-plugins": must} {
			if v != "-" {
				writeFile(t, filepath.Join(src, "wp-content", where, "foo.php"), pluginHeader(strings.TrimSuffix(v, "?")))
			}
		}
		r := scan(t, src, "--label=acme", "--advisories="+ds, "--max-advisory-age=3650d", "--format=json")
		if r.code > 1 {
			t.Fatalf("%s: exit %d: %s", state, r.code, r.stderr)
		}
		// All at one time: the test compares in every order.
		writeFile(t, filepath.Join(scanned[state], "acme.json"), scanTime.ReplaceAllString(r.stdout, `"collected_at": "2026-12-16T00:00:00Z"`))
		return scanned[state]
	}
	names := func(list any) string {
		var out []string
		for _, f := range list.([]any) {
			f := f.(map[string]any)
			out = append(out, fmt.Sprint(f["advisory_id"], " ", f["installed_version"]))
		}
		slices.Sort(out)
		return strings.Join(out, ", ")
	}

	for _, tc := range []struct{ state, want string }{
		{"1.0/3.0", "1.0 2, 3.0 1"},
		{"1.0/-", "1.0 2"},
		{"1.0/1.0", "1.0 2, 1.0 2"},
		{"1.0/?", "1.0 2, <nil> undetermined"},
		{"?/3.0", "<nil> undetermined, 3.0 1"},
		{"?/?", "<nil> undetermined, <nil> undetermined"},
	} {
		r := fleetrune(t, "fleet", "find", "foo", folder(tc.state), "--format=json")
		var got []string
		for _, h := range decodeOne(t, r.stdout)["hits"].([]any) {
			h := h.(map[string]any)
			s := fmt.Sprint(h["version"], " ", h["findings"])
			if h["undetermined"].(bool) {
				s = fmt.Sprint(h["version"], " undetermined")
				if h["findings"] != nil {
					t.Errorf("%s: findings %v of an undetermined hit", tc.state, h["findings"])
				}
			}
			got = append(got, s)
		}
		if s := strings.Join(got, ", "); s != tc.want {
			t.Errorf("find %s: %s, want %s", tc.state, s, tc.want)
		}
	}

	for _, tc := range []struct {
		before, after             string
		new, resolved, unresolved string
		less                      bool // --fail-on=critical, which no finding meets, ends with 1
	}{
		{"-/3.0", "1.0/3.0", "all 1.0, old-one 1.0", "", "", false},
		{"1.0/-", "1.0/1.0", "all 1.0, old-one 1.0", "", "", false},
		{"1.0/3.0", "-/3.0", "", "all 1.0, old-one 1.0", "", false},
		{"1.0/3.0", "3.0/3.0", "", "old-one 1.0", "", false},
		{"1.0/3.0", "3.0/1.0", "old-one 1.0", "old-one 1.0", "", false},
		{"1.0/-", "-/1.0", "", "", "", false}, // moved to the other folder
		{"3.0/1.0", "?/1.0", "", "", "all 3.0", true},
		{"1.0/3.0", "1.0/?", "", "", "all 3.0", true},
		{"?/1.0", "3.0/1.0", "all 3.0", "", "", false},
		{"1.0/?", "3.0/?", "", "old-one 1.0", "", false},
		{"?/1.0", "?/3.0", "", "old-one 1.0", "", false},
		{"?/1.0", "1.0/?", "all 1.0, old-one 1.0", "", "all 1.0, old-one 1.0", true},
		{"?/1.0", "?/?", "", "", "all 1.0, old-one 1.0", true},
		{"?/?", "1.0/?", "all 1.0, old-one 1.0", "", "", false},
		{"1.0/1.0", "3.0/1.0", "", "", "", false}, // the other one still has both
		{"1.0/1.0", "?/1.0", "", "", "all 1.0, old-one 1.0", true},
	} {
		name := tc.before + " to " + tc.after
		b, a := folder(tc.before), folder(tc.after)
		d := decodeOne(t, fleetrune(t, "fleet", "diff", filepath.Join(b, "acme.json"), filepath.Join(a, "acme.json"), "--format=json").stdout)
		if n, r, u := names(d["findings_new"]), names(d["findings_resolved"]), names(d["findings_unconfirmed"]); n != tc.new || r != tc.resolved || u != tc.unresolved {
			t.Errorf("%s: new [%s] resolved [%s] unconfirmed [%s]", name, n, r, u)
		}
		r := fleetrune(t, "fleet", "diff", b, a, "--fail-on=critical")
		if want := map[bool]int{true: 1}[tc.less]; r.code != want {
			t.Errorf("%s: exit %d, want %d: %s", name, r.code, want, r.stderr)
		}
	}

	// People can tell which of the two is meant.
	r := fleetrune(t, "fleet", "findings", folder("1.0/3.0"))
	if !strings.Contains(r.stdout, "acme 1.0/3.0") || strings.Contains(r.stdout, "several files") ||
		!strings.Contains(r.stdout, "foo (plugin) and foo (must-use plugin) · no fix listed") ||
		!strings.Contains(r.stdout, "foo (plugin) · fixed in 2.0") {
		t.Errorf("findings:\n%s", r.stdout)
	}
	if r = fleetrune(t, "fleet", "diff", folder("3.0/1.0"), folder("?/?")); !strings.Contains(strings.Join(strings.Fields(r.stdout), " "), "foo (plugin) has no usable version, foo (must-use plugin) has no usable version") {
		t.Errorf("diff:\n%s", r.stdout)
	}
	// The same change of both is one row, with the site once.
	if r = fleetrune(t, "fleet", "diff", folder("1.0/1.0"), folder("3.0/3.0")); strings.Count(r.stdout, "acme") != 2 || strings.Contains(r.stdout, "acme, acme") {
		t.Errorf("diff:\n%s", r.stdout)
	}
}
