package integration

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A plugin in one file and a must-use plugin of the same name have the same
// slug and entry ID. Such a site is scanned like any other, each of the two
// is compared with its own version, and its inventory can be used everywhere.
func TestTwoPluginsOfOneName(t *testing.T) {
	needScan(t)
	dir := t.TempDir()
	src := filepath.Join(dir, "site")
	emptySite(t, src)
	plugin := func(where, version string) {
		writeFile(t, filepath.Join(src, "wp-content", where, "foo.php"), pluginHeader(version))
	}
	ds := filepath.Join(dir, "advisories.json")
	writeFile(t, ds, `{"format":"fleetrune-advisories","version":"1.0","source":"test","feed_updated_at":null,"fetched_at":"2026-12-15T00:00:00Z","attribution":"x","records":[
{"id":"old-one","type":"plugin","slug":"foo","title":"Only the old version","cve":null,"cvss":null,"severity":"high","affected":[{"from":"","from_inclusive":false,"to":"2.0","to_inclusive":false}],"fixed_versions":["2.0"],"reference":""},
{"id":"every-version","type":"plugin","slug":"foo","title":"Every version","cve":null,"cvss":null,"severity":"high","affected":[{"from":"","from_inclusive":false,"to":"","to_inclusive":false}],"fixed_versions":[],"reference":""}]}`)
	accepted := filepath.Join(dir, "accepted.json")
	var entries []string
	for _, id := range []string{"old-one", "every-version"} {
		entries = append(entries, fmt.Sprintf(`{"advisory_id":%q,"component_type":"plugin","slug":"foo","reason":"Checked by hand.","expires":%q}`, id, time.Now().UTC().AddDate(0, 1, 0).Format(time.DateOnly)))
	}
	writeFile(t, accepted, `{"format":"fleetrune-accepted","version":"1.0","accepted":[`+strings.Join(entries, ",")+`]}`)

	for _, tc := range []struct {
		name, normal, must string
		want               string // the findings
		covers             string
	}{
		{"must-use one is old", "3.0", "1.0", "every-version 1.0, every-version 3.0, old-one 1.0", "entry 2 (plugin foo, every-version) covers 2 installed components"},
		{"must-use one is new", "1.0", "3.0", "every-version 1.0, every-version 3.0, old-one 1.0", "entry 2 (plugin foo, every-version) covers 2 installed components"},
		{"the same version", "1.0", "1.0", "every-version 1.0, old-one 1.0", "entry 1 (plugin foo, old-one) covers 2 installed components"},
		{"one without a version", "1.0", "", "every-version 1.0, old-one 1.0", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plugin("plugins", tc.normal)
			plugin("mu-plugins", tc.must)
			args := []string{src, "--label=acme", "--advisories=" + ds, "--max-advisory-age=3650d", "--fail-on=high"}
			r := scan(t, append(args, "--format=json")...)
			if r.code != 5 {
				t.Fatalf("exit %d: %s", r.code, r.stderr)
			}
			var got []string
			for _, f := range decodeOne(t, r.stdout)["findings"].([]any) {
				f := f.(map[string]any)
				got = append(got, fmt.Sprint(f["advisory_id"], " ", f["installed_version"]))
			}
			if s := strings.Join(got, ", "); s != tc.want {
				t.Errorf("findings %s, want %s", s, tc.want)
			}
			file := filepath.Join(dir, "inv", "acme.json")
			writeFile(t, file, r.stdout)
			for _, a := range [][]string{{"validate", file}, {"report", file}, {"report", file, "--format=markdown"}, {"fleet", "findings", filepath.Dir(file)}} {
				if r := fleetrune(t, a...); r.code > 1 || r.stdout == "" {
					t.Errorf("%v: exit %d: %s", a, r.code, r.stderr)
				}
			}
			// Text and Markdown show each of the two with its own findings.
			for _, f := range []string{"text", "markdown"} {
				r := scan(t, append(args, "--format="+f)...)
				if r.code != 5 || !strings.Contains(r.stdout, "Only the old version") {
					t.Errorf("%s: exit %d\n%s", f, r.code, r.stdout)
				}
			}
			// Accepted, both findings stop counting; the warning names both plugins.
			r = scan(t, append(args, "--accepted="+accepted, "--format=json")...)
			if want := map[bool]int{true: 1, false: 0}[tc.must == ""]; r.code != want || !strings.Contains(r.stderr, tc.covers) || tc.covers == "" && strings.Contains(r.stderr, "covers") {
				t.Errorf("accepted: exit %d: %s", r.code, r.stderr)
			}
			writeFile(t, file, r.stdout)
			u := runBin(t, uploadBin, runOpts{env: cleanEnv(), dir: dir}, file, "--site=01jfz3k8r2x9q4m7v6c5b1n0ta", "--url=http://127.0.0.1:9", "--remove-reasons", "--print-body")
			if u.code != 0 || len(decodeOne(t, u.stdout)["findings"].([]any)) != len(got) || strings.Contains(u.stdout, "Checked by hand") {
				t.Errorf("uploader: exit %d: %s\n%s", u.code, u.stderr, u.stdout)
			}
		})
	}
}
