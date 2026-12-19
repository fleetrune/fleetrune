package main

import (
	"archive/zip"
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/feed"
)

const kevSample = "../../testdata/advisories/cisa-kev-sample.json"

// osvSample returns the synthetic OSV records as the ZIP file OSV serves.
func osvSample(t *testing.T) []byte {
	t.Helper()
	files, err := filepath.Glob("../../testdata/advisories/osv-sample/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no sample records: %v", err)
	}
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		e, err := w.Create(filepath.Base(f))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// everySource serves all sources from one server. A path in broken answers
// with that status instead.
func everySource(t *testing.T, broken map[string]int) *feed.Client {
	t.Helper()
	wordfence, err := os.ReadFile(sampleFeed)
	if err != nil {
		t.Fatal(err)
	}
	kev, err := os.ReadFile(kevSample)
	if err != nil {
		t.Fatal(err)
	}
	bodies := map[string][]byte{"/wordfence": wordfence, "/osv": osvSample(t), "/kev": kev}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth := r.Header.Get("Authorization"); (auth != "") != (r.URL.Path == "/wordfence") {
			t.Errorf("%s: Authorization %q", r.URL.Path, auth)
		}
		if code := broken[r.URL.Path]; code != 0 {
			w.WriteHeader(code)
			return
		}
		w.Write(bodies[r.URL.Path])
	}))
	t.Cleanup(srv.Close)
	return &feed.Client{HTTPClient: srv.Client(), Endpoints: map[string][]string{
		"wordfence": {srv.URL + "/wordfence"}, "osv-packagist": {srv.URL + "/osv"}, "cisa-kev": {srv.URL + "/kev"},
	}}
}

func names(t *testing.T, dir string) string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return strings.Join(out, " ")
}

func TestFetchEverySource(t *testing.T) {
	dir := t.TempDir()
	r := runCLI(t, everySource(t, nil), secretKey, "fetch", "--source=all", "--out-dir="+dir)
	if r.code != exitOK || names(t, dir) != "cisa-kev.json osv-packagist.json wordfence.json" {
		t.Fatalf("%+v, files %s", r, names(t, dir))
	}
	for _, want := range []string{"Wrote wordfence.json: 15 records from 15 advisories", "Wrote osv-packagist.json: 8 records from 9 advisories; 1 withdrawn left out",
		"Wrote cisa-kev.json: 5 vulnerabilities known to be exploited\nSource: cisa-kev, released 2026-12-14T15:00:00Z, fetched 2026-12-15T10:00:00Z"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, r.stdout)
		}
	}
	for file, want := range map[string]string{"wordfence.json": sampleData, "osv-packagist.json": "../../testdata/advisories/sample-composer-advisories.json", "cisa-kev.json": "../../testdata/advisories/sample-exploited.json"} {
		got, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Fatal(err)
		}
		golden, err := os.ReadFile(want)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(bytes.Replace(got, []byte("2026-12-15T10:00:00Z"), []byte(fetchedTime), 1), golden) {
			t.Errorf("%s differs from %s", file, want)
		}
	}
}

// TestFetchWithoutKey: a source that needs no key works without one, and
// never sees one that happens to be set (checked by the server).
func TestFetchWithoutKey(t *testing.T) {
	for _, key := range []string{"", secretKey} {
		out := filepath.Join(t.TempDir(), "packages.json")
		if r := runCLI(t, everySource(t, nil), key, "fetch", "--source=osv-packagist", "--out="+out); r.code != exitOK {
			t.Errorf("%+v", r)
		}
	}
	// A refusal has nothing to do with a key.
	out := filepath.Join(t.TempDir(), "packages.json")
	r := runCLI(t, everySource(t, map[string]int{"/osv": 403}), "", "fetch", "--source=osv-packagist", "--out="+out)
	if r.code != exitNetwork || strings.Contains(strings.ToLower(r.stderr), "key") || !strings.Contains(r.stderr, "HTTP 403") {
		t.Errorf("%+v", r)
	}
}

// TestFetchOneSourceFails: the others are written, the failed one keeps its
// file, and the exit code and messages say which failed.
func TestFetchOneSourceFails(t *testing.T) {
	for _, tc := range []struct {
		name, key, failed string
		broken            map[string]int
		code              int
		text              string
	}{
		{"no key", "", "wordfence", nil, exitAuth, "error: wordfence: WORDFENCE_API_KEY is not set"},
		{"key refused", secretKey, "wordfence", map[string]int{"/wordfence": 401}, exitAuth, "error: wordfence: the feed rejected the API key (HTTP 401)"},
		{"server error", secretKey, "osv-packagist", map[string]int{"/osv": 500}, exitNetwork, "error: osv-packagist: the feed server reported an error (HTTP 500)"},
		{"both", "", "wordfence, osv-packagist", map[string]int{"/osv": 500}, exitAuth, "2 of 2 sources failed"},
	} {
		dir := t.TempDir()
		for _, f := range []string{"wordfence.json", "osv-packagist.json"} {
			if err := os.WriteFile(filepath.Join(dir, f), []byte("from before"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		r := runCLI(t, everySource(t, tc.broken), tc.key, "fetch", "--source=wordfence,osv-packagist", "--out-dir="+dir)
		if r.code != tc.code || !strings.Contains(r.stderr, tc.text) || !strings.Contains(r.stderr, "sources failed: "+tc.failed+". Their files, if any, are the ones from before.") {
			t.Errorf("%s: %+v", tc.name, r)
		}
		for _, f := range []string{"wordfence", "osv-packagist"} {
			b, err := os.ReadFile(filepath.Join(dir, f+".json"))
			if err != nil {
				t.Fatal(err)
			}
			if kept := string(b) == "from before"; kept != strings.Contains(tc.failed, f) {
				t.Errorf("%s: %s kept=%v", tc.name, f, kept)
			}
		}
	}
}

func TestFetchSourceUsage(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "osv-packagist.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		text string
	}{
		{[]string{"fetch", "--source=all", "--out=" + dir + "/a.json"}, "several sources need --out-dir"},
		{[]string{"fetch", "--source=all"}, "several sources need --out-dir"},
		{[]string{"fetch", "--source=wordfence"}, "--out is required"},
		{[]string{"fetch", "--source=wordfence", "--out=a.json", "--out-dir=" + dir}, "cannot be used together"},
		{[]string{"fetch", "--source=wordfence,wordfence", "--out-dir=" + dir}, "names wordfence twice"},
		{[]string{"fetch", "--source=wordfence,", "--out-dir=" + dir}, "supported: wordfence, osv-packagist, cisa-kev"},
		{[]string{"fetch", "--source=all", "--out-dir=" + dir + "/none"}, "output directory does not exist"},
		{[]string{"fetch", "--source=all", "--out-dir=" + dir}, "osv-packagist.json: output path exists and is not a regular file"},
		{[]string{"convert", "--source=all", "--in=" + sampleFeed, "--out=" + dir + "/a.json"}, "unsupported --source"},
		{[]string{"convert", "--source=osv-packagist", "--in=" + sampleFeed, "--out=" + dir + "/a.json", "--out-dir=" + dir}, "invalid arguments"},
	} {
		r := runCLI(t, everySource(t, nil), secretKey, tc.args...)
		if r.code != exitUsage || !strings.Contains(r.stderr, tc.text) {
			t.Errorf("%v: %+v", tc.args, r)
		}
	}
	if got := names(t, dir); got != "osv-packagist.json" {
		t.Errorf("files were written: %s", got)
	}
}

func TestConvertAndInspectComposer(t *testing.T) {
	dir := t.TempDir()
	in, out := filepath.Join(dir, "all.zip"), filepath.Join(dir, "packages.json")
	if err := os.WriteFile(in, osvSample(t), 0o600); err != nil {
		t.Fatal(err)
	}
	at, _ := time.Parse(time.RFC3339, fetchedTime)
	if err := os.Chtimes(in, at, at); err != nil {
		t.Fatal(err)
	}
	if r := runCLI(t, nil, "", "convert", "--source=osv-packagist", "--in="+in, "--out="+out); r.code != exitOK {
		t.Fatalf("%+v", r)
	}
	r := runCLI(t, nil, "", "inspect", out)
	for _, want := range []string{"fleetrune-advisories 1.1", "osv-packagist", "Fetched:       2026-12-15T00:00:00Z", "Malicious:     1 record", "By type:\n  composer       8\nBy severity:", "GitHub Advisory Database"} {
		if r.code != exitOK || !strings.Contains(r.stdout, want) {
			t.Errorf("inspect lacks %q: %+v", want, r)
		}
	}
	// The wrong kind of file for the source.
	for src, file := range map[string]string{"osv-packagist": sampleFeed, "wordfence": in} {
		r := runCLI(t, nil, "", "convert", "--source="+src, "--in="+file, "--out="+filepath.Join(dir, "none.json"))
		if r.code != exitInvalid || !strings.Contains(r.stderr, "not in the format of this source") {
			t.Errorf("%s: %+v", src, r)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "none.json")); err == nil {
		t.Error("a file was written")
	}
}

func TestInspectExploited(t *testing.T) {
	const list = "../../testdata/advisories/sample-exploited.json"
	r := runCLI(t, nil, "", "inspect", list)
	want := `File:          sample-exploited.json
Format:        fleetrune-exploited 1.0
Source:        cisa-kev
Released:      2026-12-14T15:00:00Z
Fetched:       2026-12-15T00:00:00Z (age 10h 0m)
               convert without --fetched-at uses the modification time (file date).
Status:        current (fetched within 7 days, released within 30 days)
Entries:       5 vulnerabilities known to be exploited, 2 of them in ransomware campaigns
Newest entry:  added 2026-12-12
Valid:         yes
`
	if r.code != exitOK || r.stdout != want {
		t.Errorf("%+v", r)
	}
	if r := runCLI(t, nil, "", "inspect", "--max-age=1h", list); r.code != exitOK || !strings.Contains(r.stdout, "STALE: fetched more than 1 hour ago") {
		t.Errorf("%+v", r)
	}
	b, err := os.ReadFile(list)
	if err != nil {
		t.Fatal(err)
	}
	damaged := filepath.Join(t.TempDir(), "cisa-kev.json")
	if err := os.WriteFile(damaged, b[:len(b)-20], 0o600); err != nil {
		t.Fatal(err)
	}
	if r := runCLI(t, nil, "", "inspect", damaged); r.code != exitInvalid || r.stdout != "" || !strings.Contains(r.stderr, "cisa-kev.json: the list of known exploited vulnerabilities is not valid JSON, or incomplete") {
		t.Errorf("%+v", r)
	}
}
