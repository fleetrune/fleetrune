package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/buildinfo"
	"github.com/fleetrune/fleetrune/internal/clock/clocktest"
	"github.com/fleetrune/fleetrune/internal/feed"
)

const (
	secretKey   = "wfk-SECRET-1f2e3d4c5b6a"
	sampleFeed  = "../../testdata/advisories/wordfence-sample-feed.json"
	sampleData  = "../../testdata/advisories/sample-advisories.json"
	fetchedTime = "2026-12-15T00:00:00Z"
)

var fixedNow = clocktest.Now()

type result struct {
	code           int
	stdout, stderr string
}

func runCLI(t *testing.T, client *feed.Client, key string, args ...string) result {
	t.Helper()
	var out, errb bytes.Buffer
	e := env{
		getenv: func(k string) string {
			if k == keyEnv {
				return key
			}
			return ""
		},
		stdout: &out, stderr: &errb, now: func() time.Time { return fixedNow }, client: client,
	}
	code := run(args, e)
	return result{code, out.String(), errb.String()}
}

func server(t *testing.T, h http.HandlerFunc) *feed.Client {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	return &feed.Client{Endpoint: srv.URL + "/feed", HTTPClient: srv.Client()}
}

func TestHelpVersionUsage(t *testing.T) {
	r := runCLI(t, nil, "", "--help")
	if r.code != 0 || !strings.Contains(r.stdout, "WORDFENCE_API_KEY") || !strings.Contains(r.stdout, "Integrations") || !strings.Contains(r.stdout, "Examples:") {
		t.Fatalf("help: %+v", r)
	}
	r = runCLI(t, nil, "", "--version")
	if r.code != 0 || r.stdout != "fleetrune-advisories "+buildinfo.Version+"\n" {
		t.Fatalf("version: %+v", r)
	}
	for _, args := range [][]string{
		{}, {"bogus"}, {"fetch"}, {"fetch", "--source=wordfence"}, {"fetch", "--out=x.json"},
		{"fetch", "--source=wpscan", "--out=x.json"}, {"fetch", "--source=wordfence", "--out=x.json", "extra"},
		{"fetch", "--source=wordfence", "--out=x.json", "--timeout=0s"}, {"fetch", "--source=wordfence", "--out=x.json", "--timeout=2h"},
		{"inspect"}, {"inspect", "a", "b"}, {"convert", "--source=wordfence", "--out=x.json"},
	} {
		if r := runCLI(t, nil, secretKey, args...); r.code != exitUsage {
			t.Errorf("%v: code %d, stderr %q", args, r.code, r.stderr)
		}
	}
}

// The key is never accepted as a flag, and a rejected flag value is not echoed.
func TestKeyFlagRejected(t *testing.T) {
	r := runCLI(t, nil, "", "fetch", "--source=wordfence", "--out=x.json", "--key="+secretKey)
	if r.code != exitUsage || strings.Contains(r.stdout+r.stderr, secretKey) {
		t.Fatalf("%+v", r)
	}
	r = runCLI(t, nil, "", "fetch", "--source=wordfence", "--out=x.json", "--api-key", secretKey)
	if r.code != exitUsage || strings.Contains(r.stdout+r.stderr, secretKey) {
		t.Fatalf("%+v", r)
	}
}

func TestFetchNoKey(t *testing.T) {
	out := filepath.Join(t.TempDir(), "a.json")
	r := runCLI(t, nil, "", "fetch", "--source=wordfence", "--out="+out)
	if r.code != exitAuth || !strings.Contains(r.stderr, "WORDFENCE_API_KEY") || !strings.Contains(r.stderr, "Integrations") {
		t.Fatalf("%+v", r)
	}
	r = runCLI(t, nil, "bad key", "fetch", "--source=wordfence", "--out="+out)
	if r.code != exitAuth || strings.Contains(r.stderr, "bad key") {
		t.Fatalf("%+v", r)
	}
}

func TestFetchSuccessThenInspect(t *testing.T) {
	body, err := os.ReadFile(sampleFeed)
	if err != nil {
		t.Fatal(err)
	}
	c := server(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secretKey || !strings.HasPrefix(r.Header.Get("User-Agent"), "fleetrune-advisories/") {
			w.WriteHeader(401)
			return
		}
		w.Write(body)
	})
	dir := t.TempDir()
	out := filepath.Join(dir, "advisories.json")
	r := runCLI(t, c, secretKey, "fetch", "--source=wordfence", "--out="+out, "--timeout=10s")
	if r.code != exitOK || !strings.Contains(r.stdout, "Wrote advisories.json: 15 records from 15 advisories (3 software entries skipped") {
		t.Fatalf("%+v", r)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data)+r.stdout+r.stderr, secretKey) {
		t.Fatal("API key leaked into output")
	}
	if fi, _ := os.Stat(out); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	ri := runCLI(t, nil, "", "inspect", out)
	if ri.code != exitOK {
		t.Fatalf("inspect: %+v", ri)
	}
	for _, want := range []string{"Source:        wordfence", "Fetched:       2026-12-15T10:00:00Z", "Records:       15 (10 with CVE, 14 with a fixed version)",
		"  plugin         9", "  critical       3", "  informational  2 (no severity rating)", "Defiant Inc.", "Valid:         yes", "current"} {
		if !strings.Contains(ri.stdout, want) {
			t.Errorf("inspect output lacks %q:\n%s", want, ri.stdout)
		}
	}
}

// TestKeyNeverLeaks runs fetch against servers that fail in every way, some
// of them echoing the Authorization header back, and checks that the key
// appears in no output and that no dataset file is written.
func TestKeyNeverLeaks(t *testing.T) {
	echo := func(status int, extra map[string]string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			for k, v := range extra {
				w.Header().Set(k, strings.ReplaceAll(v, "KEY", r.Header.Get("Authorization")))
			}
			w.Header().Set("X-Echo", r.Header.Get("Authorization"))
			w.WriteHeader(status)
			io.WriteString(w, "denied for "+r.Header.Get("Authorization"))
		}
	}
	cases := []struct {
		name string
		h    http.HandlerFunc
		code int
	}{
		{"401", echo(401, nil), exitAuth},
		{"403", echo(403, nil), exitAuth},
		{"429", echo(429, map[string]string{"Retry-After": "KEY"}), exitNetwork},
		{"500", echo(500, nil), exitNetwork},
		{"404", echo(404, nil), exitNetwork},
		{"redirect with key", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://evil.invalid/?k="+r.Header.Get("Authorization"), http.StatusFound)
		}, exitNetwork},
		{"invalid body echo", echo(200, nil), exitInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "advisories.json")
			r := runCLI(t, server(t, tc.h), secretKey, "fetch", "--source=wordfence", "--out="+out)
			if r.code != tc.code {
				t.Fatalf("code %d, want %d: %s", r.code, tc.code, r.stderr)
			}
			if strings.Contains(r.stdout+r.stderr, secretKey) || strings.Contains(r.stdout+r.stderr, "evil.invalid") {
				t.Fatalf("leak:\nstdout %q\nstderr %q", r.stdout, r.stderr)
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Fatalf("output written on failure")
			}
			entries, _ := os.ReadDir(filepath.Dir(out))
			if len(entries) != 0 {
				t.Fatalf("leftover files: %v", entries)
			}
		})
	}
}

func TestFetchRefusesBadOutBeforeDownload(t *testing.T) {
	hit := false
	c := server(t, func(w http.ResponseWriter, r *http.Request) { hit = true })
	dir := t.TempDir()
	r := runCLI(t, c, secretKey, "fetch", "--source=wordfence", "--out="+dir)
	if r.code != exitUsage || hit {
		t.Fatalf("dir as --out: %+v hit=%v", r, hit)
	}
	r = runCLI(t, c, secretKey, "fetch", "--source=wordfence", "--out="+filepath.Join(dir, "no", "such.json"))
	if r.code != exitUsage || hit {
		t.Fatalf("missing dir: %+v hit=%v", r, hit)
	}
}

func TestConvertMatchesGolden(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "raw-feed.json")
	b, err := os.ReadFile(sampleFeed)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(in, b, 0o600)
	ft, _ := time.Parse(time.RFC3339, fetchedTime)
	if err := os.Chtimes(in, ft, ft); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "advisories.json")
	r := runCLI(t, nil, "", "convert", "--source=wordfence", "--in="+in, "--out="+out)
	if r.code != exitOK {
		t.Fatalf("%+v", r)
	}
	got, _ := os.ReadFile(out)
	want, _ := os.ReadFile(sampleData)
	if !bytes.Equal(got, want) {
		t.Fatalf("convert output differs from %s", sampleData)
	}
	// A future mtime is clamped to now.
	future := fixedNow.Add(48 * time.Hour)
	os.Chtimes(in, future, future)
	runCLI(t, nil, "", "convert", "--source=wordfence", "--in="+in, "--out="+out)
	got, _ = os.ReadFile(out)
	if !bytes.Contains(got, []byte(`"fetched_at":"2026-12-15T10:00:00Z"`)) {
		t.Fatalf("future mtime not clamped")
	}
}

func TestConvertErrors(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "o.json")
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte(`<html>not json</html>`), 0o600)
	nothing := filepath.Join(dir, "nothing.json")
	os.WriteFile(nothing, []byte(`{}`), 0o600)
	cases := []struct {
		in   string
		code int
	}{
		{filepath.Join(dir, "missing.json"), exitUsage},
		{dir, exitUsage},
		{bad, exitInvalid},
		{nothing, exitInvalid},
	}
	for _, tc := range cases {
		r := runCLI(t, nil, "", "convert", "--source=wordfence", "--in="+tc.in, "--out="+out)
		if r.code != tc.code || strings.Contains(r.stderr, dir) {
			t.Errorf("%s: %+v", tc.in, r)
		}
	}
}

func TestInspectErrorsAndStale(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad\x1b[2J.json")
	os.WriteFile(bad, []byte(`{"format":"other"}`), 0o600)
	r := runCLI(t, nil, "", "inspect", bad)
	if r.code != exitInvalid || strings.Contains(r.stderr, "\x1b") || strings.Contains(r.stderr, dir) {
		t.Fatalf("invalid: %+v", r)
	}
	empty := filepath.Join(dir, "empty.json")
	os.WriteFile(empty, []byte(`{"format":"fleetrune-advisories","version":"1.0","source":"x","feed_updated_at":null,"fetched_at":"2026-12-15T00:00:00Z","attribution":"x","records":[]}`), 0o600)
	if r := runCLI(t, nil, "", "inspect", empty); r.code != exitInvalid || r.stdout != "" || !strings.Contains(r.stderr, "empty.json: the dataset has no records") {
		t.Fatalf("no records: %+v", r)
	}
	r = runCLI(t, nil, "", "inspect", filepath.Join(dir, "missing.json"))
	if r.code != exitUsage || strings.Contains(r.stderr, dir) {
		t.Fatalf("missing: %+v", r)
	}
	var out, errb bytes.Buffer
	code := run([]string{"inspect", sampleData}, env{getenv: os.Getenv, stdout: &out, stderr: &errb,
		now: func() time.Time { return fixedNow.Add(30 * 24 * time.Hour) }})
	if code != exitOK || !strings.Contains(out.String(), "STALE") {
		t.Fatalf("stale: %d %s %s", code, out.String(), errb.String())
	}
}

func TestInspectStalenessRule(t *testing.T) {
	// sample-advisories.json: fetched 2026-12-15T00:00:00Z; its feed was
	// last updated earlier. fixedNow is 2026-12-15T10:00:00Z.
	r := runCLI(t, nil, "", "inspect", sampleData)
	if r.code != 0 {
		t.Fatalf("%+v", r)
	}
	feedStale := strings.Contains(r.stdout, "the feed was last updated more than 7 days ago")
	if !feedStale && !strings.Contains(r.stdout, "Status:        current") {
		t.Errorf("no status line:\n%s", r.stdout)
	}
	r = runCLI(t, nil, "", "inspect", sampleData, "--max-age=30m")
	if r.code != 0 || !strings.Contains(r.stdout, "STALE: fetched") {
		t.Errorf("--max-age=30m after the file: %+v", r)
	}
	r = runCLI(t, nil, "", "inspect", "--max-age=3650d", sampleData)
	if r.code != 0 || !strings.Contains(r.stdout, "Status:        current (fetched and feed updated within 3650 days)") {
		t.Errorf("--max-age=3650d: %+v", r)
	}
	if r := runCLI(t, nil, "", "inspect", sampleData, "--max-age=soon"); r.code != exitUsage || !strings.Contains(r.stderr, "--max-age must be") {
		t.Errorf("bad --max-age: %+v", r)
	}
}

func TestNoArgsAndErrorStyle(t *testing.T) {
	r := runCLI(t, nil, "")
	if r.code != exitUsage || r.stdout != "" || !strings.Contains(r.stderr, "Usage:") || !strings.Contains(r.stderr, "fleetrune-advisories: error: a command is required") {
		t.Errorf("no args: %+v", r)
	}
	r = runCLI(t, nil, "", "frobnicate")
	if r.code != exitUsage || !strings.HasPrefix(r.stderr, "fleetrune-advisories: error: unknown command") || !strings.Contains(r.stderr, "\n  Run 'fleetrune-advisories --help'") {
		t.Errorf("unknown command: %+v", r)
	}
	if strings.Contains(r.stderr, "exit code") {
		t.Errorf("message names the exit code: %q", r.stderr)
	}
}

func TestInspectTruncatedDataset(t *testing.T) {
	data, err := os.ReadFile(sampleData)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "cut.json")
	os.WriteFile(p, data[:len(data)/2], 0o600)
	r := runCLI(t, nil, "", "inspect", p)
	if r.code != exitInvalid || !strings.Contains(r.stderr, "incomplete") || !strings.Contains(r.stderr, "Recreate it") {
		t.Errorf("%+v", r)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

// TestStdoutWriteFailure: every command that prints exits 4 when stdout
// fails.
func TestStdoutWriteFailure(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"--version"}, {"inspect", sampleData}, {"convert", "--source=wordfence", "--in=" + sampleFeed, "--out=" + filepath.Join(t.TempDir(), "a.json")}} {
		var errb bytes.Buffer
		e := env{getenv: func(string) string { return "" }, stdout: failingWriter{}, stderr: &errb, now: func() time.Time { return fixedNow }}
		if code := run(args, e); code != exitNetwork || !strings.Contains(errb.String(), "could not write the output") {
			t.Errorf("%q: code %d stderr %q", args, code, errb.String())
		}
	}
}

// TestDiskWriteFailureExit6: the dataset cannot be written (full disk, I/O
// error) -> exit code 6 with a hint. A missing or read-only directory is a
// path that cannot be used: exit code 2.
func TestDiskWriteFailureExit6(t *testing.T) {
	old := writeDataset
	t.Cleanup(func() { writeDataset = old })
	writeDataset = func(context.Context, string, feed.Document) error { return feed.ErrOutputWrite }
	out := filepath.Join(t.TempDir(), "a.json")
	r := runCLI(t, nil, "", "convert", "--source=wordfence", "--in="+sampleFeed, "--out="+out)
	if r.code != exitWrite || !strings.Contains(r.stderr, "free disk space") || !strings.Contains(r.stderr, "previous dataset, if any, is unchanged") {
		t.Errorf("%+v", r)
	}
	writeDataset = old
	if os.Geteuid() != 0 {
		dir := filepath.Join(t.TempDir(), "ro")
		os.Mkdir(dir, 0o500)
		t.Cleanup(func() { os.Chmod(dir, 0o700) })
		r = runCLI(t, nil, "", "convert", "--source=wordfence", "--in="+sampleFeed, "--out="+filepath.Join(dir, "a.json"))
		if r.code != exitUsage {
			t.Errorf("read-only directory: %+v", r)
		}
	}
}

// TestInterruptedFetchWritesNothing: a SIGINT/SIGTERM (a cancelled
// context) during the write leaves no file.
func TestInterruptedWriteWritesNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dir := t.TempDir()
	var out, errb bytes.Buffer
	e := env{getenv: func(string) string { return "" }, stdout: &out, stderr: &errb, now: func() time.Time { return fixedNow }, ctx: ctx}
	code := run([]string{"convert", "--source=wordfence", "--in=" + sampleFeed, "--out=" + filepath.Join(dir, "a.json")}, e)
	if code != exitNetwork || !strings.Contains(errb.String(), "interrupted") {
		t.Errorf("code %d stderr %q", code, errb.String())
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("files left: %v", entries)
	}
}

// TestAgeTextReadable: --max-age values are echoed as typed units
// ("36 hours", "90 minutes"), not Go's "36h0m0s".
func TestAgeTextReadable(t *testing.T) {
	for d, want := range map[time.Duration]string{
		7 * 24 * time.Hour: "7 days", 24 * time.Hour: "1 day", 36 * time.Hour: "36 hours",
		time.Hour: "1 hour", 90 * time.Minute: "90 minutes", time.Minute: "1 minute", 90 * time.Second: "1m30s",
	} {
		if got := ageText(d); got != want {
			t.Errorf("ageText(%v) = %q, want %q", d, got, want)
		}
	}
}

// TestInspectFutureDataset: inspect applies the scanner's rule for dataset
// timestamps after the current time: up to 24 hours ahead is clock skew
// (current), further ahead the dataset is STALE with a reason that names the
// future timestamp, not its age.
func TestInspectFutureDataset(t *testing.T) {
	data, err := os.ReadFile(sampleData)
	if err != nil {
		t.Fatal(err)
	}
	var hdr struct {
		FetchedAt     string `json:"fetched_at"`
		FeedUpdatedAt string `json:"feed_updated_at"`
	}
	if err := json.Unmarshal(data, &hdr); err != nil {
		t.Fatal(err)
	}
	write := func(fetched string) string {
		p := filepath.Join(t.TempDir(), "ds.json")
		s := strings.Replace(string(data), `"fetched_at":"`+hdr.FetchedAt+`"`, `"fetched_at":"`+fetched+`"`, 1)
		s = strings.Replace(s, `"feed_updated_at":"`+hdr.FeedUpdatedAt+`"`, `"feed_updated_at":"`+fetched+`"`, 1)
		os.WriteFile(p, []byte(s), 0o600)
		return p
	}
	r := runCLI(t, nil, "", "inspect", write(fixedNow.Add(3*time.Hour).Format(time.RFC3339)))
	if r.code != 0 || !strings.Contains(r.stdout, "Status:        current") || !strings.Contains(r.stdout, "(age in the future)") {
		t.Errorf("3 h ahead: %+v", r)
	}
	r = runCLI(t, nil, "", "inspect", write(fixedNow.Add(49*time.Hour).Format(time.RFC3339)))
	if r.code != 0 || !strings.Contains(r.stdout, "Status:        STALE: dated more than 24 hours in the future") ||
		!strings.Contains(r.stdout, "check the clock") || !strings.Contains(r.stdout, "recreate the dataset") {
		t.Errorf("49 h ahead: %+v", r)
	}
}

// TestInspectSymlink: inspect follows a symbolic link to the dataset (the
// "current" link pattern) as scan --advisories does, and refuses a loop.
func TestInspectSymlink(t *testing.T) {
	data, err := os.ReadFile(sampleData)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "advisories-2026-12-15.json"), data, 0o600)
	link := filepath.Join(dir, "advisories.json")
	os.Symlink("advisories-2026-12-15.json", link)
	if r := runCLI(t, nil, "", "inspect", link); r.code != exitOK || !strings.Contains(r.stdout, "File:          advisories.json") || !strings.Contains(r.stdout, "Valid:         yes") {
		t.Errorf("link: %+v", r)
	}
	os.Symlink("b.json", filepath.Join(dir, "a.json"))
	os.Symlink("a.json", filepath.Join(dir, "b.json"))
	if r := runCLI(t, nil, "", "inspect", filepath.Join(dir, "a.json")); r.code != exitUsage || !strings.Contains(r.stderr, "symbolic links") || strings.Contains(r.stderr, dir) {
		t.Errorf("loop: %+v", r)
	}
	if r := runCLI(t, nil, "", "inspect", filepath.Join(dir, "missing.json")); r.code != exitUsage || !strings.Contains(r.stderr, "cannot read") {
		t.Errorf("missing: %+v", r)
	}
}

// TestConvertReportsDroppedFixes: fixed versions past the per-record limit
// are never dropped silently.
func TestConvertReportsDroppedFixes(t *testing.T) {
	feedWith := func(n int) string {
		var fixed []string
		for i := 0; i < n; i++ {
			fixed = append(fixed, fmt.Sprintf(`"1.%d"`, i))
		}
		p := filepath.Join(t.TempDir(), "feed.json")
		doc := `{"u1":{"id":"u1","title":"t","software":[{"type":"plugin","slug":"p","affected_versions":{"*":{"from_version":"*","from_inclusive":true,"to_version":"*","to_inclusive":true}},"patched":true,"patched_versions":[` + strings.Join(fixed, ",") + `]}]}}`
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for n, warn := range map[int]bool{102: false, advisory.MaxFixedVersions: false, advisory.MaxFixedVersions + 3: true} {
		r := runCLI(t, nil, "", "convert", "--source=wordfence", "--in="+feedWith(n), "--out="+filepath.Join(t.TempDir(), "o.json"))
		has := strings.Contains(r.stderr, "warning: 1 advisory lists more than 1024 fixed versions; the 3 lowest were left out")
		if r.code != exitOK || has != warn || (!warn && r.stderr != "") {
			t.Errorf("%d fixed versions: %+v", n, r)
		}
	}
}

// TestHelpHasNoCommentsToPaste: zsh, the shell of macOS, takes a pasted comment for arguments.
func TestHelpHasNoCommentsToPaste(t *testing.T) {
	if bad := regexp.MustCompile(`(?m)^ +(#|(fleetrune|read|mkdir|cd|unset|export).*\s#).*`).FindString(usage); bad != "" {
		t.Errorf("put this above the commands: %s", bad)
	}
}

// TestInspectFailIfStale: with --fail-if-stale, a valid but stale dataset or
// list ends with 1, so that a script need not read the text. A current one
// ends with 0, and errors keep their own codes.
func TestInspectFailIfStale(t *testing.T) {
	for _, file := range []string{sampleData, "../../testdata/advisories/sample-exploited.json"} {
		if r := runCLI(t, nil, "", "inspect", file, "--max-age=3650d", "--fail-if-stale"); r.code != exitOK {
			t.Errorf("%s current: %+v", file, r)
		}
		r := runCLI(t, nil, "", "inspect", "--fail-if-stale", file, "--max-age=30m")
		if r.code != exitStale || !strings.Contains(r.stdout, "STALE") || r.stderr != "" {
			t.Errorf("%s stale: %+v", file, r)
		}
		// Without the flag, stale is still a success.
		if r := runCLI(t, nil, "", "inspect", file, "--max-age=30m"); r.code != exitOK {
			t.Errorf("%s stale without the flag: %+v", file, r)
		}
	}
	if r := runCLI(t, nil, "", "inspect", "missing.json", "--fail-if-stale"); r.code != exitUsage {
		t.Errorf("missing: %+v", r)
	}
	if r := runCLI(t, nil, "", "inspect", sampleData, "--fail-if-stale=maybe"); r.code != exitUsage {
		t.Errorf("bad value: %+v", r)
	}
}

// TestBadFlagIsNamed: a flag error names the flag, never its value.
func TestBadFlagIsNamed(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"fetch", "--sourc=wordfence"}, "invalid arguments for fetch: unknown flag --sourc"},
		{[]string{"fetch", "--key=SECRET-VALUE"}, "invalid arguments for fetch: unknown flag --key"},
		{[]string{"fetch", "--source"}, "invalid arguments for fetch: --source needs a value (--source=VALUE)"},
		{[]string{"inspect", sampleData, "--fail-if-stale=SECRET-VALUE"}, "invalid arguments for inspect: --fail-if-stale takes no value"},
		{[]string{"convert", "--timeout=SECRET-VALUE"}, "invalid arguments for convert: unknown flag --timeout"},
	} {
		r := runCLI(t, nil, "", tc.args...)
		if r.code != exitUsage || !strings.Contains(r.stderr, tc.want) || strings.Contains(r.stderr, "SECRET") {
			t.Errorf("%v: exit %d, %q", tc.args, r.code, r.stderr)
		}
	}
	if r := runCLI(t, nil, "", "fetch", "--key=SECRET-VALUE"); !strings.Contains(r.stderr, keyEnv) {
		t.Errorf("--key: no word about %s: %q", keyEnv, r.stderr)
	}
}

func TestConvertFetchedAt(t *testing.T) {
	out := filepath.Join(t.TempDir(), "data.json")
	args := []string{"convert", "--source=wordfence", "--in=" + sampleFeed, "--out=" + out}
	r := runCLI(t, nil, "", args...)
	if r.code != exitOK || !strings.Contains(r.stdout, "(file date)") {
		t.Error(r)
	}
	inspect := runCLI(t, nil, "", "inspect", out)
	if !strings.Contains(inspect.stdout, "(file date)") {
		t.Error(inspect)
	}
	r = runCLI(t, nil, "", append(args, "--fetched-at=2026-12-14T08:30:00+02:00")...)
	if r.code != exitOK || !strings.Contains(r.stdout, "2026-12-14T06:30:00Z") || strings.Contains(r.stdout, "(file date)") {
		t.Error(r)
	}
	for _, s := range []string{"", "bad-secret", "2026-12-14", "2026-12-14T1:00:00Z", "2026-12-14T10:00:00+24:00", "2026-12-14T10:00:00+00:60", "2026-12-15T10:00:01Z"} {
		if r := runCLI(t, nil, "", append(args, "--fetched-at="+s)...); r.code != exitUsage || strings.Contains(r.stderr, "secret") {
			t.Errorf("%q: %+v", s, r)
		}
	}
}
