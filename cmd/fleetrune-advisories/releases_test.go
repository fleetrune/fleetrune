package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fleetrune/fleetrune/internal/buildinfo"
	"github.com/fleetrune/fleetrune/internal/feed"
	"github.com/fleetrune/fleetrune/internal/releases"
)

type releaseTransport func(*http.Request) (*http.Response, error)

func (f releaseTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestReleaseFetch(t *testing.T) {
	synctest.Test(t, testReleaseFetch)
}

func testReleaseFetch(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "releases.json")
	calls := 0
	broken := false
	client := &feed.Client{HTTPClient: &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "GET" || r.Body != nil || r.URL.Host != "api.wordpress.org" || r.URL.Scheme != "https" || r.Header.Get("Authorization") != "" || r.UserAgent() != "FleetRune-advisories/"+buildinfo.Version+" (+https://fleetrune.com)" {
			t.Fatalf("request %v", r)
		}
		q := r.URL.Query()
		var body string
		switch r.URL.Path {
		case "/core/version-check/1.7/":
			if len(q) != 0 {
				t.Fatal(q)
			}
			body = `{"offers":[{"current":"6.8.1"},{"version":"6.9"},{"version":"6.8.2"}]}`
		case "/plugins/info/1.2/", "/themes/info/1.2/":
			kind := strings.Split(r.URL.Path, "/")[1]
			if q.Get("action") != "query_"+kind || q.Get("request[per_page]") != "250" || q.Get("request[browse]") != "updated" || q.Get("request[fields][last_updated]") != "1" {
				t.Fatal(q)
			}
			for k := range q {
				if k != "action" && k != "request[page]" && k != "request[per_page]" && k != "request[browse]" && !strings.HasPrefix(k, "request[fields][") {
					t.Fatal(k)
				}
			}
			page := q.Get("request[page]")
			if page != "1" && page != "2" {
				t.Fatal(page)
			}
			body := `{"info":{"page":` + page + `,"pages":2,"results":2},"` + kind + `":[{"slug":"demo` + page + `","version":"2.1","requires":"6.8","requires_php":"8.1","tested":false,"last_updated":"2026-12-01","description":"SECRET"}]}`
			if broken && page == "2" {
				body = strings.Replace(body, "demo2", "demo1", 1)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		default:
			t.Fatal(r.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}}
	fetch := func() result { return runCLI(t, client, secretKey, "fetch", "--source=releases", "--out-dir="+dir) }
	r := fetch()
	if r.code != 0 || calls != 7 {
		t.Fatalf("%+v requests %d", r, calls)
	}
	data, err := os.ReadFile(file)
	if err != nil || strings.Contains(string(data), "SECRET") || !strings.Contains(string(data), `"6.8":"6.8.2"`) || !strings.Contains(string(data), `"requires_wp":"6.8"`) {
		t.Fatalf("%s %v", data, err)
	}
	fixed := client.Now
	client.Now = func() time.Time { return fixed().Add(-8 * 24 * time.Hour) }
	if r := fetch(); r.code != 0 {
		t.Fatal(r)
	}
	if r := runCLI(t, nil, "", "inspect", file, "--fail-if-stale"); r.code != 1 || !strings.Contains(r.stdout, "STALE") || !strings.Contains(r.stdout, "complete") || !strings.Contains(r.stdout, "6.9") {
		t.Fatal(r)
	}
	client.Now = func() time.Time { return fixed().Add(25 * time.Hour) }
	if r := fetch(); r.code != 0 {
		t.Fatal(r)
	}
	if r := runCLI(t, nil, "", "inspect", file, "--fail-if-stale"); r.code != exitInvalid || !strings.Contains(r.stderr, "in the future") {
		t.Fatal(r)
	}
	before, _ := os.ReadFile(file)
	broken = true
	if r := fetch(); r.code != exitInvalid {
		t.Fatal(r)
	}
	after, _ := os.ReadFile(file)
	if string(after) != string(before) {
		t.Fatal("failure replaced previous file")
	}
	if r := runCLI(t, nil, "", "convert", "--source=releases", "--in="+file, "--out="+file); r.code != exitUsage {
		t.Fatal(r)
	}
}

func TestReleaseCoverage(t *testing.T) {
	synctest.Test(t, testReleaseCoverage)
}

func testReleaseCoverage(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "releases.json")
	moreMissing := false
	client := &feed.Client{HTTPClient: &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
		var body string
		switch r.URL.Path {
		case "/core/version-check/1.7/":
			body = `{"offers":[{"version":"7.2"}]}`
		case "/plugins/info/1.2/":
			page := r.URL.Query().Get("request[page]")
			results := 200
			var rows []string
			if page == "1" {
				for i := 1; i <= 198; i++ {
					rows = append(rows, fmt.Sprintf(`{"slug":"demo%d","version":"2.9"}`, i))
				}
			} else {
				results--
				rows = []string{
					`{"slug":"DEMO1","version":"2.10","requires_php":"8.1"}`,
					`{"slug":"demo1","version":"2.2","requires_php":"7"}`,
					`{"slug":"demo2","version":"2.9.0"}`,
					`{"slug":"bad","version":"1 SECRET\u001b"}`,
				}
				for i := 3; i <= 8; i++ {
					rows = append(rows, fmt.Sprintf(`{"slug":"demo%d","version":"2"}`, i))
				}
			}
			if moreMissing {
				results++
			}
			body = fmt.Sprintf(`{"info":{"page":%s,"pages":2,"results":%d},"plugins":[%s]}`, page, results, strings.Join(rows, ","))
		case "/themes/info/1.2/":
			rows := []string{
				`{"slug":"base","version":"1","last_updated":"2026-12-08 2:29pm GMT"}`,
				`{"slug":"SECRET/1","version":"2"}`,
				`{"slug":"SECRET/2","version":"3"}`,
				`{"slug":"demo","version":"beta"}`,
				`{"slug":"demo","version":false}`,
				`{"slug":"demo","version":""}`,
				`{"slug":"-demo","version":"1"}`,
			}
			for i := 1; i < 99; i++ {
				rows = append(rows, fmt.Sprintf(`{"slug":"%d-theme","version":"2024.11.3"}`, i))
			}
			body = `{"info":{"page":1,"pages":1,"results":100},"themes":[` + strings.Join(rows, ",") + "]}"
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}}
	fetch := func() result { return runCLI(t, client, "", "fetch", "--source=releases", "--out-dir="+dir) }
	fetched := fetch()
	inspection := runCLI(t, nil, "", "inspect", path, "--fail-if-stale")
	for _, r := range []result{fetched, inspection} {
		if r.code != 0 || strings.Contains(r.stdout+r.stderr, "SECRET") || strings.Contains(r.stdout, "incomplete") {
			t.Fatalf("%+v", r)
		}
		for _, want := range []string{"198 of 200 (99.0%), 9 duplicates, 1 invalid", "99 of 100 (99.0%), 0 duplicates, 6 invalid"} {
			if !strings.Contains(r.stdout, want) {
				t.Errorf("missing %q in %s", want, r.stdout)
			}
		}
	}
	for _, reason := range []string{"version has invalid characters", "slug has invalid characters", "version has no digit", "version is not a string", "version missing or empty", "invalid slug prefix"} {
		if strings.Count(inspection.stdout, reason) != 1 {
			t.Errorf("wanted one %q in %s", reason, inspection.stdout)
		}
	}
	before, err := os.ReadFile(path)
	if strings.Contains(string(before), "SECRET") {
		t.Error("saved rejected text")
	}
	if err != nil || !strings.Contains(string(before), `"demo1":{"latest":"2.10","requires_wp":null,"requires_php":"8.1"`) || !strings.Contains(string(before), `"demo2":{"latest":"2.9"`) || !strings.Contains(string(before), "2026-12-08T14:29:00Z") {
		t.Fatal("wrong release retained", err)
	}
	moreMissing = true
	if r := fetch(); r.code != exitInvalid || !strings.Contains(r.stderr, "incomplete") || !strings.Contains(r.stderr, "198 of 201") || !strings.Contains(r.stderr, "99%") {
		t.Fatal(r)
	}
	if after, err := os.ReadFile(path); err != nil || string(after) != string(before) {
		t.Fatal("below 99% replaced the previous file", err)
	}
}

func TestInspectReleaseSample(t *testing.T) {
	r := runCLI(t, nil, "", "inspect", "../../testdata/advisories/sample-releases.json")
	for _, count := range []string{"4 of 4 (complete), 0 duplicates, 0 invalid", "1 of 1 (complete), 0 duplicates, 0 invalid"} {
		if r.code != 0 || !strings.Contains(r.stdout, count) {
			t.Fatal(r)
		}
	}
}

func TestReleaseCounts(t *testing.T) {
	var w bytes.Buffer
	releaseCounts(&w, &releases.File{Sources: []releases.Source{
		{Name: "plugins", Records: 83409, Directory: &releases.DirectoryCounts{Results: 83524, Duplicates: 13, Invalid: 102}},
		{Name: "themes", Records: 15639, Directory: &releases.DirectoryCounts{Results: 15648, Invalid: 9}},
	}})
	for _, want := range []string{"83,409 of 83,524 (99.9%)", "15,639 of 15,648 (99.9%)"} {
		if !strings.Contains(w.String(), want) {
			t.Error(w.String())
		}
	}
}

func TestReleaseProgressAndTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		want := 5 * time.Minute
		client := &feed.Client{HTTPClient: &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
			var body string
			switch r.URL.Path {
			case "/core/version-check/1.7/":
				body = `{"offers":[{"version":"7.2"}]}`
			case "/plugins/info/1.2/", "/themes/info/1.2/":
				kind := strings.Split(r.URL.Path, "/")[1]
				page := r.URL.Query().Get("request[page]")
				pages := 50
				if kind == "themes" {
					pages = 25
				}
				time.Sleep(23 * time.Second)
				body = fmt.Sprintf(`{"info":{"page":%s,"pages":%d,"results":%d},"%s":[{"slug":"7-demo-%s","version":"1.0.0-beta"}]}`, page, pages, pages, kind, page)
			default:
				end, ok := r.Context().Deadline()
				if !ok || time.Until(end) != want {
					t.Errorf("other source has %v left, want %v", time.Until(end), want)
				}
				return &http.Response{StatusCode: 400, Body: http.NoBody}, nil
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}}
		args := []string{"fetch", "--source=releases,osv-packagist", "--out-dir=" + dir}
		r := runCLI(t, client, "", args...)
		if !strings.Contains(r.stdout, "releases.json") || strings.Contains(r.stdout, "page ") || strings.Count(r.stderr, "page ") != 3 {
			t.Error(r)
		}
		for _, line := range []string{"plugins: page 25 of 50", "plugins: page 50 of 50", "themes: page 25 of 25"} {
			if !strings.Contains(r.stderr, line+"\n") {
				t.Error(line, r.stderr)
			}
		}
		file := filepath.Join(dir, "releases.json")
		before, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		want = 2 * time.Minute
		r = runCLI(t, client, "", append(args, "--timeout=2m")...)
		if r.code != exitNetwork || !strings.Contains(r.stderr, "timed out") || strings.Contains(r.stdout, "Wrote") {
			t.Error(r)
		}
		if after, err := os.ReadFile(file); err != nil || !bytes.Equal(before, after) {
			t.Error("timeout replaced the previous file", err)
		}
	})
}

func TestInspectReorderedRelease(t *testing.T) {
	data, err := os.ReadFile("../../testdata/advisories/sample-releases.json")
	if err != nil {
		t.Fatal(err)
	}
	// Put both directories before the format, beyond the first buffer.
	body := strings.Replace(string(data), `"format":"fleetrune-releases",`, "", 1)
	body = body[:strings.LastIndex(body, "}")] + `,"for\u006dat":"fleetrune-releases"}`
	path := filepath.Join(t.TempDir(), "data.json")
	for _, date := range []string{"2026-12-15T00:00:00Z", "0001-01-01T00:00:00Z", "2026-12-16T10:00:01Z"} {
		if err := os.WriteFile(path, []byte(strings.Replace(body, "2026-12-15T00:00:00Z", date, 1)), 0600); err != nil {
			t.Fatal(err)
		}
		r := runCLI(t, nil, "", "inspect", path)
		if date == "2026-12-15T00:00:00Z" {
			if r.code != 0 || !strings.Contains(r.stdout, "fleetrune-releases") {
				t.Error(r)
			}
		} else if r.code != exitInvalid || r.stdout != "" || !strings.Contains(r.stderr, "generated_at") {
			t.Error(date, r)
		}
	}
}
