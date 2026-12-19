package main

import (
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
	if r.code != 0 || calls != 5 {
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
	if r := runCLI(t, nil, "", "inspect", file, "--fail-if-stale"); r.code != 1 || !strings.Contains(r.stdout, "in the future") {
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
					`{"slug":"bad","version":"bad version"}`,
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
			body = `{"info":{"page":1,"pages":1,"results":1},"themes":[{"slug":"base","version":"1","last_updated":"2026-12-08 2:29pm GMT"}]}`
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}}
	fetch := func() result { return runCLI(t, client, "", "fetch", "--source=releases", "--out-dir="+dir) }
	for _, r := range []result{fetch(), runCLI(t, nil, "", "inspect", path, "--fail-if-stale")} {
		if r.code != 0 || !strings.Contains(r.stdout, "198 of 200 (incomplete)") || !strings.Contains(r.stdout, "9 duplicates") || !strings.Contains(r.stdout, "1 invalid") || !strings.Contains(r.stdout, "1 of 1 (complete)") {
			t.Fatalf("%+v", r)
		}
	}
	before, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(before), `"demo1":{"latest":"2.10","requires_wp":null,"requires_php":"8.1"`) || !strings.Contains(string(before), `"demo2":{"latest":"2.9"`) || !strings.Contains(string(before), "2026-12-08T14:29:00Z") {
		t.Fatal("wrong release retained", err)
	}
	moreMissing = true
	if r := fetch(); r.code != exitInvalid || !strings.Contains(r.stderr, "198 of 201") || !strings.Contains(r.stderr, "99%") {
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
