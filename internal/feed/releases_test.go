package feed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fleetrune/fleetrune/internal/releases"
)

type pageTransport func(*http.Request) (*http.Response, error)

func (f pageTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestReleaseBounds(t *testing.T) {
	synctest.Test(t, testReleaseBounds)
}

func testReleaseBounds(t *testing.T) {
	src, _ := SourceByName("releases")
	for _, tc := range []struct {
		body             string
		status, attempts int
		want             error
	}{
		{"", 503, 3, ErrServer}, {"", 400, 1, ErrHTTPStatus}, {strings.Repeat("x", 257), 200, 1, ErrFeedTooLarge},
		{`{"offers":[]}`, 200, 1, ErrFeedInvalid},
		{`{"info":{"page":1,"pages":1001,"results":1001}}`, 200, 2, ErrFeedTooLarge},
		{`{"info":{"page":1,"pages":1,"results":2},"plugins":[{"slug":"demo","version":"2"}]}`, 200, 2, ErrFeedInvalid},
	} {
		calls := 0
		c := Client{MaxBytes: 256, HTTPClient: &http.Client{Transport: pageTransport(func(req *http.Request) (*http.Response, error) {
			calls++
			body := tc.body
			if tc.attempts == 2 && calls == 1 {
				body = `{"offers":[{"current":"6.9"}]}`
			}
			return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}}
		_, _, err := c.Fetch(context.Background(), src, "")
		if !errors.Is(err, tc.want) || calls != tc.attempts {
			t.Errorf("%v after %d requests, want %v after %d", err, calls, tc.want, tc.attempts)
		}
	}
}

func TestReleaseBranchMap(t *testing.T) {
	c, err := coreOffers([]byte(`{"offers":[{"current":"6.9"}],"branches":{"6.7":"6.7.3"}}`))
	if err != nil || c.Branches["6.7"] != "6.7.3" {
		t.Fatal(c, err)
	}
}

func FuzzReleaseResponses(f *testing.F) {
	f.Add([]byte(`{"offers":[{"version":"6.8"}]}`))
	f.Add([]byte(`[{"slug":"demo","version":"2.1"}]`))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = coreOffers(b)
		_, _ = directoryEntries(b, map[string]releases.Entry{}, &releases.Source{Directory: &releases.DirectoryCounts{}})
	})
}

func TestReleaseExamples(t *testing.T) {
	// Trimmed public replies. One product prefix was removed from a slug.
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile("../../testdata/wporg-api/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	core, err := coreOffers(read("core"))
	if err != nil || len(core.Branches) != 2 || core.Latest != "7.2" || core.Branches["7.1"] != "7.1.5" {
		t.Fatal(core, err)
	}
	for _, kind := range []string{"plugins", "themes"} {
		var page map[string]json.RawMessage
		if err := json.Unmarshal(read(kind), &page); err != nil {
			t.Fatal(err)
		}
		entries := map[string]releases.Entry{}
		if _, err := directoryEntries(page[kind], entries, &releases.Source{Directory: &releases.DirectoryCounts{}}); err != nil {
			t.Fatal(err)
		}
		if kind == "plugins" {
			e := entries["duplicate-page"]
			if len(entries) != 3 || e.RequiresPHP != nil || e.Tested == nil || *e.Tested != "6.9.12" || entries["legacy-rest-api"].Tested != nil {
				t.Fatal(entries)
			}
			if e.LastUpdated == nil || *e.LastUpdated != "2026-05-08T11:13:00Z" {
				t.Error("missing or wrong plugin timestamp")
			}
		} else if e := entries["analog-soul-blog"]; len(entries) != 2 || e.RequiresWP != nil || e.RequiresPHP == nil || e.LastUpdated != nil {
			t.Fatal(entries)
		}
	}
}

func TestReleaseDates(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{`"2026-12-08 2:29pm GMT"`, "2026-12-08T14:29:00Z"},
		{`"2026-12-08 12:00am GMT"`, "2026-12-08T00:00:00Z"},
		{`"2026-12-08 12:00pm GMT"`, "2026-12-08T12:00:00Z"},
		{`null`, ""}, {`false`, ""}, {`"2026-12-08"`, ""}, {`"2026-12-08T14:29:00Z"`, ""},
		{`"2026-12-08 0:29pm GMT"`, ""}, {`"2026-12-08 02:29pm GMT"`, ""},
		{`"2026-12-08 2:29 pm GMT"`, ""}, {`"2026-12-08 2:29pm UTC"`, ""}, {`"2026-02-29 2:29pm GMT"`, ""},
	} {
		entries := map[string]releases.Entry{}
		if _, err := directoryEntries([]byte(`[{"slug":"demo","version":"2","last_updated":`+tc.raw+`}]`), entries, &releases.Source{Directory: &releases.DirectoryCounts{}}); err != nil {
			t.Fatal(err)
		}
		got := entries["demo"].LastUpdated
		if got == nil && tc.want != "" || got != nil && (*got != tc.want || tc.want == "") {
			t.Errorf("last_updated %s, want %q", tc.raw, tc.want)
		}
	}
}

func TestReleaseRows(t *testing.T) {
	for _, bad := range []string{`{"slug":"../bad","version":"2"}`, `{"slug":"bad","version":"two"}`, `{"slug":"bad","version":false}`, `null`} {
		row := `{"slug":"demo","version":"2"}`
		for _, n := range []int{9, 10} {
			data := "[" + strings.Repeat(row+",", n-1) + bad + "]"
			entries := map[string]releases.Entry{}
			_, err := directoryEntries([]byte(data), entries, &releases.Source{Directory: &releases.DirectoryCounts{}})
			if n == 9 && (!errors.Is(err, ErrFeedInvalid) || !strings.Contains(err.Error(), "1 of 9")) || n == 10 && (err != nil || len(entries) != 1) {
				t.Errorf("%s in %d rows: %v, %d entries", bad, n, err, len(entries))
			}
		}
	}
	for _, bad := range []string{"", "null", "[]", "{}", "[{}"} {
		if _, err := directoryEntries([]byte(bad), map[string]releases.Entry{}, &releases.Source{Directory: &releases.DirectoryCounts{}}); !errors.Is(err, ErrFeedInvalid) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestReleaseWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var times []time.Duration
		client := Client{HTTPClient: &http.Client{Transport: pageTransport(func(r *http.Request) (*http.Response, error) {
			times = append(times, time.Since(start))
			resp := &http.Response{StatusCode: 200, Header: make(http.Header)}
			body := `{"offers":[{"version":"7.2"}]}`
			switch len(times) {
			case 2:
				resp.StatusCode = 429
				resp.Header.Set("Retry-After", "3")
			case 3:
				resp.StatusCode = 503
				resp.Header.Set("Retry-After", time.Now().UTC().Add(5*time.Second).Format(http.TimeFormat))
			case 4:
				body = `{"info":{"page":1,"pages":1,"results":1},"plugins":[{"slug":"demo","version":"2"}]}`
			case 5:
				resp.StatusCode = 503
				resp.Header.Set("Retry-After", "61")
			default:
				if len(times) > 5 {
					t.Fatal("retried too soon")
				}
			}
			resp.Body = io.NopCloser(strings.NewReader(body))
			return resp, nil
		})}}
		src, _ := SourceByName("releases")
		_, _, err := client.Fetch(context.Background(), src, "")
		if !errors.Is(err, ErrServer) || len(times) != 5 || times[1] != 200*time.Millisecond || times[2]-times[1] != 3*time.Second || times[3] != 8*time.Second || times[4]-times[3] != 200*time.Millisecond {
			t.Fatal(times, err)
		}
	})
}

func TestReleaseRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, recent := range []int{1, 12} {
			start := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
			calls := map[string]int{}
			c := Client{Now: func() time.Time { return start }, HTTPClient: &http.Client{Transport: pageTransport(func(req *http.Request) (*http.Response, error) {
				kind := strings.Split(req.URL.Path, "/")[1]
				calls[kind]++
				body := `{"offers":[{"version":"7.2"}]}`
				if kind != "core" {
					page := req.URL.Query().Get("request[page]")
					slug := "demo" + page
					version, updated := "2", "2026-12-15 11:59am GMT"
					extra := ""
					results := 12
					if calls[kind] > 12 {
						if calls["themes"] < 12 {
							t.Fatal("refresh before both directories finished")
						}
						if calls[kind]-12 <= recent {
							updated = "2026-12-15 12:01pm GMT"
						}
						switch page {
						case "1":
							version = "3"
						case "2":
							version = "1"
						}
						results++
						extra = `,{"slug":"moved","version":"1"}`
					}
					body = fmt.Sprintf(`{"info":{"page":%s,"pages":12,"results":%d},"%s":[{"slug":"%s","version":"%s","last_updated":"%s"}%s]}`, page, results, kind, slug, version, updated, extra)
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}}
			src, _ := SourceByName("releases")
			d, _, err := c.Fetch(context.Background(), src, "")
			if err != nil {
				t.Fatal(err)
			}
			for kind, entries := range map[string]map[string]releases.Entry{"plugins": d.Releases.Plugins, "themes": d.Releases.Themes} {
				if len(entries) != 13 || entries["moved"].Latest == nil || calls[kind] != 12+min(recent+1, 10) || *entries["demo1"].Latest != "3" || *entries["demo2"].Latest != "2" {
					t.Error(kind, calls, *entries["demo1"].Latest, *entries["demo2"].Latest)
				}
			}
		}
	})
}
