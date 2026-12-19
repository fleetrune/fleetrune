package feed

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/fleetrune/fleetrune/internal/releases"
)

type pageTransport func(*http.Request) (*http.Response, error)

func (f pageTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestReleaseBounds(t *testing.T) {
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
		_ = directoryEntries(b, map[string]releases.Entry{})
	})
}
