package feed

import (
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testKey = "wf-test-KEY-5f3c9a1e7b"

func sampleBytes(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(sampleFeed)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func tlsClient(srv *httptest.Server) *Client {
	return &Client{Endpoint: srv.URL + "/api/intelligence/v3/vulnerabilities/production", HTTPClient: srv.Client(),
		UserAgent: "fleetrune-advisories/test", Now: func() time.Time { return sampleFetched }}
}

func TestFetchSuccessAndRequestShape(t *testing.T) {
	body := sampleBytes(t)
	var seen atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Add(1)
		// S-13: only the key and the request; nothing about any site.
		if r.Method != http.MethodGet || r.URL.Path != "/api/intelligence/v3/vulnerabilities/production" || r.URL.RawQuery != "" {
			t.Errorf("request = %s %s?%s", r.Method, r.URL.Path, r.URL.RawQuery)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+testKey {
			t.Errorf("Authorization = %q", got)
		}
		if got := r.Header.Get("User-Agent"); got != "fleetrune-advisories/test" {
			t.Errorf("User-Agent = %q", got)
		}
		for k := range r.Header {
			switch k {
			case "Authorization", "User-Agent", "Accept", "Accept-Encoding":
			default:
				t.Errorf("unexpected request header %s", k)
			}
		}
		if r.ContentLength > 0 {
			t.Errorf("request has a body")
		}
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			gz.Write(body)
			gz.Close()
			return
		}
		w.Write(body)
	}))
	defer srv.Close()
	ds, st, err := tlsClient(srv).FetchWordfence(context.Background(), testKey)
	if err != nil {
		t.Fatal(err)
	}
	if seen.Load() != 1 || st.Records != 15 || ds.FetchedAt != sampleFetchedS {
		t.Fatalf("seen=%d stats=%+v fetched=%s", seen.Load(), st, ds.FetchedAt)
	}
}

func TestFetchStatusErrors(t *testing.T) {
	cases := []struct {
		name       string
		status     int
		retryAfter string
		want       error
		wantRetry  string
	}{
		{"401", 401, "", ErrAuth, ""},
		{"403", 403, "", ErrAuth, ""},
		{"429 seconds", 429, "120", ErrRateLimited, "120 seconds"},
		{"429 date", 429, "Wed, 16 Dec 2026 07:28:00 GMT", ErrRateLimited, "Wed, 16 Dec 2026 07:28:00 UTC"},
		{"429 hostile", 429, "<b>Bearer " + testKey + "</b>", ErrRateLimited, ""},
		{"429 none", 429, "", ErrRateLimited, ""},
		{"500", 500, "", ErrServer, ""},
		{"503", 503, "", ErrServer, ""},
		{"404", 404, "", ErrHTTPStatus, ""},
		{"304", 304, "", ErrRedirect, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.retryAfter != "" {
					w.Header()["Retry-After"] = []string{tc.retryAfter}
				}
				w.WriteHeader(tc.status)
				io.WriteString(w, `{"error":"echo `+r.Header.Get("Authorization")+`"}`)
			}))
			defer srv.Close()
			_, _, err := tlsClient(srv).FetchWordfence(context.Background(), testKey)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			var he *HTTPError
			if !errors.As(err, &he) || he.Status != tc.status || he.RetryAfter != tc.wantRetry {
				t.Fatalf("HTTPError = %+v", he)
			}
			if strings.Contains(err.Error(), testKey) || strings.Contains(err.Error(), "echo") || strings.Contains(err.Error(), "\x1b") {
				t.Fatalf("error leaks: %q", err)
			}
		})
	}
}

func TestFetchContentErrors(t *testing.T) {
	body := sampleBytes(t)
	cases := []struct {
		name    string
		handler http.HandlerFunc
		max     int64
		want    error
	}{
		{"malformed", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{"x": [`) }, 0, ErrFeedInvalid},
		{"html", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `<html>challenge</html>`) }, 0, ErrFeedInvalid},
		{"oversized", func(w http.ResponseWriter, r *http.Request) { w.Write(body) }, 1000, ErrFeedTooLarge},
		{"gzip bomb", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			// Short numbers pass every per-token limit, so only the
			// decompressed-size cap can stop it.
			gz.Write([]byte(`{"a":[`))
			zeros := []byte(strings.Repeat("0,", 1<<19))
			for i := 0; i < 64; i++ {
				gz.Write(zeros)
			}
			gz.Close()
		}, 4 << 20, ErrFeedTooLarge},
		{"gzip whitespace bomb", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			// A run of whitespace is refused long before the size cap
			//: encoding/json would buffer it whole.
			gz.Write([]byte(`{"a":`))
			spaces := []byte(strings.Repeat(" ", 1<<20))
			for i := 0; i < 64; i++ {
				gz.Write(spaces)
			}
			gz.Close()
		}, 0, ErrFeedInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(tc.handler)
			defer srv.Close()
			c := tlsClient(srv)
			c.MaxBytes = tc.max
			_, _, err := c.FetchWordfence(context.Background(), testKey)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestFetchTimeouts(t *testing.T) {
	release := make(chan struct{})
	slowHeaders := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer slowHeaders.Close()
	slowBody := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"u1":{"id":"u1","title":"`)
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer slowBody.Close()
	defer close(release)
	for name, srv := range map[string]*httptest.Server{"headers": slowHeaders, "body": slowBody} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			start := time.Now()
			_, _, err := tlsClient(srv).FetchWordfence(ctx, testKey)
			if !errors.Is(err, ErrTimeout) {
				t.Fatalf("err = %v", err)
			}
			if time.Since(start) > 5*time.Second {
				t.Fatalf("timeout not enforced")
			}
		})
	}
}

func TestFetchRedirects(t *testing.T) {
	var otherHits atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
		io.WriteString(w, `{}`)
	}))
	defer other.Close()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
		io.WriteString(w, `{}`)
	}))
	defer plain.Close()
	body := sampleBytes(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cross-host":
			http.Redirect(w, r, other.URL+"/feed", http.StatusFound)
		case "/downgrade":
			http.Redirect(w, r, plain.URL+"/feed", http.StatusMovedPermanently)
		case "/same-host":
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/final":
			w.Write(body)
		}
	}))
	defer srv.Close()
	// other's certificate is a different httptest CA; trust it too so a
	// followed redirect would succeed and the test would notice.
	cases := map[string]error{"/cross-host": ErrRedirect, "/downgrade": ErrRedirect, "/loop": ErrRedirect, "/same-host": nil}
	for path, want := range cases {
		t.Run(path, func(t *testing.T) {
			c := tlsClient(srv)
			c.Endpoint = srv.URL + path
			_, _, err := c.FetchWordfence(context.Background(), testKey)
			if !errors.Is(err, want) && !(want == nil && err == nil) {
				t.Fatalf("err = %v, want %v", err, want)
			}
		})
	}
	if otherHits.Load() != 0 {
		t.Fatalf("redirect target was contacted %d times", otherHits.Load())
	}
}

func TestEndpointAndKeyValidation(t *testing.T) {
	for _, ep := range []string{"http://www.wordfence.com/x", "ftp://x/y", "https://user:pw@host/x", "//host/x", "https://", "http://10.0.0.1/x", "file:///etc/passwd"} {
		c := &Client{Endpoint: ep}
		if _, _, err := c.FetchWordfence(context.Background(), testKey); !errors.Is(err, ErrEndpoint) {
			t.Errorf("endpoint %q: err = %v", ep, err)
		}
	}
	for _, ep := range []string{"http://127.0.0.1:1/x", "http://localhost:1/x", "http://[::1]:1/x", "https://www.wordfence.com/x"} {
		if _, err := checkEndpoint(ep); err != nil {
			t.Errorf("endpoint %q refused", ep)
		}
	}
	keys := map[string]error{"": ErrNoKey, "has space": ErrKeyFormat, "new\nline": ErrKeyFormat, "tab\t": ErrKeyFormat,
		"ä": ErrKeyFormat, strings.Repeat("k", 1025): ErrKeyFormat}
	for k, want := range keys {
		if err := ValidateKey(k); !errors.Is(err, want) {
			t.Errorf("key %q: err = %v", k, err)
		}
	}
	if err := ValidateKey(testKey); err != nil {
		t.Errorf("valid key refused: %v", err)
	}
}

func TestFetchConnectionRefused(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	c := tlsClient(srv)
	srv.Close()
	_, _, err := c.FetchWordfence(context.Background(), testKey)
	if !errors.Is(err, ErrNetwork) || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("err = %v", err)
	}
}

// TestFetchConnectionCut: a connection that dies inside the body is a network
// problem to retry, not a malformed feed. net/http reports it as an
// unexpected EOF, which the JSON decoder also uses for truncated content.
func TestFetchConnectionCut(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"u1":{"id":"u1","title":"`)
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler) // closes the connection without a final chunk
	}))
	defer srv.Close()
	_, _, err := tlsClient(srv).FetchWordfence(context.Background(), testKey)
	if !errors.Is(err, ErrNetwork) {
		t.Fatalf("err = %v, want %v", err, ErrNetwork)
	}

	// A complete response whose JSON stops early is still an invalid feed.
	short := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"u1":{"id":"u1","title":"`)
	}))
	defer short.Close()
	_, _, err = tlsClient(short).FetchWordfence(context.Background(), testKey)
	if !errors.Is(err, ErrFeedInvalid) {
		t.Fatalf("err = %v, want %v", err, ErrFeedInvalid)
	}
}

// TestFetchWithoutAKey: the source that needs no key gets none, even when one
// is given, and its own Accept header.
func TestFetchWithoutAKey(t *testing.T) {
	body := osvSample(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := r.Header["Authorization"]; ok || r.Header.Get("Accept") != "application/zip" {
			t.Errorf("headers %v", r.Header)
		}
		w.Write(body)
	}))
	defer srv.Close()
	src, _ := SourceByName(SourceOSV)
	c := &Client{HTTPClient: srv.Client(), Endpoints: map[string][]string{SourceOSV: {srv.URL}}, Now: func() time.Time { return sampleFetched }}
	doc, st, err := c.Fetch(context.Background(), src, testKey)
	if err != nil || st.Records != 8 || doc.Advisories.Source != SourceOSV {
		t.Fatalf("%+v %v", st, err)
	}
	c.MaxBytes = 100
	if _, _, err := c.Fetch(context.Background(), src, ""); !errors.Is(err, ErrFeedTooLarge) {
		t.Errorf("over the limit: %v", err)
	}
}

// TestFetchMirror: the second location is asked only after the first failed.
func TestFetchMirror(t *testing.T) {
	body := osvSample(t)
	var asked []string
	first := http.StatusOK
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path)
		if r.URL.Path == "/first" && first != http.StatusOK {
			w.WriteHeader(first)
			return
		}
		w.Write(body)
	}))
	defer srv.Close()
	src, _ := SourceByName(SourceOSV)
	c := &Client{HTTPClient: srv.Client(), Endpoints: map[string][]string{SourceOSV: {srv.URL + "/first", srv.URL + "/mirror"}}}
	if _, _, err := c.Fetch(context.Background(), src, ""); err != nil || strings.Join(asked, " ") != "/first" {
		t.Errorf("asked %v, %v", asked, err)
	}
	asked, first = nil, http.StatusForbidden
	if _, _, err := c.Fetch(context.Background(), src, ""); err != nil || strings.Join(asked, " ") != "/first /mirror" {
		t.Errorf("asked %v, %v", asked, err)
	}
}

// TestFetchMirrorAfterTimeout: a first location that never answers leaves
// time for the mirror.
func TestFetchMirrorAfterTimeout(t *testing.T) {
	body, err := os.ReadFile(kevSample)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/first" {
			<-r.Context().Done()
			return
		}
		w.Write(body)
	}))
	defer srv.Close()
	src, _ := SourceByName(SourceKEV)
	c := &Client{HTTPClient: srv.Client(), Endpoints: map[string][]string{SourceKEV: {srv.URL + "/first", srv.URL + "/mirror"}}}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if doc, _, err := c.Fetch(ctx, src, ""); err != nil || len(doc.Exploited.Entries) != 5 {
		t.Errorf("%v", err)
	}
}
